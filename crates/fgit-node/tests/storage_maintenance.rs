#![forbid(unsafe_code)]
//! End-to-end integration tests for authenticated GC/retention, RaptorQ
//! microsegment protection and authority-governed scrub/repair, compaction,
//! crash/cancel convergence, and measured storage amplification
//! (frankengit-root-doctrine-x2mv.4.10).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use fgit_authority::{ExpectedOld, IdempotencyKey, ProposedNew, RefCommand};
use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_node::source_retrieval::integrity::scrub::ScrubQuery;
use fgit_node::storage_maintenance::{
    COMPACTION_TIER2_MAX_PAYLOAD_BYTES, CompactionCrashPoint, NodeCompactionOptions, NodeGcOptions,
    NodeRepairOptions, RaptorKeyRing, RaptorProtectOptions, RaptorSegmentProfileMode,
    StorageMaintenanceRefusal,
};
use fgit_node::{LoopbackReceiveSession, NodeConfig, NodeRefusal, OneNode, StoredObject};
use fgit_object_fabric::fabric::StoreRefusal;
use fgit_repair::gc::GcRefusal;
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, GitOid, PrincipalId, RefName, RepositoryId, TenantId,
};
use fgit_wire::visibility::RefVisibility;

#[cfg(unix)]
#[path = "storage_maintenance/raptorq_custody.rs"]
mod raptorq_custody;

const OWNER: PrincipalId = PrincipalId::from_bytes([0x51; 16]);
const TENANT: TenantId = TenantId::from_bytes([0x61; 16]);
const REPO: RepositoryId = RepositoryId::from_bytes([0x62; 16]);
static NEXT_SCRATCH: AtomicU64 = AtomicU64::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "fg-maint-{label}-{}-{}",
            std::process::id(),
            NEXT_SCRATCH.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).expect("create temp scratch");
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn open_node(root: &Path, name: &str, format: GitHashAlgorithm) -> (OneNode, NodeConfig) {
    let config = NodeConfig::new(root.join(name), TENANT, REPO)
        .with_object_format(format)
        .with_worker_threads(2);
    let (mut node, _) = OneNode::init(config.clone()).expect("init OneNode");
    let head = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .expect("head");
    node.bring_into_service(head.receipt().generation())
        .expect("bring into service");
    (node, config)
}

fn reopen_node(config: &NodeConfig) -> OneNode {
    let mut node = OneNode::open_existing(config.clone()).expect("reopen OneNode");
    let head = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .expect("head");
    node.bring_into_service(head.receipt().generation())
        .expect("bring into service");
    node
}

fn write_loose_object(
    git_dir: &Path,
    format: GitHashAlgorithm,
    kind: GitObjectKind,
    header_name: &str,
    body: &[u8],
) -> GitOid {
    let id = git_object_id(format, kind, body);
    let raw = [format!("{header_name} {}\0", body.len()).as_bytes(), body].concat();
    let mut encoded = vec![0x78, 0x01];
    let chunks = raw.chunks(usize::from(u16::MAX));
    let count = chunks.len();
    for (ordinal, chunk) in chunks.enumerate() {
        let length = u16::try_from(chunk.len()).expect("chunk length");
        encoded.push(u8::from(ordinal + 1 == count));
        encoded.extend(length.to_le_bytes());
        encoded.extend((!length).to_le_bytes());
        encoded.extend(chunk);
    }
    // RFC 1950 chunked Adler-32 (modulo once per 5552 bytes; bit-identical to
    // per-byte reduction while avoiding debug-mode CPU spikes on multi-MiB blobs).
    let (mut a, mut b) = (1_u32, 0_u32);
    for chunk in raw.chunks(5_552) {
        for &byte in chunk {
            a += u32::from(byte);
            b += a;
        }
        a %= 65_521;
        b %= 65_521;
    }
    encoded.extend(((b << 16) | a).to_be_bytes());
    let hex = id.to_string();
    fs::create_dir_all(git_dir.join("objects").join(&hex[..2])).expect("obj dir");
    fs::write(
        git_dir.join("objects").join(&hex[..2]).join(&hex[2..]),
        encoded,
    )
    .expect("loose object");
    id
}

fn write_tree(
    git_dir: &Path,
    format: GitHashAlgorithm,
    mut entries: Vec<(&'static str, String, GitOid)>,
) -> GitOid {
    entries.sort_by(|l, r| l.1.as_bytes().cmp(r.1.as_bytes()));
    let mut body = Vec::new();
    for (mode, name, oid) in entries {
        body.extend_from_slice(mode.as_bytes());
        body.push(b' ');
        body.extend_from_slice(name.as_bytes());
        body.push(0);
        body.extend_from_slice(oid.as_bytes());
    }
    write_loose_object(git_dir, format, GitObjectKind::Tree, "tree", &body)
}

fn write_commit(
    git_dir: &Path,
    format: GitHashAlgorithm,
    tree: GitOid,
    parents: &[GitOid],
    message: &str,
    ts: u64,
) -> GitOid {
    let mut body = format!("tree {tree}\n");
    for parent in parents {
        body.push_str(&format!("parent {parent}\n"));
    }
    body.push_str(&format!(
        "author Fixture <fixture@example.invalid> {ts} +0000\n\
         committer Fixture <fixture@example.invalid> {ts} +0000\n\n{message}\n"
    ));
    write_loose_object(
        git_dir,
        format,
        GitObjectKind::Commit,
        "commit",
        body.as_bytes(),
    )
}

fn init_bare_git_dir(git_dir: &Path, format: GitHashAlgorithm) {
    fs::create_dir_all(git_dir.join("refs/heads")).expect("refs/heads");
    fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").expect("HEAD");
    fs::write(
        git_dir.join("config"),
        match format {
            GitHashAlgorithm::Sha1 => "[core]\nrepositoryformatversion = 0\nbare = true\n",
            GitHashAlgorithm::Sha256 => {
                "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n"
            }
        },
    )
    .expect("config");
}

fn seed_node(node: &OneNode, git_dir: &Path, key: &[u8]) {
    let res = node
        .runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &node.request_context(),
            git_dir,
            OWNER,
            key,
        ))
        .expect("import loose git directory");
    assert!(
        res.commands
            .iter()
            .all(|cmd| matches!(cmd.terminal.outcome, DecisionOutcome::Committed { .. }))
    );
}

fn snapshot_refs_and_objects(
    node: &OneNode,
) -> (BTreeMap<RefName, GitOid>, BTreeMap<GitOid, Vec<u8>>) {
    let materialized = node
        .runtime()
        .block_on(node.materialize_admission())
        .expect("materialize");
    let refs = materialized.snapshot().refs.clone();
    let mut objects = BTreeMap::new();
    for &oid in materialized.selected_closure().closure().objects() {
        let obj = node.read_git_object(oid).expect("read admitted object");
        objects.insert(oid, obj.payload().to_vec());
    }
    (refs, objects)
}

fn place_unreferenced_orphan(
    node: &OneNode,
    object_type: fgit_git_object::ObjectType,
    body: &[u8],
) -> GitOid {
    // Place an unreferenced physical object directly into fabric (simulating a
    // CAS loser or interrupted placement whose bytes landed before refusal).
    match node
        .put_git_object(object_type, body.to_vec())
        .expect("put unreferenced orphan")
    {
        StoredObject::Created(oid) | StoredObject::AlreadyPresent(oid) => oid,
    }
}

/// Advance the real authority stream with a new branch and its native objects.
/// No test-only generation mutation can mature a persisted GC observation.
fn advance_gc_head(node: &OneNode, root: &Path, format: GitHashAlgorithm, ordinal: u32) -> GitOid {
    let git_dir = root.join(format!("gc-progress-{ordinal}"));
    init_bare_git_dir(&git_dir, format);
    let body = format!("GC authority progress {ordinal}\n");
    let blob = write_loose_object(
        &git_dir,
        format,
        GitObjectKind::Blob,
        "blob",
        body.as_bytes(),
    );
    let tree = write_tree(
        &git_dir,
        format,
        vec![("100644", "progress.txt".to_owned(), blob)],
    );
    let commit = write_commit(
        &git_dir,
        format,
        tree,
        &[],
        &format!("GC progress {ordinal}"),
        100 + u64::from(ordinal),
    );
    fs::write(
        git_dir.join(format!("refs/heads/gc-progress-{ordinal}")),
        format!("{commit}\n"),
    )
    .expect("write progress ref");
    seed_node(node, &git_dir, format!("gc-progress-{ordinal}").as_bytes());
    blob
}

#[test]
fn gc_frees_unreachable_bytes_and_preserves_roots_holds_grace_and_concurrent_push() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("gc");
        let (node, config) = open_node(&scratch.0, "node", format);

        let git_dir = scratch.0.join("git");
        init_bare_git_dir(&git_dir, format);
        let b_live = write_loose_object(&git_dir, format, GitObjectKind::Blob, "blob", b"live\n");
        let t_live = write_tree(
            &git_dir,
            format,
            vec![("100644", "live.txt".to_owned(), b_live)],
        );
        let c_live = write_commit(&git_dir, format, t_live, &[], "live commit", 10);
        fs::write(git_dir.join("refs/heads/main"), format!("{c_live}\n")).expect("main ref");
        seed_node(&node, &git_dir, b"gc-seed");
        let pre_gc_snapshot = snapshot_refs_and_objects(&node);

        // Plant 3 unreferenced physical objects:
        // 1. garbage_blob: genuinely unreachable -> must be deleted on --apply
        // 2. held_blob: explicitly held by operator -> must survive
        // 3. raced_blob/tree/commit: initially unreferenced, then committed by a
        //    CONCURRENT PUSH right before GC revalidates -> MUST SURVIVE!
        let garbage_blob =
            place_unreferenced_orphan(&node, fgit_git_object::ObjectType::Blob, &vec![b'G'; 4096]);
        let held_blob =
            place_unreferenced_orphan(&node, fgit_git_object::ObjectType::Blob, &vec![b'H'; 2048]);

        let raced_git = scratch.0.join("raced-git");
        init_bare_git_dir(&raced_git, format);
        let b_raced = write_loose_object(
            &raced_git,
            format,
            GitObjectKind::Blob,
            "blob",
            b"raced-concurrent-push-content\n",
        );
        let t_raced = write_tree(
            &raced_git,
            format,
            vec![("100644", "raced.txt".to_owned(), b_raced)],
        );
        let c_raced = write_commit(&raced_git, format, t_raced, &[], "raced commit", 20);
        fs::write(raced_git.join("refs/heads/raced"), format!("{c_raced}\n")).expect("raced ref");
        // Pre-place b_raced in objects/ before GC marks it as unreferenced!
        let _ = place_unreferenced_orphan(
            &node,
            fgit_git_object::ObjectType::Blob,
            b"raced-concurrent-push-content\n",
        );

        // A lease-versioned stage can be reclaimed only when its owning fabric
        // has no active stage. Legacy and foreign entries have no custody proof.
        let staging_dir = node
            .local_object_file_path(b_live)
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("staging");
        fs::create_dir_all(&staging_dir).expect("staging dir");
        let stale_stage = staging_dir
            .join("leased-v1-00000001-00000000000000000000000000000001-0000000000000001.stage");
        fs::write(&stale_stage, vec![0xAA; 1024]).expect("stale stage");
        let legacy_stage = staging_dir.join("abandoned-crash.stage");
        fs::write(&legacy_stage, b"ownership unknown").expect("legacy stage");
        let stale_bundle_dir = staging_dir.join(".fg-bundle-incremental-deadbeef");
        fs::create_dir_all(&stale_bundle_dir).expect("stale bundle dir");
        fs::write(stale_bundle_dir.join("pack.tmp"), vec![0xBB; 1536]).expect("stale pack");

        let storage_root = node.storage_root().to_path_buf();
        let superseded_packs = storage_root.join("received-packs");
        fs::create_dir_all(&superseded_packs).expect("received-packs");
        fs::write(
            superseded_packs.join("old-pack-0001.pack"),
            vec![0xCC; 2048],
        )
        .expect("superseded pack");
        let old_indexes = storage_root.join("derived-index-generations");
        fs::create_dir_all(&old_indexes).expect("old indexes");
        fs::write(old_indexes.join("gen-0001.idx"), vec![0xDD; 512]).expect("old index");

        // 1. Derived-index accelerator disagreement MUST fail closed before deleting anything!
        let accel_err = node
            .runtime()
            .block_on(node.run_gc_in(
                &node.request_context(),
                NodeGcOptions {
                    apply: true,
                    injected_accelerator_disagreement: Some((b_live, false)),
                    ..NodeGcOptions::default()
                },
            ))
            .expect_err("accelerator disagreement must refuse entire GC page");
        assert!(matches!(
            accel_err,
            StorageMaintenanceRefusal::Gc(GcRefusal::AcceleratorDisagrees { .. })
        ));
        assert!(node.local_object_file_path(garbage_blob).exists());

        // 2. Dry-run (default apply=false) reports reclaimable bytes without deleting anything.
        let dry = node
            .runtime()
            .block_on(node.run_gc_in(&node.request_context(), NodeGcOptions::default()))
            .expect("dry run gc");
        assert!(!dry.apply);
        assert_eq!(dry.total_freed_bytes, 0);
        assert!(dry.total_reclaimable_bytes >= 4096 + 1024);
        assert_eq!(dry.superseded_cache_entries, 0);
        assert_eq!(dry.reclaimable_cache_bytes, 0);
        assert!(node.local_object_file_path(garbage_blob).exists());
        assert!(stale_stage.exists());

        // 3. Active grace window (grace_generations = 1) tombstones unreachable objects without deleting.
        let graced = node
            .runtime()
            .block_on(node.run_gc_in(
                &node.request_context(),
                NodeGcOptions {
                    apply: true,
                    grace_generations: 1,
                    ..NodeGcOptions::default()
                },
            ))
            .expect("grace gc");
        assert!(graced.tombstoned_in_grace >= 1);
        assert_eq!(graced.physically_deleted_objects, 0);
        assert!(node.local_object_file_path(garbage_blob).exists());

        // An earlier grace promise cannot be shortened by setting the next
        // invocation's policy to zero. Mature it through an actual publication.
        advance_gc_head(&node, &scratch.0, format, 99);

        // 4. REAL CONCURRENT PUSH RACE + HOLD TEST:
        //    Right before GC revalidates its first marked candidate, commit `raced_git`
        //    (referencing `b_raced`) into the live node (`H1 -> H2`)!
        //    GC MUST fail closed on the moved authority root rather than continuing to
        //    sweep under H1's stale mark set, and `b_raced` + `held_blob` MUST survive!
        let mut holds = BTreeSet::new();
        holds.insert(held_blob);
        let raced_err = node
            .runtime()
            .block_on(node.run_gc_with_revalidation_hook_in(
                &node.request_context(),
                NodeGcOptions {
                    apply: true,
                    grace_generations: 0,
                    held_objects: holds.clone(),
                    ..NodeGcOptions::default()
                },
                Some(|| {
                    seed_node(&node, &raced_git, b"concurrent-push-during-gc");
                }),
                &mut || true,
            ))
            .expect_err("mid-GC concurrent push must refuse stale-epoch sweep fail-closed");
        assert!(
            matches!(
                raced_err,
                StorageMaintenanceRefusal::Gc(GcRefusal::RootRevalidation(
                    fgit_object_fabric::fabric::StoreRefusal::RetentionRevalidationFailed
                ))
            ),
            "expected RootRevalidation(RetentionRevalidationFailed), got {raced_err:?}"
        );
        assert!(
            node.read_git_object(b_raced).is_ok(),
            "object referenced by concurrent push MUST survive stale-epoch GC refusal!"
        );
        assert!(
            node.local_object_file_path(held_blob).exists(),
            "explicitly held object must survive raced GC pass"
        );

        // 5. Re-running GC at the fresh authority head H2 converges cleanly:
        //    retains `b_raced` + `held_blob` + all live objects, and physically
        //    reclaims unreachable orphans and stages with proven retired custody.
        let garbage_blob_2 =
            place_unreferenced_orphan(&node, fgit_git_object::ObjectType::Blob, &vec![b'Q'; 4096]);
        let applied = node
            .runtime()
            .block_on(node.run_gc_in(
                &node.request_context(),
                NodeGcOptions {
                    apply: true,
                    grace_generations: 0,
                    held_objects: holds,
                    ..NodeGcOptions::default()
                },
            ))
            .expect("retry gc at fresh authority head succeeds");

        assert!(applied.retention_root_published);
        assert!(applied.physically_deleted_objects >= 1);
        assert!(applied.total_freed_bytes >= 4096);
        assert!(
            !node.local_object_file_path(garbage_blob).exists()
                && !node.local_object_file_path(garbage_blob_2).exists(),
            "unreachable garbage objects must be physically deleted"
        );
        assert!(
            node.local_object_file_path(held_blob).exists(),
            "explicitly held object must survive GC"
        );
        assert!(
            node.read_git_object(b_raced).is_ok(),
            "object referenced by concurrent push MUST survive GC!"
        );
        assert!(
            !stale_stage.exists(),
            "lease-versioned abandoned staging residue must be reclaimed"
        );
        assert!(
            legacy_stage.exists() && stale_bundle_dir.join("pack.tmp").exists(),
            "a suggestive filename does not prove that custody was abandoned"
        );
        assert!(
            superseded_packs.join("old-pack-0001.pack").exists()
                && old_indexes.join("gen-0001.idx").exists(),
            "unknown cache entries require their owning store's eviction protocol"
        );

        // Verify live objects & refs remain 100% intact after reopen and full bundle export!
        node.shutdown().expect("shutdown");
        let reopened = reopen_node(&config);
        let (_, full_bundle) = reopened
            .runtime()
            .block_on(reopened.export_full_git_bundle_in(
                &reopened.request_context(),
                &RefVisibility::new(),
                None,
            ))
            .expect("full bundle export after GC must succeed cleanly");
        assert!(!full_bundle.bytes().is_empty());
        for (oid, body) in &pre_gc_snapshot.1 {
            assert_eq!(
                reopened
                    .read_git_object(*oid)
                    .expect("live object survives")
                    .payload(),
                body.as_slice()
            );
        }
        assert!(reopened.read_git_object(b_raced).is_ok());
        reopened.shutdown().expect("shutdown reopened");
    }
}

#[cfg(unix)]
#[test]
fn gc_grace_matures_across_real_authority_changes_and_restart_without_resetting() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("gc-grace-restart");
        let (node, config) = open_node(&scratch.0, "node", format);
        let orphan =
            place_unreferenced_orphan(&node, fgit_git_object::ObjectType::Blob, &vec![b'O'; 8192]);
        let state_path = node.maintenance_root().join("gc-grace.v1");
        let options = NodeGcOptions {
            apply: true,
            grace_generations: 2,
            ..NodeGcOptions::default()
        };
        let first = node
            .runtime()
            .block_on(node.run_gc_in(&node.request_context(), options.clone()))
            .expect("first durable grace observation");
        assert_eq!(first.physically_deleted_objects, 0);
        assert_eq!(first.tombstoned_in_grace, 1);
        let original_state = fs::read(&state_path).expect("persisted grace snapshot");

        let repeated = node
            .runtime()
            .block_on(node.run_gc_in(&node.request_context(), options.clone()))
            .expect("repeat at the same authority generation");
        assert_eq!(repeated.generation, first.generation);
        assert_eq!(repeated.physically_deleted_objects, 0);
        assert_eq!(fs::read(&state_path).unwrap(), original_state);

        let shorter = node
            .runtime()
            .block_on(node.run_gc_in(
                &node.request_context(),
                NodeGcOptions {
                    apply: true,
                    ..NodeGcOptions::default()
                },
            ))
            .expect("a shorter new policy retains the existing grace promise");
        assert_eq!(shorter.tombstoned_in_grace, 1);
        assert_eq!(shorter.physically_deleted_objects, 0);
        assert_eq!(fs::read(&state_path).unwrap(), original_state);

        let live_one = advance_gc_head(&node, &scratch.0, format, 1);
        let live_two = advance_gc_head(&node, &scratch.0, format, 2);
        let canonical_before = snapshot_refs_and_objects(&node);
        node.shutdown().expect("stop before GC restart");
        let reopened = reopen_node(&config);
        let dry = reopened
            .runtime()
            .block_on(reopened.run_gc_in(
                &reopened.request_context(),
                NodeGcOptions {
                    apply: false,
                    ..options.clone()
                },
            ))
            .expect("dry-run reuses mature observation after reopening");
        assert_eq!(dry.generation, first.generation + 2);
        assert_eq!(dry.tombstoned_in_grace, 0);
        assert_eq!(dry.physically_deleted_objects, 0);
        assert!(dry.reclaimable_object_bytes >= 8192);
        assert!(reopened.local_object_file_path(orphan).exists());
        assert_eq!(
            fs::read(&state_path).unwrap(),
            original_state,
            "dry-run cannot rewrite the saved basis or retire the observation"
        );

        let applied = reopened
            .runtime()
            .block_on(reopened.run_gc_in(&reopened.request_context(), options))
            .expect("the original grace horizon now permits reclamation");
        assert_eq!(applied.physically_deleted_objects, 1);
        assert!(applied.freed_object_bytes >= 8192);
        assert!(!reopened.local_object_file_path(orphan).exists());
        assert!(reopened.read_git_object(live_one).is_ok());
        assert!(reopened.read_git_object(live_two).is_ok());
        assert_eq!(snapshot_refs_and_objects(&reopened), canonical_before);
        reopened.shutdown().expect("close reopened node");
    }
}

#[cfg(unix)]
#[test]
fn gc_hold_and_replaced_placement_each_require_a_new_grace_observation() {
    use std::os::unix::fs::MetadataExt;

    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("gc-grace-placement");
        let (node, _) = open_node(&scratch.0, "node", format);
        let held_body = b"an explicit hold retires its old unreachable observation";
        let replacement_body = b"same Git identity, distinct physical placement";
        let held = place_unreferenced_orphan(&node, fgit_git_object::ObjectType::Blob, held_body);
        let replaced =
            place_unreferenced_orphan(&node, fgit_git_object::ObjectType::Blob, replacement_body);
        let options = NodeGcOptions {
            apply: true,
            grace_generations: 2,
            ..NodeGcOptions::default()
        };
        let first = node
            .runtime()
            .block_on(node.run_gc_in(&node.request_context(), options.clone()))
            .expect("mark both orphan placements");
        assert_eq!(first.tombstoned_in_grace, 2);
        let live_one = advance_gc_head(&node, &scratch.0, format, 1);
        let held_report = node
            .runtime()
            .block_on(node.run_gc_in(
                &node.request_context(),
                NodeGcOptions {
                    held_objects: BTreeSet::from([held]),
                    ..options.clone()
                },
            ))
            .expect("hold clears the older observation");
        assert_eq!(held_report.generation, first.generation + 1);
        assert_eq!(held_report.tombstoned_in_grace, 1);
        assert!(node.local_object_file_path(held).exists());

        // Keep the original inode allocated so a same-OID replacement is
        // deterministically a different placement, without relying on clocks.
        let placement_path = node.local_object_file_path(replaced);
        let original_metadata = fs::metadata(&placement_path).unwrap();
        let retired_path = scratch.0.join("retired-placement");
        fs::rename(&placement_path, &retired_path)
            .expect("retain original placement outside fabric");
        let same_oid =
            place_unreferenced_orphan(&node, fgit_git_object::ObjectType::Blob, replacement_body);
        assert_eq!(same_oid, replaced);
        assert_ne!(
            fs::metadata(&placement_path).unwrap().ino(),
            original_metadata.ino()
        );
        let remarked = node
            .runtime()
            .block_on(node.run_gc_in(&node.request_context(), options.clone()))
            .expect("released hold and replacement start fresh observations");
        assert_eq!(remarked.tombstoned_in_grace, 2);
        assert_eq!(remarked.physically_deleted_objects, 0);

        let live_two = advance_gc_head(&node, &scratch.0, format, 2);
        let old_horizon = node
            .runtime()
            .block_on(node.run_gc_in(&node.request_context(), options.clone()))
            .expect("the old observation horizon cannot reclaim either new observation");
        assert_eq!(old_horizon.generation, first.generation + 2);
        assert_eq!(old_horizon.tombstoned_in_grace, 2);
        assert_eq!(old_horizon.physically_deleted_objects, 0);
        assert!(node.read_git_object(held).is_ok());
        assert!(node.read_git_object(replaced).is_ok());

        let live_three = advance_gc_head(&node, &scratch.0, format, 3);
        let applied = node
            .runtime()
            .block_on(node.run_gc_in(&node.request_context(), options))
            .expect("both fresh grace windows mature");
        assert_eq!(applied.physically_deleted_objects, 2);
        assert!(!node.local_object_file_path(held).exists());
        assert!(!node.local_object_file_path(replaced).exists());
        assert!(retired_path.exists(), "GC owns only its fabric placements");
        for live in [live_one, live_two, live_three] {
            assert!(node.read_git_object(live).is_ok());
        }
        node.shutdown().expect("close node");
    }
}

#[cfg(unix)]
#[test]
fn gc_truncated_grace_snapshot_refuses_before_deletion_and_original_snapshot_recovers() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("gc-grace-corrupt");
        let (node, _) = open_node(&scratch.0, "node", format);
        let orphan = place_unreferenced_orphan(
            &node,
            fgit_git_object::ObjectType::Blob,
            b"must survive a corrupt grace snapshot",
        );
        let options = NodeGcOptions {
            apply: true,
            grace_generations: 1,
            ..NodeGcOptions::default()
        };
        node.runtime()
            .block_on(node.run_gc_in(&node.request_context(), options.clone()))
            .expect("durable initial observation");
        let state_path = node.maintenance_root().join("gc-grace.v1");
        let valid_state = fs::read(&state_path).unwrap();
        let live = advance_gc_head(&node, &scratch.0, format, 1);
        let canonical_before = snapshot_refs_and_objects(&node);
        fs::write(&state_path, &valid_state[..valid_state.len() - 7])
            .expect("plant a truncated persisted snapshot");
        let refused = node
            .runtime()
            .block_on(node.run_gc_in(&node.request_context(), options.clone()))
            .expect_err("truncated observations cannot authorize reclaiming bytes");
        assert!(
            matches!(refused, StorageMaintenanceRefusal::InvalidQuery(_)),
            "{refused:?}"
        );
        assert!(node.read_git_object(orphan).is_ok());
        assert_eq!(snapshot_refs_and_objects(&node), canonical_before);

        // The exact original snapshot is the permitted twin; no fixture
        // regeneration or changed horizon is needed to recover normal GC.
        fs::write(&state_path, valid_state).expect("restore original snapshot bytes");
        let applied = node
            .runtime()
            .block_on(node.run_gc_in(&node.request_context(), options))
            .expect("original authenticated-basis observation permits the matured sweep");
        assert_eq!(applied.physically_deleted_objects, 1);
        assert!(!node.local_object_file_path(orphan).exists());
        assert!(node.read_git_object(live).is_ok());
        assert_eq!(snapshot_refs_and_objects(&node), canonical_before);
        node.shutdown().expect("close node");
    }
}

#[test]
fn raptorq_protect_detects_planted_corruption_repairs_with_erased_symbols_and_refuses_stale_authority()
 {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("raptorq-repair");
        let (node, config) = open_node(&scratch.0, "node", format);

        let git_dir = scratch.0.join("git");
        init_bare_git_dir(&git_dir, format);
        let b1 = write_loose_object(
            &git_dir,
            format,
            GitObjectKind::Blob,
            "blob",
            b"protected-file-alpha\n".repeat(40).as_slice(),
        );
        let b2 = write_loose_object(
            &git_dir,
            format,
            GitObjectKind::Blob,
            "blob",
            b"protected-file-beta\n".repeat(40).as_slice(),
        );
        let tree = write_tree(
            &git_dir,
            format,
            vec![
                ("100644", "alpha.txt".to_owned(), b1),
                ("100644", "beta.txt".to_owned(), b2),
            ],
        );
        let commit = write_commit(&git_dir, format, tree, &[], "protected commit", 30);
        fs::write(git_dir.join("refs/heads/main"), format!("{commit}\n")).expect("main");
        seed_node(&node, &git_dir, b"protect-seed");
        let original_snapshot = snapshot_refs_and_objects(&node);

        // 1. Protect eligible objects with fgit-raptorq DUR-016 / microsegment_v1.
        let protected = node
            .runtime()
            .block_on(node.protect_raptorq_microsegments_in(
                &node.request_context(),
                RaptorProtectOptions::default(),
            ))
            .expect("raptorq protect");
        assert_eq!(protected.durable_class, "DUR-016");
        assert_eq!(protected.coding_profile, "microsegment_v1");
        assert_eq!(protected.objects_protected, 4);
        assert!(protected.microsegments_created >= 1);

        // Close and reopen node to prove persisted RaptorQ symbols survive restart!
        node.shutdown().expect("shutdown before corruption");
        let node = reopen_node(&config);

        // 2. Plant BOTH bit-flip corruption (b1) AND complete deletion (b2) on disk!
        let b1_path = node.local_object_file_path(b1);
        let mut damaged = fs::read(&b1_path).expect("read b1 file");
        let last = damaged.len() - 1;
        damaged[last] ^= 0xFF;
        fs::write(&b1_path, damaged).expect("plant bit-flip on b1");
        let b2_path = node.local_object_file_path(b2);
        fs::remove_file(&b2_path).expect("delete b2 file");

        // Verify `fg scrub`'s engine detects the planted corruption!
        let scrub_before =
            node.runtime()
                .block_on(node.scrub_selected_objects_local_in(
                    &node.request_context(),
                    ScrubQuery::default(),
                ))
                .expect("scrub detects corruption");
        assert!(
            scrub_before.findings().len() >= 2,
            "scrub must detect both bit-flipped b1 and missing b2"
        );

        // 3. Dry-run repair detects suspects & verifies quarantine decode WITHOUT touching disk.
        let dry_repair = node
            .runtime()
            .block_on(
                node.scrub_and_repair_in(&node.request_context(), NodeRepairOptions::default()),
            )
            .expect("dry-run repair");
        assert!(!dry_repair.apply);
        assert!(dry_repair.health.suspect_targets >= 1);
        assert!(dry_repair.dry_run_repairable_targets >= 1);
        assert_eq!(dry_repair.objects_repaired, 0);
        assert!(node.read_git_object(b1).is_err());
        assert!(node.read_git_object(b2).is_err());

        // 4. Stale-authority repair REFUSAL (head moves mid-repair before revalidate!).
        let stale_git = scratch.0.join("stale-move");
        init_bare_git_dir(&stale_git, format);
        let stale_repair = node
            .runtime()
            .block_on(node.scrub_and_repair_with_revalidation_hook_in(
                &node.request_context(),
                NodeRepairOptions {
                    apply: true,
                    ..NodeRepairOptions::default()
                },
                Some(|| {
                    let sess = LoopbackReceiveSession::authenticated(
                        OWNER,
                        IdempotencyKey::new(b"move-head-mid-repair".to_vec()).unwrap(),
                    );
                    let _ = node
                        .runtime()
                        .block_on(node.admit_branch_updates_durable_in(
                            &node.request_context(),
                            &sess,
                            &[RefCommand {
                                name: RefName::try_new(b"refs/heads/moved").unwrap(),
                                expected_old: ExpectedOld::Absent,
                                proposed_new: ProposedNew::Update(commit),
                                force: false,
                            }],
                            Default::default(),
                        ))
                        .expect("advance authority head mid-repair");
                }),
                &mut || true,
            ))
            .expect_err("a moved head cannot produce a complete current repair report");
        assert!(matches!(
            stale_repair,
            StorageMaintenanceRefusal::StaleAuthorityBasis { expected, current }
                if expected == protected.authority_head && current != expected
        ));
        assert!(
            fs::read_to_string(node.maintenance_root().join("health.log"))
                .unwrap()
                .contains("AuthorityHeadMoved")
        );
        assert!(node.read_git_object(b1).is_err());
        assert!(node.read_git_object(b2).is_err());

        // Also passing old head as --expected-head refuses with StaleAuthorityBasis!
        let stale_pin = node
            .runtime()
            .block_on(node.scrub_and_repair_in(
                &node.request_context(),
                NodeRepairOptions {
                    apply: true,
                    expected_head: Some(protected.authority_head),
                    ..NodeRepairOptions::default()
                },
            ))
            .expect_err("stale expected_head must refuse");
        assert!(matches!(
            stale_pin,
            StorageMaintenanceRefusal::StaleAuthorityBasis { .. }
        ));

        // 5. Permitted twin WITH erasure drill (drop 3 source symbols so RaptorQ repair
        //    symbols MUST reconstruct the bytes!) restores both objects atomically!
        let repaired = node
            .runtime()
            .block_on(node.scrub_and_repair_in(
                &node.request_context(),
                NodeRepairOptions {
                    apply: true,
                    drop_source_symbols_for_drill: 3,
                    ..NodeRepairOptions::default()
                },
            ))
            .expect("permitted repair restores objects");
        assert!(repaired.health.repairs_published >= 1);
        assert_eq!(repaired.objects_repaired, 2);

        // Both objects now verify cleanly & `fg scrub` reports ZERO findings!
        let scrub_after =
            node.runtime()
                .block_on(node.scrub_selected_objects_local_in(
                    &node.request_context(),
                    ScrubQuery::default(),
                ))
                .expect("scrub after repair");
        assert!(
            scrub_after.findings().is_empty(),
            "scrub must pass with zero findings after RaptorQ repair"
        );
        for (oid, expected_body) in &original_snapshot.1 {
            assert_eq!(
                node.read_git_object(*oid)
                    .expect("restored object")
                    .payload(),
                expected_body.as_slice()
            );
        }
        node.shutdown().expect("shutdown");
    }
}

#[test]
fn compaction_cancellation_and_post_gc_restore_preserve_byte_identical_clone() {
    let format = GitHashAlgorithm::Sha1;
    let scratch = Scratch::new("compact-crash");
    let (node, config) = open_node(&scratch.0, "node", format);

    let git_dir = scratch.0.join("git");
    init_bare_git_dir(&git_dir, format);
    let b_small = write_loose_object(&git_dir, format, GitObjectKind::Blob, "blob", b"small\n");
    let b_oversized = write_loose_object(
        &git_dir,
        format,
        GitObjectKind::Blob,
        "blob",
        &vec![b'Z'; 12 * 1024],
    );
    let tree = write_tree(
        &git_dir,
        format,
        vec![
            ("100644", "oversized.bin".to_owned(), b_oversized),
            ("100644", "small.txt".to_owned(), b_small),
        ],
    );
    let commit = write_commit(&git_dir, format, tree, &[], "mixed size commit", 40);
    fs::write(git_dir.join("refs/heads/main"), format!("{commit}\n")).expect("main");
    seed_node(&node, &git_dir, b"compact-seed");

    let (_, bundle_before) = node
        .runtime()
        .block_on(node.export_full_git_bundle_in(
            &node.request_context(),
            &RefVisibility::new(),
            None,
        ))
        .expect("bundle before maintenance");

    // 1. Cancellation at GC / repair / compaction boundaries fails closed cleanly.
    let gc_cancel = node
        .runtime()
        .block_on(node.run_gc_controlled_in(
            &node.request_context(),
            NodeGcOptions {
                apply: true,
                ..NodeGcOptions::default()
            },
            &mut || false,
        ))
        .expect_err("cancelled gc");
    assert!(matches!(gc_cancel, StorageMaintenanceRefusal::Cancelled));

    let repair_cancel = node
        .runtime()
        .block_on(node.scrub_and_repair_controlled_in(
            &node.request_context(),
            NodeRepairOptions {
                apply: true,
                ..NodeRepairOptions::default()
            },
            &mut || false,
        ))
        .expect_err("cancelled repair");
    assert!(matches!(
        repair_cancel,
        StorageMaintenanceRefusal::Cancelled
    ));

    let compact_cancel = node
        .runtime()
        .block_on(node.compact_segments_controlled_in(
            &node.request_context(),
            NodeCompactionOptions {
                apply: true,
                ..NodeCompactionOptions::default()
            },
            &mut || false,
        ))
        .expect_err("cancelled compaction");
    assert!(matches!(
        compact_cancel,
        StorageMaintenanceRefusal::Cancelled
    ));

    // 2. Protect, plant corruption, GC orphans, run maintenance cycle so both
    //    orphan GC and RaptorQ erasure repair are verified before loose objects
    //    are compacted into durable segments.
    let _ = node
        .runtime()
        .block_on(node.protect_raptorq_microsegments_in(
            &node.request_context(),
            RaptorProtectOptions::default(),
        ))
        .expect("protect");
    let _orphan = place_unreferenced_orphan(
        &node,
        fgit_git_object::ObjectType::Blob,
        b"orphan-to-reclaim-before-restore",
    );
    fs::remove_file(node.local_object_file_path(b_small)).expect("delete b_small");

    let cycle = node
        .runtime()
        .block_on(node.run_maintenance_cycle_controlled_in(
            &node.request_context(),
            NodeGcOptions {
                apply: true,
                ..NodeGcOptions::default()
            },
            NodeRepairOptions {
                apply: true,
                ..NodeRepairOptions::default()
            },
            &mut || true,
        ))
        .expect("maintenance cycle converges");
    assert_eq!(cycle.gc.physically_deleted_objects, 1);
    assert_eq!(cycle.repair.objects_repaired, 1);

    // 3. Dry-run and --apply root-last compaction verify LogicalEquivalenceProof,
    //    SourceOutputTotalityMap, multi-tier packing (12 KiB blob now fits Tier 1),
    //    authority publication, and GC loose reclamation!
    let dry_compact = node
        .runtime()
        .block_on(
            node.compact_segments_in(&node.request_context(), NodeCompactionOptions::default()),
        )
        .expect("dry compaction");
    assert!(!dry_compact.apply);
    assert!(!dry_compact.publication.published);
    assert!(dry_compact.logical_equivalence_verified);
    assert_eq!(dry_compact.objects_packed, 4);
    assert_eq!(dry_compact.objects_documented_oversized, 0);
    assert_eq!(dry_compact.totality_entries, 4);

    let applied_compact = node
        .runtime()
        .block_on(node.compact_segments_in(
            &node.request_context(),
            NodeCompactionOptions {
                apply: true,
                ..NodeCompactionOptions::default()
            },
        ))
        .expect("apply compaction");
    assert_eq!(applied_compact.generation_id, dry_compact.generation_id);
    assert!(applied_compact.publication.published);
    assert!(applied_compact.publication.durable);
    assert!(applied_compact.successor_head.is_some());

    let post_compact_gc = node
        .runtime()
        .block_on(node.run_gc_in(
            &node.request_context(),
            NodeGcOptions {
                apply: true,
                ..NodeGcOptions::default()
            },
        ))
        .expect("post-compaction loose reclaim gc");
    assert_eq!(post_compact_gc.reclaimed_compacted_loose_objects, 4);
    assert!(!node.local_object_file_path(b_small).exists());
    assert!(!node.local_object_file_path(b_oversized).exists());

    node.shutdown().expect("shutdown");
    let reopened = reopen_node(&config);
    let (_, bundle_after) = reopened
        .runtime()
        .block_on(reopened.export_full_git_bundle_in(
            &reopened.request_context(),
            &RefVisibility::new(),
            None,
        ))
        .expect("bundle after GC + repair + compaction");
    assert_eq!(
        bundle_after.bytes(),
        bundle_before.bytes(),
        "restore after GC + RaptorQ repair + compaction must yield a byte-identical bundle"
    );
    reopened.shutdown().expect("shutdown reopened");
}

#[test]
fn storage_amplification_and_repair_vs_replication_cost_measured_honestly() {
    let format = GitHashAlgorithm::Sha1;
    let scratch = Scratch::new("amplification");

    // Workload A: 30 small Git objects (~300 B each, ~9 KiB total) packed into microsegments.
    let (node_packed, _) = open_node(&scratch.0, "packed", format);
    let git_packed = scratch.0.join("git-packed");
    init_bare_git_dir(&git_packed, format);
    let mut entries = Vec::new();
    for i in 0..30_u32 {
        let content =
            format!("module_{i:02} content line for raptorq amplification study\n").repeat(6);
        let oid = write_loose_object(
            &git_packed,
            format,
            GitObjectKind::Blob,
            "blob",
            content.as_bytes(),
        );
        entries.push(("100644", format!("f_{i:02}.rs"), oid));
    }
    let tree = write_tree(&git_packed, format, entries);
    let commit = write_commit(&git_packed, format, tree, &[], "30 small files", 50);
    fs::write(git_packed.join("refs/heads/main"), format!("{commit}\n")).expect("main");
    seed_node(&node_packed, &git_packed, b"amp-packed");

    let t0 = Instant::now();
    let prot_a = node_packed
        .runtime()
        .block_on(node_packed.protect_raptorq_microsegments_in(
            &node_packed.request_context(),
            RaptorProtectOptions::default(),
        ))
        .expect("protect workload A");
    let protect_a_us = t0.elapsed().as_micros();
    assert!(
        prot_a.coding_beats_triple_replica,
        "packed microsegments ({} B symbols) must beat 3x replication ({} B)",
        prot_a.raptorq_symbol_bytes, prot_a.triple_replica_bytes
    );

    // Measure actual RaptorQ repair wall latency on 1 deleted blob.
    let victim = node_packed
        .runtime()
        .block_on(node_packed.materialize_admission())
        .unwrap()
        .selected_closure()
        .closure()
        .objects()
        .iter()
        .next()
        .copied()
        .unwrap();
    fs::remove_file(node_packed.local_object_file_path(victim)).expect("remove victim");
    let t_rep = Instant::now();
    let rep_a = node_packed
        .runtime()
        .block_on(node_packed.scrub_and_repair_in(
            &node_packed.request_context(),
            NodeRepairOptions {
                apply: true,
                drop_source_symbols_for_drill: 2,
                ..NodeRepairOptions::default()
            },
        ))
        .expect("repair workload A");
    let repair_a_us = t_rep.elapsed().as_micros();
    assert_eq!(rep_a.objects_repaired, 1);

    // Workload B (Honest Negative Case): 1 tiny 64-byte object + 1 oversized 16 KiB object.
    let (node_tiny, _) = open_node(&scratch.0, "tiny", format);
    let git_tiny = scratch.0.join("git-tiny");
    init_bare_git_dir(&git_tiny, format);
    let b_tiny = write_loose_object(&git_tiny, format, GitObjectKind::Blob, "blob", &[b'x'; 64]);
    let b_large = write_loose_object(
        &git_tiny,
        format,
        GitObjectKind::Blob,
        "blob",
        &vec![b'L'; 16 * 1024],
    );
    let t_tiny = write_tree(
        &git_tiny,
        format,
        vec![
            ("100644", "large.bin".to_owned(), b_large),
            ("100644", "tiny.bin".to_owned(), b_tiny),
        ],
    );
    let c_tiny = write_commit(&git_tiny, format, t_tiny, &[], "tiny+large", 60);
    fs::write(git_tiny.join("refs/heads/main"), format!("{c_tiny}\n")).expect("main");
    seed_node(&node_tiny, &git_tiny, b"amp-tiny");
    let prot_b = node_tiny
        .runtime()
        .block_on(node_tiny.protect_raptorq_microsegments_in(
            &node_tiny.request_context(),
            RaptorProtectOptions::default(),
        ))
        .expect("protect workload B");
    assert_eq!(prot_b.objects_oversized_skipped, 1);
    assert!(
        !prot_b.coding_beats_triple_replica,
        "tiny single-segment fixed 8x128B repair overhead honestly exceeds 3x replication"
    );

    println!(
        "maint.bench workload=packed_30x300B raw_bytes={} microseg_bytes={} raptorq_symbol_bytes={} persisted_bytes={} triple_replica_bytes={} amp_per_mille={} beats_3x={} protect_us={} repair_us={}",
        prot_a.raw_object_bytes,
        prot_a.microsegment_bytes,
        prot_a.raptorq_symbol_bytes,
        prot_a.persisted_bundle_bytes,
        prot_a.triple_replica_bytes,
        prot_a.coding_amplification_per_mille,
        prot_a.coding_beats_triple_replica,
        protect_a_us,
        repair_a_us,
    );
    println!(
        "maint.bench workload=tiny_plus_16KiB_negative raw_bytes={} microseg_bytes={} raptorq_symbol_bytes={} persisted_bytes={} triple_replica_bytes={} amp_per_mille={} beats_3x={} oversized_skipped={}",
        prot_b.raw_object_bytes,
        prot_b.microsegment_bytes,
        prot_b.raptorq_symbol_bytes,
        prot_b.persisted_bundle_bytes,
        prot_b.triple_replica_bytes,
        prot_b.coding_amplification_per_mille,
        prot_b.coding_beats_triple_replica,
        prot_b.objects_oversized_skipped,
    );

    node_packed.shutdown().expect("shutdown");
    node_tiny.shutdown().expect("shutdown");
}

#[test]
fn gc_cancellation_during_revalidation_prevents_the_pending_unlink() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("gc-cancel-before-unlink");
        let (node, _) = open_node(&scratch.0, "node", format);
        let orphan = place_unreferenced_orphan(
            &node,
            fgit_git_object::ObjectType::Blob,
            b"cancellation must preserve this pending placement",
        );
        let live = std::cell::Cell::new(true);
        let result = node
            .runtime()
            .block_on(node.run_gc_with_revalidation_hook_in(
                &node.request_context(),
                NodeGcOptions {
                    apply: true,
                    ..NodeGcOptions::default()
                },
                Some(|| live.set(false)),
                &mut || live.get(),
            ));
        assert!(matches!(result, Err(StorageMaintenanceRefusal::Cancelled)));
        assert!(node.read_git_object(orphan).is_ok());
        node.shutdown().expect("shutdown after cancelled GC");
    }
}

#[cfg(unix)]
#[test]
fn gc_refuses_a_tombstone_log_alias_without_corrupting_retained_bytes() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("gc-log-alias");
        let (node, _) = open_node(&scratch.0, "node", format);
        let retained = advance_gc_head(&node, &scratch.0, format, 1);
        let orphan = place_unreferenced_orphan(
            &node,
            fgit_git_object::ObjectType::Blob,
            b"an orphan cannot redirect a diagnostic write into retained bytes",
        );
        let before = snapshot_refs_and_objects(&node);
        fs::create_dir_all(node.maintenance_root()).unwrap();
        let log = node.maintenance_root().join("tombstones.log");
        std::os::unix::fs::symlink(node.local_object_file_path(retained), &log).unwrap();
        let options = NodeGcOptions {
            apply: true,
            ..NodeGcOptions::default()
        };
        let refused = node
            .runtime()
            .block_on(node.run_gc_in(&node.request_context(), options.clone()));
        assert!(matches!(
            refused,
            Err(StorageMaintenanceRefusal::Gc(
                GcRefusal::AuthorityEvidenceUnavailable
            ))
        ));
        assert_eq!(snapshot_refs_and_objects(&node), before);
        assert!(node.read_git_object(orphan).is_ok());
        assert!(fs::symlink_metadata(&log).unwrap().file_type().is_symlink());

        fs::remove_file(&log).unwrap();
        let recovered = node
            .runtime()
            .block_on(node.run_gc_in(&node.request_context(), options))
            .expect("ordinary log custody restores the same GC operation");
        assert_eq!(recovered.physically_deleted_objects, 1);
        assert_eq!(snapshot_refs_and_objects(&node), before);
        node.shutdown()
            .expect("shutdown after rejecting redirected log");
    }
}

#[cfg(unix)]
#[test]
fn gc_through_an_operator_selected_storage_root_alias_keeps_owned_path_checks() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("gc-selected-root-alias");
        let (node, _) = open_node(&scratch.0, "physical", format);
        let orphan = place_unreferenced_orphan(
            &node,
            fgit_git_object::ObjectType::Blob,
            b"an operator-selected root alias preserves ordinary GC",
        );
        let physical_object = node.local_object_file_path(orphan);
        node.shutdown().unwrap();
        let alias = scratch.0.join("selected");
        std::os::unix::fs::symlink(scratch.0.join("physical"), &alias).unwrap();
        let alias_config = NodeConfig::new(alias.clone(), TENANT, REPO)
            .with_object_format(format)
            .with_worker_threads(2);
        let reopened = reopen_node(&alias_config);
        let applied = reopened
            .runtime()
            .block_on(reopened.run_gc_in(
                &reopened.request_context(),
                NodeGcOptions {
                    apply: true,
                    ..NodeGcOptions::default()
                },
            ))
            .expect("GC anchors managed paths beneath the selected storage root");
        assert_eq!(applied.physically_deleted_objects, 1);
        assert!(!physical_object.exists());
        assert!(alias.is_symlink());
        assert!(scratch.0.join("physical/maintenance/gc-grace.v1").is_file());
        assert!(
            scratch
                .0
                .join("physical/maintenance/tombstones.log")
                .is_file()
        );
        reopened.shutdown().unwrap();
    }
}

#[test]
fn gc_runs_natively_async_without_nested_block_on_alongside_concurrent_reads() {
    let scratch = Scratch::new("gc-native-async");
    let (node, _) = open_node(&scratch.0, "node", GitHashAlgorithm::Sha256);

    let git_dir = scratch.0.join("git");
    init_bare_git_dir(&git_dir, GitHashAlgorithm::Sha256);
    let b1 = write_loose_object(
        &git_dir,
        GitHashAlgorithm::Sha256,
        GitObjectKind::Blob,
        "blob",
        b"async-gc-blob\n",
    );
    let t1 = write_tree(
        &git_dir,
        GitHashAlgorithm::Sha256,
        vec![("100644", "a.txt".to_owned(), b1)],
    );
    let c1 = write_commit(
        &git_dir,
        GitHashAlgorithm::Sha256,
        t1,
        &[],
        "async seed",
        10,
    );
    fs::write(git_dir.join("refs/heads/main"), format!("{c1}\n")).expect("main");
    seed_node(&node, &git_dir, b"async-seed");

    let orphan = place_unreferenced_orphan(
        &node,
        fgit_git_object::ObjectType::Blob,
        b"async-orphan-to-reclaim\n",
    );

    // Run GC directly inside an async block on the Asupersync runtime (zero nested block_on)
    // followed immediately by an async materialize_admission_in on the same runtime invocation.
    let (gc_report, post_count) = node.runtime().block_on(async {
        let req = node.request_context();
        let report = node
            .run_gc_in(
                &req,
                NodeGcOptions {
                    apply: true,
                    ..NodeGcOptions::default()
                },
            )
            .await
            .expect("native async gc succeeds");
        let mat = node
            .materialize_admission_in(&req)
            .await
            .expect("concurrent/subsequent async read succeeds");
        (report, mat.selected_closure().closure().objects().len())
    });
    assert_eq!(gc_report.physically_deleted_objects, 1);
    assert!(!node.local_object_file_path(orphan).exists());
    assert_eq!(post_count, 3);
    node.shutdown().expect("shutdown");
}

#[test]
fn gc_reclaims_superseded_ancestry_generations_while_retaining_live_and_unknown_files() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("ancestry-gc-retention");
        let git_dir = scratch.0.join("src.git");
        init_bare_git_dir(&git_dir, format);
        let b1 = write_loose_object(
            &git_dir,
            format,
            GitObjectKind::Blob,
            "blob",
            b"v1 ancestry payload\n",
        );
        let t1 = write_tree(&git_dir, format, vec![("100644", "a.txt".to_owned(), b1)]);
        let c1 = write_commit(&git_dir, format, t1, &[], "first", 10);
        fs::write(git_dir.join("refs/heads/main"), format!("{c1}\n")).expect("main");

        let config = NodeConfig::new(scratch.0.join("node"), TENANT, REPO)
            .with_object_format(format)
            .with_worker_threads(2)
            .with_persistent_graph_ancestry(true);
        let (mut node, _) = OneNode::init(config).expect("init");
        let head = node
            .runtime()
            .block_on(node.authenticate_authority_head())
            .expect("head");
        node.bring_into_service(head.receipt().generation())
            .expect("bring into service");
        seed_node(&node, &git_dir, b"seed-h1");

        let h1_status = node
            .runtime()
            .block_on(node.build_graph_ancestry_index_in(&node.request_context()))
            .expect("build h1 ancestry");
        assert!(h1_status.index_path.is_file());

        // Advance canonical head H1 -> H2, protect with RaptorQ, publish
        // root-last compaction (H2 -> H3), and build live ancestry at H3 so H1
        // is superseded while live H3 ancestry and active compacted segments stay intact.
        advance_gc_head(&node, &scratch.0, format, 1);
        let protected = node
            .runtime()
            .block_on(node.protect_raptorq_microsegments_in(
                &node.request_context(),
                RaptorProtectOptions::default(),
            ))
            .expect("protect live closure");
        assert!(protected.microsegments_created >= 1);
        let compacted = node
            .runtime()
            .block_on(node.compact_segments_in(
                &node.request_context(),
                NodeCompactionOptions {
                    apply: true,
                    ..NodeCompactionOptions::default()
                },
            ))
            .expect("compact live closure");
        assert!(compacted.output_segments >= 1);
        assert!(compacted.publication.published && compacted.publication.durable);

        let h2_status = node
            .runtime()
            .block_on(node.build_graph_ancestry_index_in(&node.request_context()))
            .expect("build post-compaction ancestry");
        assert!(h2_status.index_path.is_file());
        assert_ne!(h1_status.index_path, h2_status.index_path);

        let derived_dir = h1_status
            .index_path
            .parent()
            .expect("derived-index-generations dir");
        let unknown_idx = derived_dir.join("unknown-foreign.idx");
        fs::write(&unknown_idx, b"unknown index file").expect("unknown idx");
        let unknown_rq = node
            .maintenance_root()
            .join("raptorq")
            .join("unknown-foreign.rq");
        fs::write(&unknown_rq, b"unknown rq file").expect("unknown rq");

        // Dry-run sees the superseded H1 + H2 .fggraph1 generations (H2 was
        // auto-persisted by persistent_graph_ancestry before root-last compaction
        // published H3) without deleting either of them.
        let dry = node
            .runtime()
            .block_on(node.run_gc_in(&node.request_context(), NodeGcOptions::default()))
            .expect("dry gc");
        assert_eq!(dry.superseded_cache_entries, 2);
        assert!(dry.reclaimable_cache_bytes > 0);
        assert_eq!(dry.freed_cache_bytes, 0);
        assert!(h1_status.index_path.is_file());

        // Apply sweeps only superseded H1+H2 .fggraph1 and retains H3, live .rq/.seg, and unknowns.
        let applied = node
            .runtime()
            .block_on(node.run_gc_in(
                &node.request_context(),
                NodeGcOptions {
                    apply: true,
                    ..NodeGcOptions::default()
                },
            ))
            .expect("apply gc");
        assert_eq!(applied.superseded_cache_entries, 2);
        assert!(applied.freed_cache_bytes > 0);
        assert!(!h1_status.index_path.exists());
        assert!(h2_status.index_path.is_file());
        assert!(unknown_idx.is_file());
        assert!(unknown_rq.is_file());

        // Live RaptorQ/compaction artifacts must still scrub clean after GC.
        let scrub =
            node.runtime()
                .block_on(node.scrub_selected_objects_local_in(
                    &node.request_context(),
                    ScrubQuery::default(),
                ))
                .expect("post-gc scrub");
        assert!(
            scrub.findings().is_empty(),
            "post-gc scrub must have zero findings"
        );
        node.shutdown().expect("shutdown");
    }
}

fn count_loose_object_files(storage_root: &Path) -> (usize, u64) {
    let objects_root = storage_root.join("objects");
    if !objects_root.is_dir() {
        return (0, 0);
    }
    let mut count = 0_usize;
    let mut bytes = 0_u64;
    let mut stack = vec![objects_root];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_dir() {
                stack.push(path);
            } else if meta.file_type().is_file() {
                count = count.saturating_add(1);
                bytes = bytes.saturating_add(meta.len());
            }
        }
    }
    (count, bytes)
}

#[test]
fn compaction_root_last_publish_loose_reclamation_and_cold_reopen_parity_sha1_and_sha256() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("compact-root-last-mixed");
        let (node, config) = open_node(&scratch.0, "node", format);

        let git_dir = scratch.0.join("src.git");
        init_bare_git_dir(&git_dir, format);

        // Mixed-size corpus covering Tier 1 (<=64 KiB), Tier 2 (>64 KiB..=4 MiB),
        // and one explicitly documented oversized blob (>4 MiB) that stays loose.
        let b_100 = write_loose_object(
            &git_dir,
            format,
            GitObjectKind::Blob,
            "blob",
            &vec![b'a'; 100],
        );
        let b_4k = write_loose_object(
            &git_dir,
            format,
            GitObjectKind::Blob,
            "blob",
            &vec![b'b'; 4 * 1024],
        );
        let b_60k = write_loose_object(
            &git_dir,
            format,
            GitObjectKind::Blob,
            "blob",
            &vec![b'c'; 60 * 1024],
        );
        let b_128k = write_loose_object(
            &git_dir,
            format,
            GitObjectKind::Blob,
            "blob",
            &vec![b'd'; 128 * 1024],
        );
        let pattern_block: Vec<u8> = (0..4096_u32)
            .map(|i| u8::try_from((i * 31 + 7) % 251).expect("byte"))
            .collect();
        let b_1m_bytes = pattern_block.repeat(64); // 256 KiB Tier-2 medium blob
        let b_1m = write_loose_object(&git_dir, format, GitObjectKind::Blob, "blob", &b_1m_bytes);
        let b_3m_bytes = pattern_block.repeat(128); // 512 KiB Tier-2 medium blob
        let b_3m = write_loose_object(&git_dir, format, GitObjectKind::Blob, "blob", &b_3m_bytes);
        let oversized_len =
            usize::try_from(COMPACTION_TIER2_MAX_PAYLOAD_BYTES + 4 * 1024).expect("oversized len");
        let b_over_4m = write_loose_object(
            &git_dir,
            format,
            GitObjectKind::Blob,
            "blob",
            &vec![b'x'; oversized_len],
        );

        let tree = write_tree(
            &git_dir,
            format,
            vec![
                ("100644", "a-100b.bin".to_owned(), b_100),
                ("100644", "b-4k.bin".to_owned(), b_4k),
                ("100644", "c-60k.bin".to_owned(), b_60k),
                ("100644", "d-128k.bin".to_owned(), b_128k),
                ("100644", "e-1m.bin".to_owned(), b_1m),
                ("100644", "f-3m.bin".to_owned(), b_3m),
                ("100644", "g-over4m.bin".to_owned(), b_over_4m),
            ],
        );
        let commit = write_commit(
            &git_dir,
            format,
            tree,
            &[],
            "mixed size compaction corpus",
            55,
        );
        fs::write(git_dir.join("refs/heads/main"), format!("{commit}\n")).expect("main");
        seed_node(&node, &git_dir, b"mixed-size-seed");

        let all_oids = [
            b_100, b_4k, b_60k, b_128k, b_1m, b_3m, b_over_4m, tree, commit,
        ];
        let packed_candidates = [b_100, b_4k, b_60k, b_128k, b_1m, b_3m, tree, commit];

        let head_before = node
            .runtime()
            .block_on(node.materialize_admission_in(&node.request_context()))
            .expect("materialize before")
            .basis()
            .id();
        let (_, bundle_before) = node
            .runtime()
            .block_on(node.export_full_git_bundle_in(
                &node.request_context(),
                &RefVisibility::new(),
                None,
            ))
            .expect("baseline bundle");
        let (loose_count_before, loose_bytes_before) =
            count_loose_object_files(node.storage_root());
        assert_eq!(loose_count_before, all_oids.len());

        // 1. Dry-run compaction validates Tier 1 + Tier 2 + DocumentedDrop without publishing.
        let dry = node
            .runtime()
            .block_on(
                node.compact_segments_in(&node.request_context(), NodeCompactionOptions::default()),
            )
            .expect("dry compaction");
        assert!(!dry.apply);
        assert!(!dry.publication.published);
        assert!(!dry.publication.durable);
        assert!(dry.successor_head.is_none());
        assert!(dry.logical_equivalence_verified);
        assert_eq!(dry.objects_in_closure, all_oids.len());
        assert_eq!(dry.objects_packed, packed_candidates.len());
        assert_eq!(dry.objects_documented_oversized, 1);
        assert_eq!(dry.totality_entries, all_oids.len());
        assert!(dry.tier1_segments >= 1, "expected >=1 Tier-1 microsegment");
        assert!(
            dry.tier2_segments >= 1,
            "expected >=1 Tier-2 medium segment"
        );
        assert!(!dry.toolchain_identity.is_empty());
        assert!(
            !dry.toolchain_identity.contains("rust-2024-local"),
            "toolchain fingerprint must not be hardcoded placeholder: {}",
            dry.toolchain_identity
        );
        assert!(!node.compacted_state_dir().join("active.ptr").exists());

        // 2. Stale expected-head refusal twin leaves authority head and disk unchanged.
        let stale_head = fgit_types::RepositoryAuthorityHeadId::from_digest(
            fgit_types::DigestAlgorithmId::try_new(2).expect("alg"),
            fgit_types::CANONICAL_CODEC_VERSION,
            fgit_types::DigestBytes::try_new(&[0xEE; 32]).expect("bytes"),
        );
        let stale_err = node
            .runtime()
            .block_on(node.compact_segments_in(
                &node.request_context(),
                NodeCompactionOptions {
                    apply: true,
                    expected_head: Some(stale_head),
                    ..NodeCompactionOptions::default()
                },
            ))
            .expect_err("stale head compaction must fail closed");
        assert!(matches!(
            stale_err,
            StorageMaintenanceRefusal::StaleAuthorityBasis { .. }
        ));
        assert!(!node.compacted_state_dir().join("active.ptr").exists());

        // 3. Apply root-last compaction: publishes successor RepositoryAuthorityHead,
        //    confirms durability, and atomically activates active.ptr + hwm.seq.
        let applied = node
            .runtime()
            .block_on(node.compact_segments_in(
                &node.request_context(),
                NodeCompactionOptions {
                    apply: true,
                    expected_head: Some(head_before),
                    ..NodeCompactionOptions::default()
                },
            ))
            .expect("apply compaction");
        assert!(applied.apply);
        assert!(applied.publication.published);
        assert!(applied.publication.durable);
        assert_eq!(applied.generation_id, dry.generation_id);
        assert_eq!(applied.compaction_sequence, Some(1));
        assert_eq!(applied.objects_packed, packed_candidates.len());
        assert_eq!(applied.objects_documented_oversized, 1);
        let successor_head = applied.successor_head.expect("published successor head");
        assert_ne!(successor_head, head_before);

        let mat_after = node
            .runtime()
            .block_on(node.materialize_admission_in(&node.request_context()))
            .expect("materialize after compaction");
        assert_eq!(mat_after.basis().id(), successor_head);
        let head_body_after = mat_after.authenticated().body().expect("head body");
        assert_eq!(head_body_after.predecessor_head_id, Some(head_before));
        assert!(head_body_after.latest_committed_rcr_id.is_some());
        assert!(node.compacted_state_dir().join("active.ptr").is_file());
        assert!(node.compacted_state_dir().join("hwm.seq").is_file());

        // 4. Dry-run GC sees all packed loose files as reclaimable without unlinking them.
        let gc_dry = node
            .runtime()
            .block_on(node.run_gc_in(&node.request_context(), NodeGcOptions::default()))
            .expect("gc dry-run after compaction");
        assert_eq!(
            gc_dry.reclaimable_compacted_loose_objects,
            packed_candidates.len()
        );
        assert_eq!(gc_dry.reclaimed_compacted_loose_objects, 0);
        assert!(gc_dry.reclaimable_compacted_loose_bytes > 0);
        assert_eq!(gc_dry.freed_compacted_loose_bytes, 0);
        for oid in all_oids {
            assert!(node.local_object_file_path(oid).is_file());
        }

        // 5. Apply GC reclaims every compacted loose file ONLY after verified segment readback,
        //    while preserving the >4 MiB DocumentedDrop loose file untouched!
        let gc_apply = node
            .runtime()
            .block_on(node.run_gc_in(
                &node.request_context(),
                NodeGcOptions {
                    apply: true,
                    ..NodeGcOptions::default()
                },
            ))
            .expect("gc apply after compaction");
        assert_eq!(
            gc_apply.reclaimed_compacted_loose_objects,
            packed_candidates.len()
        );
        assert!(gc_apply.freed_compacted_loose_bytes > 0);
        for oid in packed_candidates {
            assert!(
                !node.local_object_file_path(oid).exists(),
                "packed object {oid} loose file must be reclaimed by GC"
            );
        }
        assert!(
            node.local_object_file_path(b_over_4m).is_file(),
            ">4 MiB DocumentedDrop object must keep its loose file"
        );
        let (loose_count_after, loose_bytes_after) = count_loose_object_files(node.storage_root());
        assert_eq!(loose_count_after, 1);
        assert!(loose_bytes_after < loose_bytes_before);

        // 6. Cold reopen: verify whole reads, streaming reads (scrub & bundle export),
        //    and byte-for-byte identical bundle parity from compacted segments + oversized loose.
        node.shutdown().expect("shutdown");
        let reopened = reopen_node(&config);
        for oid in all_oids {
            let obj = reopened
                .read_git_object(oid)
                .expect("read object after cold reopen");
            assert_eq!(obj.identity(), oid);
        }
        let scrub = reopened
            .runtime()
            .block_on(reopened.scrub_selected_objects_local_in(
                &reopened.request_context(),
                ScrubQuery::default(),
            ))
            .expect("cold-reopen scrub");
        assert!(
            scrub.findings().is_empty(),
            "cold-reopen scrub must have 0 findings, got {:?}",
            scrub.findings()
        );
        assert_eq!(scrub.selected_objects(), all_oids.len());
        assert_eq!(scrub.verified_objects(), all_oids.len());

        let (_, bundle_after) = reopened
            .runtime()
            .block_on(reopened.export_full_git_bundle_in(
                &reopened.request_context(),
                &RefVisibility::new(),
                None,
            ))
            .expect("cold-reopen bundle export");
        assert_eq!(
            bundle_after.bytes(),
            bundle_before.bytes(),
            "cold-reopen bundle after compaction + loose reclamation must be byte-identical"
        );
        reopened.shutdown().expect("shutdown reopened");
    }
}

#[test]
fn compaction_crash_points_preserve_loose_files_and_reads() {
    let format = GitHashAlgorithm::Sha256;
    let scratch = Scratch::new("compact-crash-points");
    let (node, config) = open_node(&scratch.0, "node", format);

    let git_dir = scratch.0.join("src.git");
    init_bare_git_dir(&git_dir, format);
    let b1 = write_loose_object(
        &git_dir,
        format,
        GitObjectKind::Blob,
        "blob",
        &vec![b'K'; 2048],
    );
    let b2 = write_loose_object(
        &git_dir,
        format,
        GitObjectKind::Blob,
        "blob",
        &vec![b'M'; 96 * 1024],
    );
    let tree = write_tree(
        &git_dir,
        format,
        vec![
            ("100644", "k.bin".to_owned(), b1),
            ("100644", "m.bin".to_owned(), b2),
        ],
    );
    let commit = write_commit(&git_dir, format, tree, &[], "crash point seed", 60);
    fs::write(git_dir.join("refs/heads/main"), format!("{commit}\n")).expect("main");
    seed_node(&node, &git_dir, b"crash-point-seed");

    let head0 = node
        .runtime()
        .block_on(node.materialize_admission_in(&node.request_context()))
        .expect("head0")
        .basis()
        .id();
    let (_, baseline_bundle) = node
        .runtime()
        .block_on(node.export_full_git_bundle_in(
            &node.request_context(),
            &RefVisibility::new(),
            None,
        ))
        .expect("baseline bundle");

    // 1. Crash after staging .seg files before root-last publish.
    let err1 = node
        .runtime()
        .block_on(node.compact_segments_in(
            &node.request_context(),
            NodeCompactionOptions {
                apply: true,
                reclaim_loose: true,
                crash_point: CompactionCrashPoint::AfterSegmentWriteBeforePublish,
                ..NodeCompactionOptions::default()
            },
        ))
        .expect_err("injected crash before publish must error");
    assert!(matches!(
        err1,
        StorageMaintenanceRefusal::Io {
            operation: "compaction_crash_after_segment_write_before_publish",
            ..
        }
    ));
    let head1 = node
        .runtime()
        .block_on(node.materialize_admission_in(&node.request_context()))
        .expect("head after crash 1")
        .basis()
        .id();
    assert_eq!(head1, head0, "head must not advance");
    assert!(!node.compacted_state_dir().join("active.ptr").exists());
    assert!(node.local_object_file_path(b1).is_file());
    assert!(node.local_object_file_path(b2).is_file());

    // GC safely sweeps the orphaned staged .seg files without disturbing loose objects!
    let gc_cleanup = node
        .runtime()
        .block_on(node.run_gc_in(
            &node.request_context(),
            NodeGcOptions {
                apply: true,
                ..NodeGcOptions::default()
            },
        ))
        .expect("gc cleans orphaned segments");
    assert!(
        gc_cleanup.superseded_cache_entries >= 2,
        "expected >=2 orphaned .seg files swept, got {}",
        gc_cleanup.superseded_cache_entries
    );
    assert!(node.local_object_file_path(b1).is_file());
    assert!(node.local_object_file_path(b2).is_file());

    // 2. Crash after publishing RepositoryAuthorityHead before updating active.ptr.
    let err2 = node
        .runtime()
        .block_on(node.compact_segments_in(
            &node.request_context(),
            NodeCompactionOptions {
                apply: true,
                reclaim_loose: true,
                crash_point: CompactionCrashPoint::AfterAuthorityPublishBeforePointer,
                ..NodeCompactionOptions::default()
            },
        ))
        .expect_err("injected crash before pointer must error");
    assert!(matches!(
        err2,
        StorageMaintenanceRefusal::Io {
            operation: "compaction_crash_after_authority_publish_before_pointer",
            ..
        }
    ));
    let head2 = node
        .runtime()
        .block_on(node.materialize_admission_in(&node.request_context()))
        .expect("head after crash 2")
        .basis()
        .id();
    assert_ne!(head2, head0, "head advanced atomically");
    assert!(!node.compacted_state_dir().join("active.ptr").exists());
    assert!(node.local_object_file_path(b1).is_file());
    assert!(node.local_object_file_path(b2).is_file());

    // Cold reopen after crash 2 still serves every object cleanly from loose files,
    // and a clean retry of compaction with --reclaim-loose succeeds end-to-end!
    node.shutdown().expect("shutdown");
    let reopened = reopen_node(&config);
    let (_, after_crash_bundle) = reopened
        .runtime()
        .block_on(reopened.export_full_git_bundle_in(
            &reopened.request_context(),
            &RefVisibility::new(),
            None,
        ))
        .expect("bundle after crash 2");
    assert_eq!(after_crash_bundle.bytes(), baseline_bundle.bytes());

    let recovered = reopened
        .runtime()
        .block_on(reopened.compact_segments_in(
            &reopened.request_context(),
            NodeCompactionOptions {
                apply: true,
                reclaim_loose: true,
                ..NodeCompactionOptions::default()
            },
        ))
        .expect("recovery compaction succeeds");
    assert!(recovered.publication.published && recovered.publication.durable);
    assert_eq!(recovered.compaction_sequence, Some(1));
    assert_eq!(recovered.reclaimed_loose_objects, 4);
    assert!(!reopened.local_object_file_path(b1).exists());
    assert!(!reopened.local_object_file_path(b2).exists());
    reopened.shutdown().expect("shutdown reopened");

    let final_node = reopen_node(&config);
    let (_, final_bundle) = final_node
        .runtime()
        .block_on(final_node.export_full_git_bundle_in(
            &final_node.request_context(),
            &RefVisibility::new(),
            None,
        ))
        .expect("final bundle after recovery");
    assert_eq!(final_bundle.bytes(), baseline_bundle.bytes());
    final_node.shutdown().expect("shutdown final");
}

#[test]
fn compaction_anti_rollback_fails_closed_on_corrupt_or_rolled_back_pointer() {
    let format = GitHashAlgorithm::Sha1;
    let scratch = Scratch::new("compact-anti-rollback");
    let (node, config) = open_node(&scratch.0, "node", format);

    let git_dir = scratch.0.join("src.git");
    init_bare_git_dir(&git_dir, format);
    let b1 = write_loose_object(
        &git_dir,
        format,
        GitObjectKind::Blob,
        "blob",
        b"gen1-blob\n",
    );
    let t1 = write_tree(&git_dir, format, vec![("100644", "a.txt".to_owned(), b1)]);
    let c1 = write_commit(&git_dir, format, t1, &[], "gen1 commit", 70);
    fs::write(git_dir.join("refs/heads/main"), format!("{c1}\n")).expect("main");
    seed_node(&node, &git_dir, b"anti-rollback-gen1");

    // Activate compaction generation 1 and snapshot active.ptr bytes.
    let gen1 = node
        .runtime()
        .block_on(node.compact_segments_in(
            &node.request_context(),
            NodeCompactionOptions {
                apply: true,
                ..NodeCompactionOptions::default()
            },
        ))
        .expect("gen1 compaction");
    assert_eq!(gen1.compaction_sequence, Some(1));
    let compacted_dir = node.compacted_state_dir();
    let ptr_path = compacted_dir.join("active.ptr");
    let ptr_gen1_bytes = fs::read(&ptr_path).expect("read gen1 active.ptr");

    // Advance authority head and activate compaction generation 2 + reclaim loose files.
    let b2 = advance_gc_head(&node, &scratch.0, format, 1);
    let gen2 = node
        .runtime()
        .block_on(node.compact_segments_in(
            &node.request_context(),
            NodeCompactionOptions {
                apply: true,
                reclaim_loose: true,
                ..NodeCompactionOptions::default()
            },
        ))
        .expect("gen2 compaction");
    assert_eq!(gen2.compaction_sequence, Some(2));
    let ptr_gen2_bytes = fs::read(&ptr_path).expect("read gen2 active.ptr");
    let (_, expected_bundle) = node
        .runtime()
        .block_on(node.export_full_git_bundle_in(
            &node.request_context(),
            &RefVisibility::new(),
            None,
        ))
        .expect("gen2 bundle");

    // 1. Simulated rollback: overwrite active.ptr with gen1 pointer while hwm.seq is at 2.
    fs::write(&ptr_path, &ptr_gen1_bytes).expect("plant rollback pointer");
    let live_rollback_err = node
        .read_git_object(b2)
        .expect_err("live read must fail closed on rolled-back active.ptr");
    assert!(matches!(
        live_rollback_err,
        NodeRefusal::Fabric(ref refusal)
            if matches!(
                **refusal,
                StoreRefusal::CompactionRollbackDetected {
                    observed_sequence: 1,
                    high_water_sequence: 2,
                }
            )
    ));
    node.shutdown().expect("shutdown");

    let reopen_rollback_err = OneNode::open_existing(config.clone())
        .err()
        .expect("cold reopen must fail closed on rollback");
    assert!(matches!(
        reopen_rollback_err,
        NodeRefusal::Fabric(ref refusal)
            if matches!(
                **refusal,
                StoreRefusal::CompactionRollbackDetected {
                    observed_sequence: 1,
                    high_water_sequence: 2,
                }
            )
    ));

    // 2. Missing active.ptr while hwm.seq exists must fail closed (never silently downgrade).
    fs::remove_file(&ptr_path).expect("remove active.ptr");
    let reopen_missing_ptr_err = OneNode::open_existing(config.clone())
        .err()
        .expect("missing active.ptr with hwm must fail closed");
    assert!(matches!(
        reopen_missing_ptr_err,
        NodeRefusal::Fabric(ref refusal) if **refusal == StoreRefusal::CompactionStateCorrupt
    ));

    // 3. 1-byte corruption in active.ptr must fail closed with CompactionStateCorrupt.
    let mut corrupt_ptr = ptr_gen2_bytes.clone();
    corrupt_ptr[0] ^= 0x01;
    fs::write(&ptr_path, &corrupt_ptr).expect("plant corrupt active.ptr");
    let reopen_corrupt_ptr_err = OneNode::open_existing(config.clone())
        .err()
        .expect("corrupt active.ptr must fail closed");
    assert!(matches!(
        reopen_corrupt_ptr_err,
        NodeRefusal::Fabric(ref refusal) if **refusal == StoreRefusal::CompactionStateCorrupt
    ));

    // 4. 1-byte corruption in the referenced .gen descriptor must fail closed.
    fs::write(&ptr_path, &ptr_gen2_bytes).expect("restore gen2 active.ptr");
    let gens_dir = compacted_dir.join("generations");
    let gen2_desc = fs::read_dir(&gens_dir)
        .expect("read generations dir")
        .flatten()
        .map(|e| e.path())
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("00000000000000000002-"))
        })
        .expect("gen2 descriptor file");
    let gen2_desc_bytes = fs::read(&gen2_desc).expect("read gen2 descriptor");
    let mut corrupt_desc = gen2_desc_bytes.clone();
    corrupt_desc[0] ^= 0x01;
    fs::write(&gen2_desc, &corrupt_desc).expect("plant corrupt descriptor");
    let reopen_corrupt_desc_err = OneNode::open_existing(config.clone())
        .err()
        .expect("corrupt descriptor must fail closed");
    assert!(matches!(
        reopen_corrupt_desc_err,
        NodeRefusal::Fabric(ref refusal) if **refusal == StoreRefusal::CompactionStateCorrupt
    ));

    // 5. Restoring valid descriptor and gen2 pointer recovers cleanly with exact bundle parity!
    fs::write(&gen2_desc, &gen2_desc_bytes).expect("restore gen2 descriptor");
    let healthy = reopen_node(&config);
    let (_, recovered_bundle) = healthy
        .runtime()
        .block_on(healthy.export_full_git_bundle_in(
            &healthy.request_context(),
            &RefVisibility::new(),
            None,
        ))
        .expect("healthy bundle");
    assert_eq!(recovered_bundle.bytes(), expected_bundle.bytes());
    healthy.shutdown().expect("shutdown healthy");
}

#[cfg(unix)]
fn decode_hex_bytes(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0, "even hex length");
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex byte"))
        .collect()
}

#[cfg(unix)]
fn place_unreferenced_batch_segment(
    node: &OneNode,
    format: GitHashAlgorithm,
    payloads: &[Vec<u8>],
) -> (Vec<GitOid>, PathBuf) {
    use fgit_object_fabric::fabric::{PlacementAdmission, VerifiedObject};
    use fgit_object_fabric::local::{LocalFilesystemConfig, LocalFilesystemFabric};
    use fgit_object_fabric::{ObjectEnvelope, ObjectKind, SegmentLimits};
    use fgit_resource::{
        Grade, LeakDisposition, ObligationLedger, OpaqueHandle, RegionId, ResourceVector,
    };

    let sample_oid = git_object_id(format, GitObjectKind::Blob, &payloads[0]);
    let loose_sample = node.local_object_file_path(sample_oid);
    let ns_hex = loose_sample
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .file_name()
        .unwrap()
        .to_str()
        .expect("utf8 namespace hex");
    let ns_bytes = decode_hex_bytes(ns_hex);
    let fabric_root = loose_sample
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();

    let limits = SegmentLimits::default();
    let cfg = LocalFilesystemConfig::new(
        fabric_root,
        ns_bytes.clone(),
        OpaqueHandle::new(b"local-test-rack").expect("rack"),
        OpaqueHandle::new(b"local-test-key").expect("key"),
        64 * 1024 * 1024,
        limits.clone(),
    );
    let fabric = LocalFilesystemFabric::open(cfg).expect("open fabric for batch segment");

    let mut objects: Vec<VerifiedObject> = payloads
        .iter()
        .map(|body| {
            let oid = git_object_id(format, GitObjectKind::Blob, body);
            let commitment = fgit_crypto::git_payload_commitment(
                GitObjectKind::Blob,
                body,
                fgit_types::CANONICAL_CODEC_VERSION,
            );
            let mut commitment_bytes = [0_u8; 32];
            commitment_bytes.copy_from_slice(commitment.digest().as_bytes());
            let envelope = ObjectEnvelope::new(
                ns_bytes.clone(),
                oid,
                ObjectKind::Blob,
                u64::try_from(body.len()).expect("len fits"),
                commitment_bytes,
                b"git-object-body/v1".to_vec(),
                commitment_bytes,
                None,
                &limits,
            )
            .expect("envelope");
            VerifiedObject::new(envelope, body.clone()).expect("verified object")
        })
        .collect();
    objects.sort_by_key(VerifiedObject::identity);
    let total_bytes: u64 = objects
        .iter()
        .map(|o| (o.payload().len() as u64).max(1))
        .sum();
    let resources = ResourceVector::from_grades(&[
        (Grade::Bytes, total_bytes),
        (Grade::Objects, objects.len() as u64),
    ]);
    let ledger = ObligationLedger::root(
        RegionId::new(1),
        LeakDisposition::RecordAndContinue,
        resources,
    );
    let grant = ledger.grant(resources).expect("grant resources");
    let _ = fabric
        .put_segment_batch_if_absent(
            &objects,
            PlacementAdmission::new(&ledger, grant),
            &mut || true,
        )
        .expect("publish unreferenced batch segment");
    assert!(ledger.close().is_quiescent());

    let seg_files: Vec<PathBuf> = fs::read_dir(fabric.batch_segments_dir())
        .expect("read batch segments dir")
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| p.extension().and_then(|ext| ext.to_str()) == Some("seg"))
        .collect();
    assert_eq!(seg_files.len(), 1, "expected 1 published batch .seg");
    let oids = objects.iter().map(VerifiedObject::identity).collect();
    (oids, seg_files[0].clone())
}

#[cfg(unix)]
#[test]
fn gc_batch_segment_enforces_grace_tombstones_and_mixed_sibling_livelock_freedom() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("gc-batch-seg-grace");
        let (node, config) = open_node(&scratch.0, "node", format);

        // Place 70 unreferenced orphan blobs inside ONE content-addressed batch
        // `.seg` (simulating a CAS-loser / aborted bulk writer) with zero loose
        // files on disk. Split logically into `group_a` (35) and `group_b` (35).
        let mut payloads = Vec::with_capacity(70);
        let mut group_a_oids = Vec::with_capacity(35);
        let mut group_b_oids = Vec::with_capacity(35);
        for idx in 0..35_u32 {
            let body_a = format!("orphan-batch-seg-group-a-{idx:03}\n").into_bytes();
            group_a_oids.push(git_object_id(format, GitObjectKind::Blob, &body_a));
            payloads.push(body_a);
            let body_b = format!("orphan-batch-seg-group-b-{idx:03}\n").into_bytes();
            group_b_oids.push(git_object_id(format, GitObjectKind::Blob, &body_b));
            payloads.push(body_b);
        }
        let (_all_oids, seg_path) = place_unreferenced_batch_segment(&node, format, &payloads);
        assert!(
            !node.local_object_file_path(group_a_oids[0]).exists(),
            "batch-segment orphans must have zero loose files"
        );
        assert!(node.read_git_object(group_a_oids[0]).is_ok());
        assert!(node.read_git_object(group_b_oids[0]).is_ok());

        // Phase 1: Hold `group_b` while `group_a` is unreferenced in the same `.seg`.
        let held_b: BTreeSet<GitOid> = group_b_oids.iter().copied().collect();
        let phase1_opts = NodeGcOptions {
            apply: true,
            grace_generations: 2,
            held_objects: held_b.clone(),
            ..NodeGcOptions::default()
        };
        let gc1 = node
            .runtime()
            .block_on(node.run_gc_in(&node.request_context(), phase1_opts.clone()))
            .expect("gc1 tombstones group_a in grace");
        assert_eq!(gc1.tombstoned_in_grace, 35);
        assert!(seg_path.is_file(), "batch .seg must survive grace window");
        let tombstones = fs::read_to_string(node.maintenance_root().join("tombstones.log"))
            .expect("read tombstones.log");
        assert!(
            tombstones.contains(&group_a_oids[0].to_string()),
            "tombstones.log must durably record unreferenced batch-segment OIDs"
        );

        // Shortening grace_generations to 0 must NOT delete the segment prematurely.
        let gc_shorter = node
            .runtime()
            .block_on(node.run_gc_in(
                &node.request_context(),
                NodeGcOptions {
                    apply: true,
                    grace_generations: 0,
                    held_objects: held_b.clone(),
                    ..NodeGcOptions::default()
                },
            ))
            .expect("shorter grace retains existing promise");
        assert_eq!(gc_shorter.tombstoned_in_grace, 35);
        assert!(seg_path.is_file());

        // Advance real authority head by 2 generations so group_a matures while group_b is held.
        let _ = advance_gc_head(&node, &scratch.0, format, 1);
        let _ = advance_gc_head(&node, &scratch.0, format, 2);
        let gc_held_b = node
            .runtime()
            .block_on(node.run_gc_in(&node.request_context(), phase1_opts))
            .expect("gc while group_b still held");
        assert!(
            seg_path.is_file(),
            "batch .seg must survive while sibling group_b objects are held"
        );
        assert_eq!(
            gc_held_b.tombstoned_in_grace, 35,
            "matured group_a objects deferred cleanly while group_b holds segment"
        );
        assert!(node.read_git_object(group_b_oids[0]).is_ok());

        // Phase 2: Release the hold on `group_b`. `group_b` must receive its
        // full 2-generation grace period, and once it matures the segment must
        // delete on the very first sweep (zero alternating-maturity livelock).
        let unheld_opts = NodeGcOptions {
            apply: true,
            grace_generations: 2,
            ..NodeGcOptions::default()
        };
        let gc_b_first = node
            .runtime()
            .block_on(node.run_gc_in(&node.request_context(), unheld_opts.clone()))
            .expect("gc tombstones group_b in grace");
        assert_eq!(gc_b_first.tombstoned_in_grace, 70);
        assert!(
            seg_path.is_file(),
            "batch .seg must survive group_b grace period"
        );
        let tombstones2 = fs::read_to_string(node.maintenance_root().join("tombstones.log"))
            .expect("read tombstones.log after group_b unheld");
        assert!(tombstones2.contains(&group_b_oids[0].to_string()));

        // Advance 1 generation and try grace_generations: 0 -> promise still holds!
        let _ = advance_gc_head(&node, &scratch.0, format, 3);
        let _ = node
            .runtime()
            .block_on(node.run_gc_in(
                &node.request_context(),
                NodeGcOptions {
                    apply: true,
                    grace_generations: 0,
                    ..NodeGcOptions::default()
                },
            ))
            .expect("cannot shorten group_b grace promise");
        assert!(
            seg_path.is_file(),
            "batch .seg must still survive after only 1 of 2 grace generations"
        );

        // Advance 1 more generation (reaching group_b horizon) and cold-reopen!
        let live_tip = advance_gc_head(&node, &scratch.0, format, 4);
        node.shutdown().expect("shutdown before reopen");
        let reopened = reopen_node(&config);

        // Dry-run sees the matured segment as reclaimable without unlinking it.
        let dry = reopened
            .runtime()
            .block_on(reopened.run_gc_in(
                &reopened.request_context(),
                NodeGcOptions {
                    apply: false,
                    ..unheld_opts.clone()
                },
            ))
            .expect("dry-run after maturity");
        assert!(dry.superseded_cache_entries >= 1);
        assert!(dry.reclaimable_cache_bytes > 0);
        assert!(seg_path.is_file(), "dry-run must never delete batch .seg");

        // Apply deletes the matured batch `.seg` on the very first run!
        let applied = reopened
            .runtime()
            .block_on(reopened.run_gc_in(&reopened.request_context(), unheld_opts))
            .expect("apply deletes matured batch .seg");
        assert!(applied.superseded_cache_entries >= 1);
        assert!(applied.freed_cache_bytes > 0);
        assert!(
            !seg_path.exists(),
            "matured unreferenced batch .seg must be deleted without sibling livelock"
        );
        assert!(reopened.read_git_object(live_tip).is_ok());
        reopened.shutdown().expect("shutdown reopened");
    }
}

#[cfg(unix)]
#[test]
fn gc_deduplicates_compacted_batch_segment_immediately_with_readback_verification() {
    let scratch = Scratch::new("gc-batch-seg-compacted");
    let (node, config) = open_node(&scratch.0, "node", GitHashAlgorithm::Sha1);

    let git_dir = scratch.0.join("git-compact-batch");
    init_bare_git_dir(&git_dir, GitHashAlgorithm::Sha1);
    let mut entries = Vec::new();
    let mut blobs = Vec::new();
    for idx in 0..70_u32 {
        let body = format!("compacted-batch-seg-blob-{idx:03}\n");
        let oid = write_loose_object(
            &git_dir,
            GitHashAlgorithm::Sha1,
            GitObjectKind::Blob,
            "blob",
            body.as_bytes(),
        );
        blobs.push(oid);
        entries.push(("100644", format!("f-{idx:03}.txt"), oid));
    }
    let tree = write_tree(&git_dir, GitHashAlgorithm::Sha1, entries);
    let commit = write_commit(
        &git_dir,
        GitHashAlgorithm::Sha1,
        tree,
        &[],
        "compact batch",
        30,
    );
    fs::write(git_dir.join("refs/heads/main"), format!("{commit}\n")).expect("main");
    seed_node(&node, &git_dir, b"compact-batch-seed");

    let (_, expected_bundle) = node
        .runtime()
        .block_on(node.export_full_git_bundle_in(
            &node.request_context(),
            &RefVisibility::new(),
            None,
        ))
        .expect("baseline bundle");

    let loose_sample = node.local_object_file_path(blobs[0]);
    let ns_hex = loose_sample
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .file_name()
        .unwrap()
        .to_os_string();
    let seg_dir = loose_sample
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("segments")
        .join(ns_hex);
    let seg_files: Vec<PathBuf> = fs::read_dir(&seg_dir)
        .expect("read batch segments dir")
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| p.extension().and_then(|ext| ext.to_str()) == Some("seg"))
        .collect();
    assert_eq!(seg_files.len(), 1);
    let seg_path = seg_files[0].clone();

    // Compact all objects into active root-last compacted storage.
    let compacted = node
        .runtime()
        .block_on(node.compact_segments_in(
            &node.request_context(),
            NodeCompactionOptions {
                apply: true,
                reclaim_loose: true,
                ..NodeCompactionOptions::default()
            },
        ))
        .expect("compact batch segment objects");
    assert!(compacted.objects_packed >= 72);

    // Even with a huge grace_generations window, the redundant batch `.seg`
    // is deduplicated immediately because every object passes compacted readback!
    let gc = node
        .runtime()
        .block_on(node.run_gc_in(
            &node.request_context(),
            NodeGcOptions {
                apply: true,
                grace_generations: 100,
                ..NodeGcOptions::default()
            },
        ))
        .expect("gc deduplicates compacted batch segment");
    assert!(gc.superseded_cache_entries >= 1);
    assert!(gc.freed_cache_bytes > 0);
    assert!(
        !seg_path.exists(),
        "batch .seg superseded by verified compacted generation must be deduplicated"
    );

    node.shutdown().expect("shutdown");
    let reopened = reopen_node(&config);
    let (_, after_bundle) = reopened
        .runtime()
        .block_on(reopened.export_full_git_bundle_in(
            &reopened.request_context(),
            &RefVisibility::new(),
            None,
        ))
        .expect("bundle after compacted batch seg dedup");
    assert_eq!(after_bundle.bytes(), expected_bundle.bytes());
    reopened.shutdown().expect("shutdown reopened");
}

#[cfg(unix)]
fn remove_all_files_under(dir: &Path) -> usize {
    let mut removed = 0_usize;
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            removed += remove_all_files_under(&p);
        } else if p.is_file() {
            fs::remove_file(&p).expect("remove file in destructive drill");
            removed += 1;
        }
    }
    removed
}

#[cfg(unix)]
fn copy_dir_tree(src: &Path, dst: &Path) {
    use std::os::unix::fs::DirBuilderExt;
    if !dst.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dst)
            .expect("create dir");
    }
    for entry in fs::read_dir(src).expect("read src dir") {
        let entry = entry.expect("dir entry");
        let p = entry.path();
        let target = dst.join(entry.file_name());
        if p.is_dir() {
            copy_dir_tree(&p, &target);
        } else {
            fs::copy(&p, &target).expect("copy file");
        }
    }
}

/// Mirrors the private `RAPTORQ_SYMBOL_AUTH_SALT` in
/// `storage_maintenance/raptorq_repair/keyring.rs`. The real-secret permitted
/// twin in the forgery test fails if the two ever drift apart.
#[cfg(unix)]
const RAPTORQ_SYMBOL_AUTH_SALT: &[u8] = b"frankengit/raptorq/symbol-auth/v1";

/// The root secret of `epoch` from a serialized `frankengit-raptorq-keyring-v1`
/// document (`epoch <n> <lifecycle> <64 hex>` lines).
#[cfg(unix)]
fn root_secret_for_epoch(serialized: &str, epoch: u32) -> [u8; 32] {
    let epoch = epoch.to_string();
    let hex = serialized
        .lines()
        .map(|line| line.split(' ').collect::<Vec<_>>())
        .find(|fields| fields.len() == 4 && fields[0] == "epoch" && fields[1] == epoch)
        .map(|fields| fields[3])
        .expect("serialized key ring holds the epoch's root secret");
    assert_eq!(hex.len(), 64, "root secret is 64 hex digits");
    let mut secret = [0_u8; 32];
    for (index, byte) in secret.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * index..2 * index + 2], 16).expect("hex digit pair");
    }
    secret
}

#[cfg(unix)]
#[test]
fn raptorq_public_id_forged_symbol_rejected_before_decode_and_valid_epoch_twin_repairs() {
    use asupersync::security::{AuthKey, SecurityContext};
    use fgit_crypto::sha256_digest;
    use fgit_raptorq::{ProtectedMicrosegment, protect_segment};

    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("raptorq-forgery");
        let (node, config) = open_node(&scratch.0, "node", format);
        let git_dir = scratch.0.join("git");
        init_bare_git_dir(&git_dir, format);
        let payload = b"secret-keyed raptorq payload that must reject public-id forgery\n";
        let blob = write_loose_object(&git_dir, format, GitObjectKind::Blob, "blob", payload);
        let tree = write_tree(
            &git_dir,
            format,
            vec![("100644", "secret.txt".to_owned(), blob)],
        );
        let commit = write_commit(&git_dir, format, tree, &[], "forgery seed", 700);
        fs::write(git_dir.join("refs/heads/main"), format!("{commit}\n")).expect("main");
        seed_node(&node, &git_dir, b"forgery-seed");

        let external_store = scratch.0.join("external-domain");
        let key_path = scratch.0.join("operator.key");
        let ring = RaptorKeyRing::generate_random().expect("random key ring");
        ring.save_private_file(&key_path).expect("save key file");

        let protected = node
            .runtime()
            .block_on(node.protect_raptorq_microsegments_in(
                &node.request_context(),
                RaptorProtectOptions {
                    repair_store: Some(external_store.clone()),
                    failure_domain_label: Some("secondary-rack-b".to_owned()),
                    require_distinct_failure_domain: true,
                    key_file: Some(key_path.clone()),
                    segment_profile_mode: RaptorSegmentProfileMode::MultiTier,
                    ..RaptorProtectOptions::default()
                },
            ))
            .expect("protect with secret key file");
        assert_eq!(protected.key_epoch, 1);
        assert!(protected.failure_domain_isolation.distinct_path);
        assert_eq!(protected.objects_oversized_skipped, 0);

        // Delete the blob on primary storage so repair MUST decode from custody.
        let blob_path = node.local_object_file_path(blob);
        fs::remove_file(&blob_path).expect("delete primary blob");

        // Adversarial twin 1: attacker knows ALL public IDs (tenant, repo, incarnation)
        // and uses the legacy public-ID formula to re-sign symbols in a forged store.
        let forged_store = scratch.0.join("forged-domain");
        copy_dir_tree(&external_store, &forged_store);
        let mut legacy_preimage = Vec::new();
        legacy_preimage.extend_from_slice(b"fgit.raptorq.microsegment_v1.auth.v1\0");
        legacy_preimage.extend_from_slice(TENANT.as_bytes());
        legacy_preimage.extend_from_slice(REPO.as_bytes());
        legacy_preimage.extend_from_slice(node.repository_incarnation_id().as_bytes());
        let attacker_ctx = SecurityContext::new(
            AuthKey::from_bytes(sha256_digest(&legacy_preimage)).expect("32-byte key"),
        );

        let rq_dir = forged_store.join("raptorq");
        for entry in fs::read_dir(&rq_dir).expect("read forged rq dir") {
            let p = entry.expect("entry").path();
            if p.extension().and_then(|e| e.to_str()) != Some("rq") {
                continue;
            }
            let raw = fs::read(&p).expect("read bundle");
            let body_end = raw.len() - 32;
            let (orig_prot, meta) =
                ProtectedMicrosegment::decode_wire_v2(&raw[..body_end]).expect("decode bundle");
            let meta = meta.expect("FGRQSG02 key metadata");
            // Re-encode with the legitimate key to extract canonical bytes, then forge
            // MACs with the attacker's public-ID SecurityContext!
            let legit_ctx = ring
                .verifying_context(TENANT, REPO, node.repository_incarnation_id(), meta)
                .expect("legit context");
            let verified = fgit_raptorq::reconstruct_microsegment(
                orig_prot.scope(),
                orig_prot.symbols(),
                &fgit_object_fabric::SegmentLimits::default(),
                &legit_ctx,
            )
            .expect("legit reconstruct");
            let forged_prot = protect_segment(
                verified.bytes(),
                &fgit_object_fabric::SegmentLimits::default(),
                orig_prot.scope().tier(),
                fgit_raptorq::DEFAULT_REPAIR_OVERHEAD_PER_MILLE,
                &attacker_ctx,
            )
            .expect("attacker encodes forged symbols");
            let mut forged_wire = forged_prot
                .encode_wire_v2(meta)
                .expect("encode forged FGRQSG02");
            let digest = sha256_digest(&forged_wire);
            forged_wire.extend_from_slice(&digest);
            fs::write(&p, forged_wire).expect("overwrite forged bundle");
        }

        let forged_rep = node
            .runtime()
            .block_on(node.scrub_and_repair_in(
                &node.request_context(),
                NodeRepairOptions {
                    apply: true,
                    repair_store: Some(forged_store),
                    key_file: Some(key_path.clone()),
                    ..NodeRepairOptions::default()
                },
            ))
            .expect("repair walk completes with typed refusal count");
        assert!(
            forged_rep.health.repairs_refused >= 1,
            "public-ID forged symbols must be refused at MAC check before decode"
        );
        assert!(
            forged_rep
                .repair_refusals
                .iter()
                .any(|r| matches!(r, fgit_raptorq::RaptorRefusal::AuthenticationRejected)),
            "legacy public-ID forgery must report RaptorRefusal::AuthenticationRejected, got {:?}",
            forged_rep.repair_refusals
        );
        assert_eq!(forged_rep.objects_repaired, 0);
        assert!(
            !blob_path.exists(),
            "forged symbols must NEVER write repaired bytes to primary fabric"
        );

        // Adversarial twin 1b: attacker knows the EXACT HKDF salt and public
        // context (purpose, epoch, tenant, repository, incarnation, key_commitment)
        // and derives the MAC key using an all-zero secret (no root secret).
        // Must fail closed with RaptorRefusal::AuthenticationRejected!
        let hkdf_forged_store = scratch.0.join("hkdf-secretless-domain");
        copy_dir_tree(&external_store, &hkdf_forged_store);
        for entry in fs::read_dir(hkdf_forged_store.join("raptorq")).expect("read hkdf forged dir")
        {
            let p = entry.expect("entry").path();
            if p.extension().and_then(|e| e.to_str()) != Some("rq") {
                continue;
            }
            let raw = fs::read(&p).expect("read bundle");
            let body_end = raw.len() - 32;
            let (orig_prot, meta) =
                ProtectedMicrosegment::decode_wire_v2(&raw[..body_end]).expect("decode bundle");
            let meta = meta.expect("FGRQSG02 key metadata");
            let legit_ctx = ring
                .verifying_context(TENANT, REPO, node.repository_incarnation_id(), meta)
                .expect("legit context");
            let verified = fgit_raptorq::reconstruct_microsegment(
                orig_prot.scope(),
                orig_prot.symbols(),
                &fgit_object_fabric::SegmentLimits::default(),
                &legit_ctx,
            )
            .expect("legit reconstruct");
            let purpose_tag = fgit_crypto::KeyPurpose::Recovery.tag().as_bytes();
            let mut info = Vec::new();
            info.push(u8::try_from(purpose_tag.len()).unwrap());
            info.extend_from_slice(purpose_tag);
            info.extend_from_slice(&fgit_crypto::KeyPurpose::Recovery.code_point().to_be_bytes());
            info.extend_from_slice(&meta.key_epoch.to_be_bytes());
            info.extend_from_slice(TENANT.as_bytes());
            info.extend_from_slice(REPO.as_bytes());
            info.extend_from_slice(node.repository_incarnation_id().as_bytes());
            info.extend_from_slice(&meta.key_commitment);
            // Permitted twin: this exact test-side derivation, keyed with the
            // ring's real root secret, must verify under the product context.
            // The forgery below then differs from a legitimate key ONLY by the
            // missing secret, and a drifted salt or info layout fails here
            // instead of making the forgery fail for the wrong reason.
            let real_secret = root_secret_for_epoch(&ring.serialize(), meta.key_epoch);
            let real_ctx = SecurityContext::new(
                AuthKey::from_bytes(fgit_crypto::derive_key(
                    RAPTORQ_SYMBOL_AUTH_SALT,
                    &real_secret,
                    &info,
                ))
                .expect("32-byte key"),
            );
            let real_prot = protect_segment(
                verified.bytes(),
                &fgit_object_fabric::SegmentLimits::default(),
                orig_prot.scope().tier(),
                fgit_raptorq::DEFAULT_REPAIR_OVERHEAD_PER_MILLE,
                &real_ctx,
            )
            .expect("encode with the real secret");
            fgit_raptorq::reconstruct_microsegment(
                real_prot.scope(),
                real_prot.symbols(),
                &fgit_object_fabric::SegmentLimits::default(),
                &legit_ctx,
            )
            .expect("test-side HKDF with the real root secret must equal the product key");
            let zero_secret_key =
                fgit_crypto::derive_key(RAPTORQ_SYMBOL_AUTH_SALT, &[0_u8; 32], &info);
            let secretless_ctx =
                SecurityContext::new(AuthKey::from_bytes(zero_secret_key).expect("32-byte key"));
            let forged_prot = protect_segment(
                verified.bytes(),
                &fgit_object_fabric::SegmentLimits::default(),
                orig_prot.scope().tier(),
                fgit_raptorq::DEFAULT_REPAIR_OVERHEAD_PER_MILLE,
                &secretless_ctx,
            )
            .expect("attacker encodes secret-less HKDF bundle");
            let mut forged_wire = forged_prot
                .encode_wire_v2(meta)
                .expect("encode secret-less forged FGRQSG02");
            let digest = sha256_digest(&forged_wire);
            forged_wire.extend_from_slice(&digest);
            fs::write(&p, forged_wire).expect("overwrite secret-less forged bundle");
        }
        let hkdf_forged_rep = node
            .runtime()
            .block_on(node.scrub_and_repair_in(
                &node.request_context(),
                NodeRepairOptions {
                    apply: true,
                    repair_store: Some(hkdf_forged_store),
                    key_file: Some(key_path.clone()),
                    ..NodeRepairOptions::default()
                },
            ))
            .expect("secret-less HKDF repair walk completes with typed refusal");
        assert!(hkdf_forged_rep.health.repairs_refused >= 1);
        assert!(
            hkdf_forged_rep
                .repair_refusals
                .iter()
                .any(|r| matches!(r, fgit_raptorq::RaptorRefusal::AuthenticationRejected)),
            "secret-less HKDF forgery must report RaptorRefusal::AuthenticationRejected, got {:?}",
            hkdf_forged_rep.repair_refusals
        );
        assert_eq!(hkdf_forged_rep.objects_repaired, 0);
        assert!(!blob_path.exists());

        // Adversarial twin 2: flip a byte inside source symbol 0's payload (preserving
        // its MAC tag and recomputing the outer custody SHA-256) — must be refused at
        // symbol MAC authentication BEFORE decoding completes!
        let tampered_store = scratch.0.join("tampered-domain");
        copy_dir_tree(&external_store, &tampered_store);
        for entry in fs::read_dir(tampered_store.join("raptorq")).expect("read tampered rq dir") {
            let p = entry.expect("entry").path();
            if p.extension().and_then(|e| e.to_str()) != Some("rq") {
                continue;
            }
            let mut raw = fs::read(&p).expect("read bundle");
            let split = raw.len() - 32;
            let (decoded, meta_opt) =
                fgit_raptorq::ProtectedMicrosegment::decode_wire_v2(&raw[..split])
                    .expect("decode valid bundle");
            let sym0_len = decoded.symbols()[0].symbol().len();
            // Locate symbol 0 payload bytes inside the wire frame: right after
            // header + namespace + scope + count + symbol[0] metadata (1+4+1+32+2).
            let ns_len = usize::from(u16::from_be_bytes([raw[47], raw[48]]));
            let sym0_payload_offset = 49 + ns_len + 8 + 32 + 32 + 4 + 2 + (1 + 4 + 1 + 32 + 2);
            assert!(
                sym0_payload_offset < split && sym0_len > 0 && meta_opt.is_some(),
                "wire offsets in bounds"
            );
            raw[sym0_payload_offset] ^= 0x01;
            let new_digest = sha256_digest(&raw[..split]);
            raw[split..].copy_from_slice(&new_digest);
            fs::write(&p, raw).expect("write tampered bundle");
        }
        let tampered_rep = node
            .runtime()
            .block_on(node.scrub_and_repair_in(
                &node.request_context(),
                NodeRepairOptions {
                    apply: true,
                    repair_store: Some(tampered_store),
                    key_file: Some(key_path.clone()),
                    ..NodeRepairOptions::default()
                },
            ))
            .expect("tampered repair walk completes with refusal");
        assert!(tampered_rep.health.repairs_refused >= 1);
        assert!(
            tampered_rep
                .repair_refusals
                .iter()
                .any(|r| matches!(r, fgit_raptorq::RaptorRefusal::AuthenticationRejected)),
            "tampered symbol byte must report RaptorRefusal::AuthenticationRejected, got {:?}",
            tampered_rep.repair_refusals
        );
        assert_eq!(tampered_rep.objects_repaired, 0);
        assert!(!blob_path.exists());

        // Permitted twin: genuine secret-keyed bundle reconstructs cleanly!
        let genuine_rep = node
            .runtime()
            .block_on(node.scrub_and_repair_in(
                &node.request_context(),
                NodeRepairOptions {
                    apply: true,
                    repair_store: Some(external_store),
                    key_file: Some(key_path),
                    drop_source_symbols_for_drill: 2,
                    ..NodeRepairOptions::default()
                },
            ))
            .expect("valid secret-keyed bundle must repair cleanly");
        assert_eq!(genuine_rep.health.repairs_refused, 0);
        assert_eq!(genuine_rep.objects_repaired, 1);
        assert_eq!(genuine_rep.key_epochs_verified, vec![1]);
        assert!(blob_path.exists());

        node.shutdown().expect("shutdown");
        let reopened = reopen_node(&config);
        reopened.shutdown().expect("reopen shutdown");
    }
}

#[cfg(unix)]
#[test]
fn raptorq_key_lifecycle_rotation_verifies_historical_and_new_epochs_while_revoked_and_unknown_refuse()
 {
    let format = GitHashAlgorithm::Sha256;
    let scratch = Scratch::new("raptorq-key-rotation");
    let (node, _config) = open_node(&scratch.0, "node", format);

    // Commit 1 -> protect under Epoch 1 (Active).
    let git1 = scratch.0.join("git1");
    init_bare_git_dir(&git1, format);
    let blob_e1 = write_loose_object(
        &git1,
        format,
        GitObjectKind::Blob,
        "blob",
        &vec![b'1'; 24 * 1024],
    );
    let tree1 = write_tree(
        &git1,
        format,
        vec![("100644", "e1.bin".to_owned(), blob_e1)],
    );
    let commit1 = write_commit(&git1, format, tree1, &[], "epoch 1 commit", 800);
    fs::write(git1.join("refs/heads/main"), format!("{commit1}\n")).expect("main");
    seed_node(&node, &git1, b"rot-e1");

    let external_store = scratch.0.join("external-rot");
    let key_path = scratch.0.join("rot.key");
    let mut ring = RaptorKeyRing::generate_random().expect("gen epoch 1");
    ring.save_private_file(&key_path).expect("save epoch 1");

    let prot1 = node
        .runtime()
        .block_on(node.protect_raptorq_microsegments_in(
            &node.request_context(),
            RaptorProtectOptions {
                repair_store: Some(external_store.clone()),
                require_distinct_failure_domain: true,
                key_file: Some(key_path.clone()),
                segment_profile_mode: RaptorSegmentProfileMode::MultiTier,
                ..RaptorProtectOptions::default()
            },
        ))
        .expect("protect under epoch 1");
    assert_eq!(prot1.key_epoch, 1);

    // Rotate key to Epoch 2 (Epoch 1 -> Retired, Epoch 2 -> Active), then protect commit 2
    // on a separate branch (`refs/heads/v2`) containing ONLY new objects so Epoch 1 bundles
    // cover blob_e1 while Epoch 2 bundles cover blob_e2!
    let epoch2 = ring.rotate_random().expect("rotate to epoch 2");
    assert_eq!(epoch2.get(), 2);
    ring.save_private_file(&key_path)
        .expect("save rotated ring");

    let git2 = scratch.0.join("git2");
    init_bare_git_dir(&git2, format);
    let blob_e2 = write_loose_object(
        &git2,
        format,
        GitObjectKind::Blob,
        "blob",
        &vec![b'2'; 72 * 1024],
    );
    let tree2 = write_tree(
        &git2,
        format,
        vec![("100644", "e2.bin".to_owned(), blob_e2)],
    );
    let commit2 = write_commit(&git2, format, tree2, &[], "epoch 2 commit", 810);
    fs::write(git2.join("refs/heads/v2"), format!("{commit2}\n")).expect("v2");
    seed_node(&node, &git2, b"rot-e2");

    // Protect again under Epoch 2 into the same external store (note: Epoch 1 bundles
    // stay on disk alongside newly written Epoch 2 manifests!).
    let prot2 = node
        .runtime()
        .block_on(node.protect_raptorq_microsegments_in(
            &node.request_context(),
            RaptorProtectOptions {
                repair_store: Some(external_store.clone()),
                require_distinct_failure_domain: true,
                key_file: Some(key_path.clone()),
                segment_profile_mode: RaptorSegmentProfileMode::MultiTier,
                ..RaptorProtectOptions::default()
            },
        ))
        .expect("protect under epoch 2");
    assert_eq!(prot2.key_epoch, 2);

    // Keep ONLY the Epoch-1 bundle for blob_e1 (remove any Epoch-2 bundle covering blob_e1
    // so blob_e1 depends strictly on Retired Epoch 1, while blob_e2 depends on Active Epoch 2).
    let epoch1_set: BTreeSet<_> = prot1.manifest_ids.iter().copied().collect();
    for id in &prot2.manifest_ids {
        if epoch1_set.contains(id) {
            continue;
        }
        // Only remove Epoch-2 manifests that contain blob_e1 (keep blob_e2's Epoch-2 manifest).
        let rq_file = external_store.join("raptorq").join(format!(
            "{}.rq",
            fgit_crypto::lowercase_hex(id.as_internal_object_id().digest().as_bytes())
        ));
        let manifest_file = external_store.join("manifests").join(format!(
            "{}.manifest",
            fgit_crypto::lowercase_hex(id.as_internal_object_id().digest().as_bytes())
        ));
        let manifest_bytes = fs::read(&manifest_file).expect("read mirrored manifest");
        let manifest = fgit_object_fabric::fabric::SegmentManifest::decode(
            &manifest_bytes,
            &fgit_object_fabric::fabric::ManifestLimits::default(),
        )
        .expect("decode manifest");
        if manifest
            .entries()
            .iter()
            .any(|e| e.object_identity() == blob_e1)
        {
            fs::remove_file(&rq_file).expect("remove redundant e2 bundle for e1 blob");
        }
    }

    // Delete BOTH blob_e1 (protected ONLY by Retired Epoch 1) AND blob_e2 (Active Epoch 2)!
    let path_e1 = node.local_object_file_path(blob_e1);
    let path_e2 = node.local_object_file_path(blob_e2);
    fs::remove_file(&path_e1).expect("delete e1 blob");
    fs::remove_file(&path_e2).expect("delete e2 blob");

    let rep_both = node
        .runtime()
        .block_on(node.scrub_and_repair_in(
            &node.request_context(),
            NodeRepairOptions {
                apply: true,
                repair_store: Some(external_store.clone()),
                key_file: Some(key_path.clone()),
                ..NodeRepairOptions::default()
            },
        ))
        .expect("both Retired epoch 1 and Active epoch 2 must repair cleanly");
    assert_eq!(rep_both.health.repairs_refused, 0);
    assert!(rep_both.objects_repaired >= 2);
    assert!(rep_both.key_epochs_verified.contains(&1));
    assert!(rep_both.key_epochs_verified.contains(&2));
    assert!(path_e1.exists() && path_e2.exists());

    // Now REVOKE Epoch 1! Delete both blobs again: Epoch 1 MUST refuse before decode,
    // while Active Epoch 2 MUST still repair cleanly!
    ring.revoke(fgit_crypto::KeyEpoch::FIRST)
        .expect("revoke epoch 1");
    ring.save_private_file(&key_path)
        .expect("save revoked ring");
    fs::remove_file(&path_e1).expect("delete e1 blob after revocation");
    fs::remove_file(&path_e2).expect("delete e2 blob after revocation");

    let rep_revoked = node
        .runtime()
        .block_on(node.scrub_and_repair_in(
            &node.request_context(),
            NodeRepairOptions {
                apply: true,
                repair_store: Some(external_store.clone()),
                key_file: Some(key_path.clone()),
                ..NodeRepairOptions::default()
            },
        ))
        .expect("walk runs per-target lifecycle enforcement");
    assert!(
        rep_revoked.health.repairs_refused >= 1,
        "revoked epoch 1 bundle must refuse"
    );
    assert!(
        !path_e1.exists(),
        "blob protected only by revoked epoch 1 must NOT be restored"
    );
    assert!(
        path_e2.exists(),
        "blob protected by active epoch 2 must STILL repair cleanly"
    );

    // Unknown / foreign key ring must refuse all suspect targets before decode!
    let foreign_key_path = scratch.0.join("foreign.key");
    let foreign_ring = RaptorKeyRing::generate_random().expect("foreign ring");
    foreign_ring
        .save_private_file(&foreign_key_path)
        .expect("save foreign ring");
    fs::remove_file(&path_e2).expect("delete e2 blob for foreign key test");
    let rep_foreign = node
        .runtime()
        .block_on(node.scrub_and_repair_in(
            &node.request_context(),
            NodeRepairOptions {
                apply: true,
                repair_store: Some(external_store.clone()),
                key_file: Some(foreign_key_path),
                ..NodeRepairOptions::default()
            },
        ))
        .expect("foreign key walk completes with refusals");
    assert!(rep_foreign.health.repairs_refused >= 2);
    assert_eq!(rep_foreign.objects_repaired, 0);
    assert!(!path_e2.exists());

    // Cryptographically erase Epoch 2 -> MaterialErased refuses repair too!
    ring.erase(epoch2).expect("erase epoch 2");
    ring.save_private_file(&key_path).expect("save erased ring");
    let rep_erased = node
        .runtime()
        .block_on(node.scrub_and_repair_in(
            &node.request_context(),
            NodeRepairOptions {
                apply: true,
                repair_store: Some(external_store),
                key_file: Some(key_path),
                ..NodeRepairOptions::default()
            },
        ))
        .expect("erased epoch walk completes with refusals");
    assert!(rep_erased.health.repairs_refused >= 2);
    assert_eq!(rep_erased.objects_repaired, 0);
    assert!(!path_e2.exists());

    node.shutdown().expect("shutdown");
}

#[cfg(unix)]
#[test]
fn raptorq_external_failure_domain_survives_full_primary_object_and_manifest_loss_sha1_and_sha256()
{
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("raptorq-cross-domain");
        let (node, config) = open_node(&scratch.0, "primary", format);
        let git_dir = scratch.0.join("git");
        init_bare_git_dir(&git_dir, format);

        let mut entries = Vec::new();
        // Mix of small (<8 KiB), medium (32 KiB, 64 KiB), and large (256 KiB, 1 MiB) blobs.
        for i in 0..8_u32 {
            let small = format!("small-file-{i}-content-line\n").repeat(8);
            let oid = write_loose_object(
                &git_dir,
                format,
                GitObjectKind::Blob,
                "blob",
                small.as_bytes(),
            );
            entries.push(("100644", format!("small_{i}.txt"), oid));
        }
        let med_32k: Vec<u8> = (0..(32 * 1024_usize))
            .map(|i| ((i.wrapping_mul(17) + 3) & 0xff) as u8)
            .collect();
        let med_64k: Vec<u8> = (0..(64 * 1024_usize))
            .map(|i| ((i.wrapping_mul(29) ^ 0x5a) & 0xff) as u8)
            .collect();
        let large_256k: Vec<u8> = (0..(256 * 1024_usize))
            .map(|i| ((i.wrapping_mul(43) ^ (i >> 5)) & 0xff) as u8)
            .collect();
        let large_1m: Vec<u8> = (0..(1024 * 1024_usize))
            .map(|i| ((i.wrapping_mul(71) ^ (i >> 8)) & 0xff) as u8)
            .collect();

        entries.push((
            "100644",
            "med_32k.bin".to_owned(),
            write_loose_object(&git_dir, format, GitObjectKind::Blob, "blob", &med_32k),
        ));
        entries.push((
            "100644",
            "med_64k.bin".to_owned(),
            write_loose_object(&git_dir, format, GitObjectKind::Blob, "blob", &med_64k),
        ));
        entries.push((
            "100644",
            "large_256k.bin".to_owned(),
            write_loose_object(&git_dir, format, GitObjectKind::Blob, "blob", &large_256k),
        ));
        entries.push((
            "100644",
            "large_1m.bin".to_owned(),
            write_loose_object(&git_dir, format, GitObjectKind::Blob, "blob", &large_1m),
        ));
        let tree = write_tree(&git_dir, format, entries);
        let commit = write_commit(&git_dir, format, tree, &[], "cross-domain 1MiB", 900);
        fs::write(git_dir.join("refs/heads/main"), format!("{commit}\n")).expect("main");
        seed_node(&node, &git_dir, b"cross-domain-seed");

        // Refusal twins: require_distinct_failure_domain refuses default in-tree or nested store!
        let err_missing = node
            .runtime()
            .block_on(node.protect_raptorq_microsegments_in(
                &node.request_context(),
                RaptorProtectOptions {
                    require_distinct_failure_domain: true,
                    segment_profile_mode: RaptorSegmentProfileMode::MultiTier,
                    ..RaptorProtectOptions::default()
                },
            ));
        assert!(matches!(
            err_missing,
            Err(StorageMaintenanceRefusal::InvalidQuery(_))
        ));

        let nested_store = node.storage_root().join("nested-raptorq");
        let err_nested = node
            .runtime()
            .block_on(node.protect_raptorq_microsegments_in(
                &node.request_context(),
                RaptorProtectOptions {
                    repair_store: Some(nested_store.clone()),
                    require_distinct_failure_domain: true,
                    segment_profile_mode: RaptorSegmentProfileMode::MultiTier,
                    ..RaptorProtectOptions::default()
                },
            ));
        assert!(matches!(
            err_nested,
            Err(StorageMaintenanceRefusal::InvalidQuery(_))
        ));
        assert!(
            !nested_store.exists(),
            "refused nested repair_store must not be created on disk"
        );

        // Permitted twin: external failure domain outside storage_root + private key file!
        let external_store = scratch.0.join("secondary-failure-domain");
        let key_path = scratch.0.join("domain-key.secret");
        let ring = RaptorKeyRing::generate_random().expect("random key");
        ring.save_private_file(&key_path).expect("save key");

        let protected = node
            .runtime()
            .block_on(node.protect_raptorq_microsegments_in(
                &node.request_context(),
                RaptorProtectOptions {
                    repair_store: Some(external_store.clone()),
                    failure_domain_label: Some("az-secondary-vol2".to_owned()),
                    require_distinct_failure_domain: true,
                    key_file: Some(key_path.clone()),
                    segment_profile_mode: RaptorSegmentProfileMode::MultiTier,
                    ..RaptorProtectOptions::default()
                },
            ))
            .expect("multi-tier external domain protection must succeed");
        assert!(protected.failure_domain_isolation.distinct_path);
        assert_eq!(protected.failure_domain, "az-secondary-vol2");
        assert_eq!(protected.objects_oversized_skipped, 0);
        assert!(protected.tier1_medium_segments_created >= 1);
        assert!(protected.tier2_large_segments_created >= 1);
        assert!(
            protected.coding_amplification_per_mille < 1_500,
            "mixed 1 MiB corpus amplification must be < 1.5x, saw {}/1000",
            protected.coding_amplification_per_mille
        );
        assert!(protected.coding_beats_triple_replica);

        // Export baseline Git bundle before catastrophic primary fabric loss!
        let (_, before_bundle) = node
            .runtime()
            .block_on(node.export_full_git_bundle_in(
                &node.request_context(),
                &RefVisibility::new(),
                None,
            ))
            .expect("baseline full bundle");

        // TOTAL PRIMARY FABRIC DESTRUCTION: wipe EVERY object AND manifest in primary storage_root!
        let objects_deleted = remove_all_files_under(&node.storage_root().join("objects"));
        let manifests_deleted = remove_all_files_under(&node.storage_root().join("manifests"));
        assert!(objects_deleted >= 14, "expected >=14 objects deleted");
        assert!(manifests_deleted >= 2, "expected >=2 manifests deleted");

        // Stale-authority head pin must refuse BEFORE touching disk!
        let fake_head = fgit_types::RepositoryAuthorityHeadId::from_digest(
            fgit_types::DigestAlgorithmId::try_new(2).unwrap(),
            fgit_types::CANONICAL_CODEC_VERSION,
            fgit_types::DigestBytes::try_new(&[0xEE; 32]).unwrap(),
        );
        let stale_err = node.runtime().block_on(node.scrub_and_repair_in(
            &node.request_context(),
            NodeRepairOptions {
                apply: true,
                expected_head: Some(fake_head),
                repair_store: Some(external_store.clone()),
                key_file: Some(key_path.clone()),
                ..NodeRepairOptions::default()
            },
        ));
        assert!(matches!(
            stale_err,
            Err(StorageMaintenanceRefusal::StaleAuthorityBasis { .. })
        ));

        // Reconstruct EVERYTHING (including 64 KiB, 256 KiB, and 1 MiB blobs + manifests)
        // from the external failure-domain custody with 2 source symbols dropped per block!
        let repaired = node
            .runtime()
            .block_on(node.scrub_and_repair_in(
                &node.request_context(),
                NodeRepairOptions {
                    apply: true,
                    expected_head: Some(protected.authority_head),
                    repair_store: Some(external_store.clone()),
                    failure_domain_label: Some("az-secondary-vol2".to_owned()),
                    require_distinct_failure_domain: true,
                    key_file: Some(key_path.clone()),
                    drop_source_symbols_for_drill: 2,
                    ..NodeRepairOptions::default()
                },
            ))
            .expect("full primary fabric loss must reconstruct cleanly from secondary domain");
        assert_eq!(repaired.health.repairs_refused, 0);
        assert_eq!(repaired.objects_repaired, protected.objects_protected);
        assert!(repaired.inventory_complete);

        // Verify post-repair dry-run scrub reports 0 suspect targets and 100% bundle parity!
        let post_scrub = node
            .runtime()
            .block_on(node.scrub_and_repair_in(
                &node.request_context(),
                NodeRepairOptions {
                    apply: false,
                    repair_store: Some(external_store),
                    key_file: Some(key_path),
                    ..NodeRepairOptions::default()
                },
            ))
            .expect("post-repair dry-run scrub");
        assert_eq!(post_scrub.health.suspect_targets, 0);

        node.shutdown().expect("shutdown");
        let reopened = reopen_node(&config);
        let (_, after_bundle) = reopened
            .runtime()
            .block_on(reopened.export_full_git_bundle_in(
                &reopened.request_context(),
                &RefVisibility::new(),
                None,
            ))
            .expect("post-recovery full bundle");
        assert_eq!(
            after_bundle.bytes(),
            before_bundle.bytes(),
            "post-recovery bundle must match pre-destruction bundle byte-for-byte ({format:?})"
        );
        reopened.shutdown().expect("reopened shutdown");
    }
}

#[cfg(unix)]
#[test]
fn raptorq_multi_tier_mixed_corpus_achieves_under_1500_per_mille_and_deterministic_4097_pagination()
{
    let format = GitHashAlgorithm::Sha1;
    let scratch = Scratch::new("raptorq-mixed-corpus");
    let (node, _config) = open_node(&scratch.0, "corpus", format);
    let git_dir = scratch.0.join("git");
    init_bare_git_dir(&git_dir, format);

    let mut entries = Vec::new();
    // 40 small blobs (200 B .. 2 KiB)
    for i in 0..40_u32 {
        let len = 200 + (i as usize) * 45;
        let body: Vec<u8> = (0..len)
            .map(|b| ((b.wrapping_mul(13) + i as usize) & 0xff) as u8)
            .collect();
        entries.push((
            "100644",
            format!("src/small_{i:02}.rs"),
            write_loose_object(&git_dir, format, GitObjectKind::Blob, "blob", &body),
        ));
    }
    // 8 medium blobs (16 KiB .. 64 KiB)
    for i in 0..8_u32 {
        let len = (16 + (i as usize) * 6) * 1024;
        let body: Vec<u8> = (0..len)
            .map(|b| ((b.wrapping_mul(23) ^ (i as usize * 7)) & 0xff) as u8)
            .collect();
        entries.push((
            "100644",
            format!("assets/med_{i}.bin"),
            write_loose_object(&git_dir, format, GitObjectKind::Blob, "blob", &body),
        ));
    }
    // 2 large blobs (512 KiB and 2 MiB)
    for (idx, len) in [(0_u8, 512 * 1024_usize), (1_u8, 2 * 1024 * 1024_usize)] {
        let body: Vec<u8> = (0..len)
            .map(|b| ((b.wrapping_mul(37) ^ (b >> 9) ^ idx as usize) & 0xff) as u8)
            .collect();
        entries.push((
            "100644",
            format!("blobs/large_{idx}.bin"),
            write_loose_object(&git_dir, format, GitObjectKind::Blob, "blob", &body),
        ));
    }
    let tree = write_tree(&git_dir, format, entries);
    let commit = write_commit(&git_dir, format, tree, &[], "mixed 100B-2MiB corpus", 950);
    fs::write(git_dir.join("refs/heads/main"), format!("{commit}\n")).expect("main");
    seed_node(&node, &git_dir, b"mixed-corpus-seed");

    let external_store = scratch.0.join("mixed-domain");
    let key_path = scratch.0.join("mixed.key");
    let ring = RaptorKeyRing::generate_random().expect("gen key");
    ring.save_private_file(&key_path).expect("save key");

    let t0 = Instant::now();
    let prot = node
        .runtime()
        .block_on(node.protect_raptorq_microsegments_in(
            &node.request_context(),
            RaptorProtectOptions {
                repair_store: Some(external_store.clone()),
                require_distinct_failure_domain: true,
                key_file: Some(key_path.clone()),
                segment_profile_mode: RaptorSegmentProfileMode::MultiTier,
                ..RaptorProtectOptions::default()
            },
        ))
        .expect("mixed corpus multi-tier protect");
    let elapsed_ms = t0.elapsed().as_millis();

    let persisted_amp_per_mille = prot.persisted_bundle_bytes * 1_000 / prot.raw_object_bytes;
    println!(
        "\nRAPTORQ_HARDENING_AMP_BENCH: raw_bytes={} segment_bytes={} symbol_bytes={} persisted_bytes={} triple_replica_bytes={} symbol_amp_per_mille={} persisted_amp_per_mille={} tier0={} tier1={} tier2={} oversized_skipped={} elapsed_ms={}",
        prot.raw_object_bytes,
        prot.microsegment_bytes,
        prot.raptorq_symbol_bytes,
        prot.persisted_bundle_bytes,
        prot.triple_replica_bytes,
        prot.coding_amplification_per_mille,
        persisted_amp_per_mille,
        prot.tier0_microsegments_created,
        prot.tier1_medium_segments_created,
        prot.tier2_large_segments_created,
        prot.objects_oversized_skipped,
        elapsed_ms,
    );
    assert_eq!(prot.objects_oversized_skipped, 0);
    assert!(prot.tier1_medium_segments_created >= 1);
    assert!(prot.tier2_large_segments_created >= 1);
    assert!(
        prot.coding_amplification_per_mille < 1_500,
        "multi-tier mixed corpus symbol amplification must be < 1.5x, saw {}/1000",
        prot.coding_amplification_per_mille
    );
    assert!(
        persisted_amp_per_mille < 1_500,
        "multi-tier mixed corpus persisted amplification must be < 1.5x, saw {persisted_amp_per_mille}/1000"
    );
    assert!(prot.coding_beats_triple_replica);

    // Now verify deterministic cursor-paginated walk across >4,096 (4,097) sorted
    // manifests in an external failure-domain store (zero dropped targets!).
    let (node_pag, _cfg_pag) = open_node(&scratch.0, "pag4097", GitHashAlgorithm::Sha256);
    let git_pag = scratch.0.join("git-pag");
    init_bare_git_dir(&git_pag, GitHashAlgorithm::Sha256);
    let p_blob = write_loose_object(
        &git_pag,
        GitHashAlgorithm::Sha256,
        GitObjectKind::Blob,
        "blob",
        b"deterministic-4097-pagination-payload\n",
    );
    let p_tree = write_tree(
        &git_pag,
        GitHashAlgorithm::Sha256,
        vec![("100644", "p.txt".to_owned(), p_blob)],
    );
    let p_commit = write_commit(
        &git_pag,
        GitHashAlgorithm::Sha256,
        p_tree,
        &[],
        "pag seed",
        960,
    );
    fs::write(git_pag.join("refs/heads/main"), format!("{p_commit}\n")).expect("main");
    seed_node(&node_pag, &git_pag, b"pag-seed");

    let pag_store = scratch.0.join("pag-external-store");
    let pag_key = scratch.0.join("pag.key");
    ring.save_private_file(&pag_key).expect("save pag key");
    let pag_prot = node_pag
        .runtime()
        .block_on(node_pag.protect_raptorq_microsegments_in(
            &node_pag.request_context(),
            RaptorProtectOptions {
                repair_store: Some(pag_store.clone()),
                require_distinct_failure_domain: true,
                key_file: Some(pag_key.clone()),
                segment_profile_mode: RaptorSegmentProfileMode::MultiTier,
                ..RaptorProtectOptions::default()
            },
        ))
        .expect("protect pagination seed");
    assert_eq!(pag_prot.manifest_ids.len(), 1);
    let seed_id = pag_prot.manifest_ids[0];
    let seed_hex = fgit_crypto::lowercase_hex(seed_id.as_internal_object_id().digest().as_bytes());
    let seed_manifest_bytes = fs::read(
        pag_store
            .join("manifests")
            .join(format!("{seed_hex}.manifest")),
    )
    .expect("seed mirrored manifest");
    let seed_manifest = fgit_object_fabric::fabric::SegmentManifest::decode(
        &seed_manifest_bytes,
        &fgit_object_fabric::fabric::ManifestLimits::default(),
    )
    .expect("decode seed manifest");
    let seed_wire =
        fs::read(pag_store.join("raptorq").join(format!("{seed_hex}.rq"))).expect("seed rq bundle");

    // Populate 4,096 additional distinct manifests in both primary fabric and
    // external mirror + external .rq custody so every probe returns Verified
    // while proving full >4,096 deterministic cursor pagination.
    let primary_manifests_dir = node_pag.storage_root().join("manifests");
    fs::create_dir_all(&primary_manifests_dir).expect("primary manifests dir");
    const TOTAL_MANIFESTS: usize = 4097;
    for ordinal in 1..TOTAL_MANIFESTS {
        let placement = fgit_object_fabric::fabric::PlacementReceipt::new(
            fgit_object_fabric::fabric::PlacementBackend::ExternalFailureDomain,
            fgit_resource::OpaqueHandle::new(format!("ext-pag-{ordinal}").as_bytes()).unwrap(),
            fgit_resource::OpaqueHandle::new(b"external-pag-domain").unwrap(),
            fgit_resource::OpaqueHandle::new(b"fgit-raptorq-epoch-1").unwrap(),
        );
        let manifest = fgit_object_fabric::fabric::SegmentManifest::new(
            seed_manifest.namespace().to_vec(),
            seed_manifest.segment_digest(),
            seed_manifest.entries().to_vec(),
            vec![placement],
            &fgit_object_fabric::fabric::ManifestLimits::default(),
        )
        .expect("build distinct manifest");
        let mid = manifest.identity().expect("manifest identity");
        let hex = fgit_crypto::lowercase_hex(mid.as_internal_object_id().digest().as_bytes());
        let encoded = manifest.encode().expect("encode manifest");
        fs::write(
            primary_manifests_dir.join(format!("{hex}.manifest")),
            &encoded,
        )
        .expect("write primary manifest");
        fs::write(
            pag_store.join("manifests").join(format!("{hex}.manifest")),
            &encoded,
        )
        .expect("write mirrored manifest");
        fs::write(
            pag_store.join("raptorq").join(format!("{hex}.rq")),
            &seed_wire,
        )
        .expect("write external rq bundle");
    }

    // Walk all 4,097 targets across bounded cursor pages (max_pages=2, max_targets=512 -> 1024/call)
    // and assert deterministic total coverage with zero dropped targets!
    let mut cursor = None;
    let mut total_checked = 0_usize;
    let mut windows = 0_usize;
    loop {
        let rep = node_pag
            .runtime()
            .block_on(node_pag.scrub_and_repair_in(
                &node_pag.request_context(),
                NodeRepairOptions {
                    apply: false,
                    repair_store: Some(pag_store.clone()),
                    key_file: Some(pag_key.clone()),
                    max_targets: 512,
                    max_pages: Some(2),
                    cursor,
                    ..NodeRepairOptions::default()
                },
            ))
            .expect("paginated cursor window over 4097 external targets");
        assert_eq!(rep.targets_loaded, TOTAL_MANIFESTS);
        assert_eq!(rep.skipped_before_cursor, total_checked);
        total_checked += rep.health.checked_targets as usize;
        windows += 1;
        if rep.inventory_complete {
            assert_eq!(rep.remaining_targets, 0);
            assert!(rep.next_cursor.is_none());
            break;
        }
        cursor = rep.next_cursor;
        assert!(cursor.is_some());
    }
    assert_eq!(total_checked, TOTAL_MANIFESTS);
    assert!(
        windows >= 4,
        "expected >=4 bounded cursor windows, got {windows}"
    );

    node.shutdown().expect("shutdown mixed corpus node");
    node_pag.shutdown().expect("shutdown pagination node");
}

#[cfg(unix)]
#[test]
fn raptorq_recovers_pc9g_segment_stored_repository_after_segments_and_manifests_loss() {
    let format = GitHashAlgorithm::Sha256;
    let scratch = Scratch::new("raptorq-pc9g-seg-loss");
    let (node, config) = open_node(&scratch.0, "node", format);
    let git_dir = scratch.0.join("git");
    init_bare_git_dir(&git_dir, format);

    // Build 8 commits + a 512 KiB pseudo-random blob so import stores the
    // batch inside a pc9g `.seg` under `segments/` rather than loose objects.
    let mut parent: Option<GitOid> = None;
    let mut tracked_blobs: Vec<(GitOid, Vec<u8>)> = Vec::new();
    for idx in 0_u32..24 {
        let body = if idx == 23 {
            let mut big = Vec::with_capacity(512 * 1024);
            let mut state: u64 = 0x5E67_1234_ABCD_EF01;
            for _ in 0..(512 * 1024) {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                big.push((state & 0xFF) as u8);
            }
            big
        } else {
            format!("pc9g-segment-commit-{idx:02}-payload\n").into_bytes()
        };
        let blob = write_loose_object(&git_dir, format, GitObjectKind::Blob, "blob", &body);
        tracked_blobs.push((blob, body));
        let tree = write_tree(
            &git_dir,
            format,
            vec![("100644", format!("file-{idx:02}.bin"), blob)],
        );
        let parents: Vec<GitOid> = parent.into_iter().collect();
        let commit = write_commit(
            &git_dir,
            format,
            tree,
            &parents,
            &format!("segment commit {idx}"),
            900 + u64::from(idx),
        );
        parent = Some(commit);
    }
    let tip = parent.expect("tip commit");
    fs::write(git_dir.join("refs/heads/main"), format!("{tip}\n")).expect("main ref");
    seed_node(&node, &git_dir, b"pc9g-segment-seed");

    let storage_root = scratch.0.join("node");
    let segments_dir = storage_root.join("segments");
    assert!(
        segments_dir.is_dir(),
        "batch import of 72 objects (>= SEGMENT_BATCH_MIN_OBJECTS=64) must store objects in pc9g segments/"
    );

    let external_store = scratch.0.join("external-seg-domain");
    let key_path = scratch.0.join("external-seg.key");
    let ring = RaptorKeyRing::generate_random().expect("generate key ring");
    ring.save_private_file(&key_path).expect("save key file");

    let prot = node
        .runtime()
        .block_on(node.protect_raptorq_microsegments_in(
            &node.request_context(),
            RaptorProtectOptions {
                repair_store: Some(external_store.clone()),
                failure_domain_label: Some("seg-rack-b".to_owned()),
                require_distinct_failure_domain: true,
                key_file: Some(key_path.clone()),
                segment_profile_mode: RaptorSegmentProfileMode::MultiTier,
                ..RaptorProtectOptions::default()
            },
        ))
        .expect("protect pc9g segment-stored repository");
    assert_eq!(prot.objects_oversized_skipped, 0);
    assert_eq!(prot.objects_protected, prot.objects_in_closure);
    assert!(prot.total_storage_amplification_per_mille > prot.coding_amplification_per_mille);
    node.shutdown()
        .expect("shutdown before primary segment loss");

    // Simulate catastrophic primary loss: move BOTH `segments/` and `manifests/`
    // (and any `objects/`) out of `<storage_root>`.
    let displaced = scratch.0.join("displaced-primary");
    fs::create_dir_all(&displaced).expect("displaced dir");
    for sub in ["segments", "manifests", "objects"] {
        let p = storage_root.join(sub);
        if p.exists() {
            fs::rename(&p, displaced.join(sub)).expect("move primary dir aside");
        }
    }

    let damaged = reopen_node(&config);
    assert!(
        damaged.read_git_object(tip).is_err(),
        "primary read must fail after segments/ and manifests/ loss"
    );

    // Recover 100% of closure objects from the external RaptorQ custody domain!
    let repaired = damaged
        .runtime()
        .block_on(damaged.scrub_and_repair_in(
            &damaged.request_context(),
            NodeRepairOptions {
                apply: true,
                repair_store: Some(external_store),
                key_file: Some(key_path),
                drop_source_symbols_for_drill: 1,
                ..NodeRepairOptions::default()
            },
        ))
        .expect("repair pc9g segment-stored repo from external domain");
    assert_eq!(repaired.health.repairs_refused, 0);
    assert!(repaired.repair_refusals.is_empty());
    assert_eq!(repaired.objects_repaired, prot.objects_in_closure);
    damaged.shutdown().expect("shutdown after repair");

    // Cold reopen must read every blob and commit byte-for-byte identically!
    let verified = reopen_node(&config);
    assert!(verified.read_git_object(tip).is_ok());
    for (oid, expected_body) in &tracked_blobs {
        let obj = verified
            .read_git_object(*oid)
            .expect("repaired segment object must read cleanly after cold reopen");
        assert_eq!(obj.payload(), expected_body.as_slice());
    }
    verified.shutdown().expect("shutdown verified node");
}
