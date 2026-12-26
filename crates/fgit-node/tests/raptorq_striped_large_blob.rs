#![forbid(unsafe_code)]
//! Integration tests for `DUR-002-STRIPED-V2` systematic `(k, m)` multi-domain
//! striping, 4 MiB Merkle-bound chunked large-blob protection/repair (`10 MiB`),
//! atomic `DUR-002 -> DUR-002-STRIPED-V2` migration, key revocation, stale-head
//! refusal, same-device fail-closed enforcement, and Asupersync cancellation
//! cleanup (`frankengit-738g`). The same real node and domain fixtures exercise
//! mixed local and global LRC repair (`frankengit-1vgmt`).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use fgit_authority::{ExpectedOld, IdempotencyKey, ProposedNew, RefCommand};
use fgit_crypto::{GitObjectKind, KeyEpoch, git_object_id};
use fgit_node::storage_maintenance::{
    LrcPoRAuditOptions, LrcProtectOptions, LrcRepairOptions, NodeRepairOptions, RaptorKeyRing,
    RaptorProtectOptions, RaptorSegmentProfileMode, StorageMaintenanceRefusal,
    StripedProtectOptions, StripedRepairOptions, UnprotectedObject, striped_profile_active_path,
};
use fgit_node::{LoopbackReceiveSession, NodeConfig, OneNode};
use fgit_raptorq::{
    CHUNK_BLOCK_BYTES, LrcChunkedManifest, LrcGeometry, LrcManifestInputs, RaptorRefusal,
    STRIPED_DURABLE_CLASS, STRIPED_PROFILE_ID, StripeGeometry,
};
use fgit_runtime::{BudgetClass, BudgetPolicy, ClassLimits};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, GitOid, PrincipalId, RefName, RepositoryId, TenantId,
};

const OWNER: PrincipalId = PrincipalId::from_bytes([0x51; 16]);
const TENANT: TenantId = TenantId::from_bytes([0x61; 16]);
const REPO: RepositoryId = RepositoryId::from_bytes([0x62; 16]);
static NEXT_SCRATCH: AtomicU64 = AtomicU64::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "fg-striped-{label}-{}-{}",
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

/// An unoptimised build codes some of these objects for longer than the 15 s an ordinary request may use.
/// The commands that run these operations take their limit from the operator instead.
fn patient_budgets() -> BudgetPolicy {
    BudgetPolicy::finite_defaults()
        .with_class_limits(
            BudgetClass::Database,
            ClassLimits::finite(Duration::from_secs(600), 1_000_000, 50_000_000),
        )
        .expect("finite limits")
}

fn open_node(root: &Path, name: &str, format: GitHashAlgorithm) -> (OneNode, PathBuf) {
    let storage_root = root.join(name);
    let config = NodeConfig::new(storage_root.clone(), TENANT, REPO)
        .with_object_format(format)
        .with_worker_threads(2)
        .with_runtime_budgets(patient_budgets());
    let (mut node, _) = OneNode::init(config).expect("init OneNode");
    let head = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .expect("head");
    node.bring_into_service(head.receipt().generation())
        .expect("bring into service");
    (node, storage_root)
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
        let _ = std::fmt::Write::write_fmt(&mut body, format_args!("parent {parent}\n"));
    }
    let _ = std::fmt::Write::write_fmt(
        &mut body,
        format_args!(
            "author Striped <striped@example.invalid> {ts} +0000\n\
             committer Striped <striped@example.invalid> {ts} +0000\n\n{message}\n"
        ),
    );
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

fn make_deterministic_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut out = vec![0_u8; len];
    let mut state = seed ^ 0x9e37_79b9_7f4a_7c15;
    for chunk in out.chunks_mut(8) {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let bytes = state.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    out
}

fn count_pending_files(root: &Path) -> usize {
    if !root.exists() {
        return 0;
    }
    let mut stack = vec![root.to_path_buf()];
    let mut count = 0_usize;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| name.ends_with(".pending"))
            {
                count += 1;
            }
        }
    }
    count
}

fn remove_all_files_recursively(root: &Path) -> usize {
    if !root.exists() {
        return 0;
    }
    let mut stack = vec![root.to_path_buf()];
    let mut removed = 0_usize;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if fs::remove_file(&path).is_ok() {
                removed += 1;
            }
        }
    }
    removed
}

fn domain_dirs(base: &Path, count: usize) -> Vec<PathBuf> {
    (0..count)
        .map(|i| base.join(format!("domain-{i:02}")))
        .collect()
}

fn seed_repo_with_large_blob(
    root: &Path,
    format: GitHashAlgorithm,
    large_blob_len: usize,
    seed: u64,
) -> (PathBuf, GitOid, Vec<u8>, GitOid) {
    let git_dir = root.join(format!("src-{format:?}.git"));
    init_bare_git_dir(&git_dir, format);
    let large_payload = make_deterministic_bytes(large_blob_len, seed);
    let large_oid = write_loose_object(
        &git_dir,
        format,
        GitObjectKind::Blob,
        "blob",
        &large_payload,
    );
    let small_payload = b"normal small source file for striped raptorq test\n";
    let small_oid =
        write_loose_object(&git_dir, format, GitObjectKind::Blob, "blob", small_payload);
    let medium_payload = make_deterministic_bytes(96 * 1024, seed ^ 0x4444);
    let medium_oid = write_loose_object(
        &git_dir,
        format,
        GitObjectKind::Blob,
        "blob",
        &medium_payload,
    );
    let tree_oid = write_tree(
        &git_dir,
        format,
        vec![
            ("100644", "large.bin".to_owned(), large_oid),
            ("100644", "medium.bin".to_owned(), medium_oid),
            ("100644", "small.txt".to_owned(), small_oid),
        ],
    );
    let commit_oid = write_commit(
        &git_dir,
        format,
        tree_oid,
        &[],
        "seed striped v2 large-blob repository",
        1_700_000_000,
    );
    fs::write(git_dir.join("refs/heads/main"), format!("{commit_oid}\n")).expect("ref main");
    (git_dir, large_oid, large_payload, commit_oid)
}

#[test]
fn lrc_fallback_restores_a_missing_shard_and_a_corrupt_peer_once() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("lrc-mixed");
        let (node, _) = open_node(&scratch.0, "node", format);
        let (src, oid, _, _) = seed_repo_with_large_blob(&scratch.0, format, 128 * 1024, 71);
        seed_node(&node, &src, b"seed-lrc");
        let domains = domain_dirs(&scratch.0, 12);
        let request = node.request_context();
        let rt = node.runtime();
        let protected = rt
            .block_on(node.protect_raptorq_lrc_in(
                &request,
                LrcProtectOptions {
                    domain_stores: domains.clone(),
                    allow_logical_domain_test_only: true,
                    ..Default::default()
                },
            ))
            .expect("protect");
        let options = LrcRepairOptions {
            expected_head: Some(protected.authority_head),
            domain_stores: domains.clone(),
            allow_logical_domain_test_only: true,
            apply: true,
            ..Default::default()
        };
        let paths: Vec<_> = domains
            .iter()
            .enumerate()
            .map(|(i, root)| {
                root.join("lrc_v3/shards")
                    .join(format!("{oid}.c0000.d{i:02}.fgls"))
            })
            .collect();
        let original: Vec<_> = paths.iter().map(|p| fs::read(p).expect("shard")).collect();
        let assert_intact = || {
            for (path, expected) in paths.iter().zip(&original) {
                assert!(fs::read(path).expect("restored") == *expected, "{path:?}");
            }
        };
        let run = |opts| {
            rt.block_on(node.repair_raptorq_lrc_in(&request, opts))
                .expect("repair")
        };
        fs::remove_file(&paths[0]).expect("one missing shard");
        let mut damaged = original[1].clone();
        damaged[300] ^= 0x80;
        fs::write(&paths[1], &damaged).expect("same-length corruption");
        let preview = run(LrcRepairOptions {
            apply: false,
            ..options.clone()
        });
        assert_eq!(preview.dry_run_repairable_objects, 1);
        assert_eq!(preview.domain_shards_healed, 0);
        assert_eq!(
            run(LrcRepairOptions {
                heal_missing_domains: false,
                ..options.clone()
            })
            .domain_shards_healed,
            0
        );
        assert!(!paths[0].exists());
        assert!(fs::read(&paths[1]).expect("unchanged") == damaged);

        // Cancellation while staging either file must leave both original
        // paths untouched. Observe the files instead of counting polls.
        for cancel_at in [1, 2] {
            let cancelled = rt.block_on(node.repair_raptorq_lrc_controlled_in(
                &request,
                options.clone(),
                &mut || count_pending_files(&scratch.0) < cancel_at,
            ));
            assert!(matches!(
                cancelled,
                Err(StorageMaintenanceRefusal::Cancelled)
            ));
            assert_eq!(count_pending_files(&scratch.0), 0);
            assert!(!paths[0].exists());
            assert!(fs::read(&paths[1]).expect("unchanged") == damaged);
        }

        let repaired = run(options.clone());
        assert_eq!(repaired.domain_shards_healed, 2);
        assert_eq!(repaired.surviving_domains_min, 10);
        assert_eq!(repaired.global_raptorq_decodes, 1);
        assert_eq!(repaired.local_xor_repairs, 0);
        assert_eq!(repaired.repair_shards_read, 11);
        assert_eq!(
            repaired.repair_bytes_read,
            original[1..].iter().map(|s| s.len() as u64).sum::<u64>()
        );
        assert_intact();
        let retry = run(options.clone());
        assert_eq!(retry.domain_shards_healed, 0);
        assert_eq!(retry.repair_shards_read, 0);

        // A directory in place of the erased file lets staging finish but
        // prevents its rename. The same-size damage must be repaired before
        // that rename, so a retry can still find all remaining work by size.
        fs::remove_file(&paths[0]).expect("lose shard again");
        fs::create_dir(&paths[0]).expect("obstruct rename");
        fs::write(&paths[1], &damaged).expect("damage peer again");
        let obstructed = rt.block_on(node.repair_raptorq_lrc_in(&request, options.clone()));
        assert!(matches!(
            obstructed,
            Err(StorageMaintenanceRefusal::Io {
                operation: "rename_lrc_file",
                ..
            })
        ));
        assert_eq!(count_pending_files(&scratch.0), 0);
        assert!(fs::read(&paths[1]).expect("peer") == original[1]);
        fs::remove_dir(&paths[0]).expect("unblock rename");
        let resumed = run(options.clone());
        assert_eq!(resumed.domain_shards_healed, 1);
        assert_eq!(resumed.repair_shards_read, 4);
        assert_intact();

        // Independent losses in two groups cost one complete k-shard read.
        for i in [0, 4] {
            fs::remove_file(&paths[i]).expect("independent loss");
        }
        let local = run(options.clone());
        assert_eq!(local.local_xor_repairs, 2);
        assert_eq!(local.global_raptorq_decodes, 0);
        assert_eq!(local.repair_shards_read, 8);
        assert_eq!(local.global_equivalent_bytes, local.repair_bytes_read);
        assert_eq!(local.bandwidth_reduction_per_mille, 0);
        assert_intact();
        fs::remove_file(&paths[8]).expect("lose XOR parity");
        let single = run(options.clone());
        assert_eq!(single.repair_shards_read, 4);
        assert_eq!(single.bandwidth_reduction_per_mille, 500);
        assert_intact();

        // Global parity has no XOR group. The already checked primary is
        // sufficient to regenerate its bytes without reading peer shards.
        fs::remove_file(&paths[10]).expect("lose global parity");
        let parity = run(options.clone());
        assert_eq!(parity.domain_shards_healed, 1);
        assert_eq!(parity.local_xor_repairs, 0);
        assert_eq!(parity.global_raptorq_decodes, 0);
        assert_eq!(parity.repair_shards_read, 0);
        assert_eq!(parity.repair_bytes_read, 0);
        assert_eq!(
            parity.global_equivalent_bytes,
            single.global_equivalent_bytes
        );
        assert_eq!(parity.bandwidth_reduction_per_mille, 1000);
        assert_intact();

        // A crash between the last shard write and manifest publication
        // must remain observable and repairable without another shard read.
        let replica = domains[0]
            .join("lrc_v3/manifests")
            .join(format!("{oid}.fglc"));
        let manifest = fs::read(&replica).expect("replica");
        fs::remove_file(&replica).expect("missing replica");
        let retry = run(options);
        assert_eq!(retry.repair_shards_read, 0);
        assert_eq!(retry.domain_shards_healed, 0);
        assert!(fs::read(replica).expect("restored replica") == manifest);

        // Audit-driven healing must use the same global reconstruction and
        // account for the actual repair reads separately from audit traffic.
        for i in [0, 1] {
            fs::remove_file(&paths[i]).expect("same-group loss");
        }
        let audit_options = |nonce| LrcPoRAuditOptions {
            domain_stores: domains.clone(),
            allow_logical_domain_test_only: true,
            base_nonce: [nonce; 32],
            heal: true,
            ..Default::default()
        };
        let cancelled = rt.block_on(node.audit_por_lrc_controlled_in(
            &request,
            audit_options(6),
            &mut || count_pending_files(&scratch.0) < 2,
        ));
        assert!(matches!(
            cancelled,
            Err(StorageMaintenanceRefusal::Cancelled)
        ));
        assert_eq!(count_pending_files(&scratch.0), 0);
        assert!(!paths[0].exists() && !paths[1].exists());
        let audit = |nonce| {
            rt.block_on(node.audit_por_lrc_in(&request, audit_options(nonce)))
                .expect("audit")
        };
        let healed = audit(7);
        assert_eq!(healed.shards_failed, 2);
        assert_eq!(healed.shards_healed, 2);
        assert_eq!(healed.global_raptorq_decodes, 1);
        assert_eq!(healed.repair_shards_read, 10);
        assert_intact();
        let clean = audit(8);
        assert_eq!(clean.shards_verified, clean.shards_audited);
        assert_eq!(clean.shards_failed, 0);
        assert_eq!(clean.shards_healed, 0);
        node.shutdown().expect("shutdown");
    }
}

#[test]
fn lrc_reuses_only_a_verified_primary_and_isolates_chunk_repair_reads() {
    for (format, geometry) in [
        (GitHashAlgorithm::Sha1, LrcGeometry::preset_6_2_2()),
        (GitHashAlgorithm::Sha256, LrcGeometry::preset_8_2_2()),
    ] {
        let scratch = Scratch::new("lrc-chunks");
        let (node, storage) = open_node(&scratch.0, "node", format);
        let (src, oid, payload, _) =
            seed_repo_with_large_blob(&scratch.0, format, CHUNK_BLOCK_BYTES + 128 * 1024, 83);
        seed_node(&node, &src, b"seed-lrc-chunks");
        let domains = domain_dirs(&scratch.0, usize::from(geometry.total_shards()));
        let rt = node.runtime();
        let request = node.request_context();
        let protected = rt
            .block_on(node.protect_raptorq_lrc_in(
                &request,
                LrcProtectOptions {
                    geometry,
                    domain_stores: domains.clone(),
                    allow_logical_domain_test_only: true,
                    ..Default::default()
                },
            ))
            .expect("protect both chunks");
        let repair = |apply| {
            rt.block_on(node.repair_raptorq_lrc_in(
                &request,
                LrcRepairOptions {
                    expected_head: Some(protected.authority_head),
                    geometry,
                    domain_stores: domains.clone(),
                    apply,
                    allow_logical_domain_test_only: true,
                    ..Default::default()
                },
            ))
        };
        let path = |chunk, domain: usize| {
            domains[domain]
                .join("lrc_v3/shards")
                .join(format!("{oid}.c{chunk:04}.d{domain:02}.fgls"))
        };
        let global = usize::from(geometry.k + geometry.l);
        let parity = path(1, global);
        let original = fs::read(&parity).expect("global parity");
        let replica = domains[0]
            .join("lrc_v3/manifests")
            .join(format!("{oid}.fglc"));
        let canonical = fs::read(&replica).expect("manifest");
        let manifest = LrcChunkedManifest::decode_verified(&canonical).expect("verified manifest");
        assert_eq!(manifest.chunks.len(), 2);
        let last = &manifest.chunks[1];
        let bytes = |lens: &[u32]| lens.iter().map(|&n| u64::from(n)).sum::<u64>();
        let baseline = bytes(&last.shard_byte_lens[..usize::from(geometry.k)]);
        fs::remove_file(&parity).expect("lose only global parity");

        // These replicas have valid framing and checksums. A valid Git OID
        // alone cannot authorize publication against either false commitment.
        for change_payload in [true, false] {
            let mut inputs = LrcManifestInputs {
                object_format: format,
                native_oid: oid,
                object_kind: manifest.object_kind,
                total_payload_bytes: manifest.total_payload_bytes,
                payload_commitment: manifest.payload_commitment,
                chunk_size_bytes: manifest.chunk_size_bytes,
                geometry,
                key_metadata: manifest.key_metadata,
                chunks: manifest.chunks.clone(),
            };
            if change_payload {
                inputs.payload_commitment[0] ^= 1;
            } else {
                inputs.chunks[1].shard_por_roots[global][0] ^= 1;
            }
            let inconsistent = LrcChunkedManifest::build(inputs).expect("consistent framing");
            fs::write(&replica, inconsistent.encode()).expect("replace first replica");
            assert!(matches!(
                repair(true),
                Err(StorageMaintenanceRefusal::Raptor(
                    RaptorRefusal::CandidateCommitmentMismatch
                ))
            ));
            assert!(!parity.exists());
            assert_eq!(count_pending_files(&scratch.0), 0);
        }
        fs::write(&replica, &canonical).expect("restore correct manifest");
        let preview = repair(false).expect("preview");
        assert_eq!(preview.dry_run_repairable_objects, 1);
        assert_eq!(preview.repair_bytes_read, 0);
        assert!(!parity.exists());
        let restored = repair(true).expect("regenerate global parity");
        assert_eq!(restored.domain_shards_healed, 1);
        assert_eq!(restored.global_equivalent_bytes, baseline);
        assert_eq!(restored.repair_shards_read, 0);
        assert!(fs::read(&parity).expect("regenerated parity") == original);

        // Decode the short final chunk without reading the intact 4 MiB chunk.
        let first = fs::read(path(1, 0)).expect("first data shard");
        let second = fs::read(path(1, 1)).expect("second data shard");
        for domain in [0, 1] {
            fs::remove_file(path(1, domain)).expect("erase within one group");
        }
        let paired = repair(true).expect("decode only damaged chunk");
        assert_eq!(paired.global_raptorq_decodes, 1);
        assert_eq!(paired.repair_shards_read, domains.len() - 2);
        assert_eq!(paired.repair_bytes_read, bytes(&last.shard_byte_lens[2..]));
        assert_eq!(paired.global_equivalent_bytes, baseline);
        assert!(fs::read(path(1, 0)).expect("first restored") == first);
        assert!(fs::read(path(1, 1)).expect("second restored") == second);

        // Without the primary, every chunk must be reconstructed and verified.
        fs::remove_file(&parity).expect("lose global parity again");
        assert!(remove_all_files_recursively(&storage.join("objects")) > 0);
        assert!(node.read_git_object(oid).is_err());
        let rebuilt = repair(true).expect("recover the primary and parity");
        assert_eq!(rebuilt.chunked_large_objects_repaired, 1);
        assert!(rebuilt.repair_shards_read >= 2 * domains.len() - 1);
        assert_eq!(
            node.read_git_object(oid).expect("primary").payload(),
            payload
        );
        assert!(fs::read(&parity).expect("rebuilt parity") == original);
        assert_eq!(repair(true).expect("clean retry").repair_shards_read, 0);
        node.shutdown().expect("shutdown");
    }
}

#[test]
fn same_device_and_overlapping_domain_stores_refuse_fail_closed() {
    let scratch = Scratch::new("same-dev-refusal");
    let (node, storage_root) = open_node(&scratch.0, "node", GitHashAlgorithm::Sha1);
    let (git_dir, _, _, _) = seed_repo_with_large_blob(&scratch.0, GitHashAlgorithm::Sha1, 4096, 1);
    seed_node(&node, &git_dir, b"seed-same-dev");
    let req = node.request_context();
    let domains = domain_dirs(&scratch.0, 8);

    // 1) Wrong domain count fails closed.
    let err_count = node
        .runtime()
        .block_on(node.protect_raptorq_striped_in(
            &req,
            StripedProtectOptions {
                domain_stores: domains[..7].to_vec(),
                allow_logical_domain_test_only: true,
                ..StripedProtectOptions::default()
            },
        ))
        .expect_err("wrong domain count must fail closed");
    assert!(matches!(
        err_count,
        StorageMaintenanceRefusal::InvalidQuery(_)
    ));

    // 2) Overlapping path inside storage_root fails closed even with logical flag.
    let mut inside_storage = domains.clone();
    inside_storage[0] = storage_root.join("nested-domain");
    let err_inside = node
        .runtime()
        .block_on(node.protect_raptorq_striped_in(
            &req,
            StripedProtectOptions {
                domain_stores: inside_storage,
                allow_logical_domain_test_only: true,
                ..StripedProtectOptions::default()
            },
        ))
        .expect_err("domain inside storage_root must fail closed");
    assert!(matches!(
        err_inside,
        StorageMaintenanceRefusal::InvalidQuery(_)
    ));

    // 3) Nested pair among domains fails closed.
    let mut nested_pair = domains.clone();
    nested_pair[1] = nested_pair[0].join("child");
    let err_nested = node
        .runtime()
        .block_on(node.protect_raptorq_striped_in(
            &req,
            StripedProtectOptions {
                domain_stores: nested_pair,
                allow_logical_domain_test_only: true,
                ..StripedProtectOptions::default()
            },
        ))
        .expect_err("overlapping domain pair must fail closed");
    assert!(matches!(
        err_nested,
        StorageMaintenanceRefusal::InvalidQuery(_)
    ));

    // 4) Same st_dev WITHOUT explicit logical-domain test opt-in fails closed!
    let err_same_dev = node
        .runtime()
        .block_on(node.protect_raptorq_striped_in(
            &req,
            StripedProtectOptions {
                domain_stores: domains.clone(),
                allow_logical_domain_test_only: false,
                ..StripedProtectOptions::default()
            },
        ))
        .expect_err("same-device dual-shard placement must refuse fail-closed by default");
    assert!(matches!(
        err_same_dev,
        StorageMaintenanceRefusal::InvalidQuery(_)
    ));

    // 5) With explicit logical-domain test opt-in, succeeds and surfaces explicit non_claim.
    let report = node
        .runtime()
        .block_on(node.protect_raptorq_striped_in(
            &req,
            StripedProtectOptions {
                domain_stores: domains,
                allow_logical_domain_test_only: true,
                ..StripedProtectOptions::default()
            },
        ))
        .expect("explicit logical-domain test opt-in must succeed");
    assert!(!report.all_distinct_devices);
    assert_eq!(report.non_claim, Some("logical_domain_test_only"));

    node.shutdown().expect("shutdown");
}

#[test]
fn striped_6_2_protects_and_recovers_10mib_and_normal_objects_under_1_45x_in_sha1_and_sha256() {
    for (alg_idx, format) in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256]
        .into_iter()
        .enumerate()
    {
        let scratch = Scratch::new(&format!("10mib-{alg_idx}"));
        let (node, storage_root) = open_node(&scratch.0, "node", format);
        let ten_mib = 10 * 1024 * 1024;
        let (git_dir, large_oid, large_payload, commit_oid) =
            seed_repo_with_large_blob(&scratch.0, format, ten_mib, 0x7380_0000 + alg_idx as u64);
        seed_node(&node, &git_dir, b"seed-10mib");

        let domains = domain_dirs(&scratch.0, 8);
        let key_path = scratch.0.join("operator.key");
        let ring = RaptorKeyRing::generate_random().expect("generate keyring");
        ring.save_private_file(&key_path).expect("save keyring");

        let protect = node
            .runtime()
            .block_on(node.protect_raptorq_striped_in(
                &node.request_context(),
                StripedProtectOptions {
                    domain_stores: domains.clone(),
                    geometry: StripeGeometry::preset_6_2(),
                    allow_logical_domain_test_only: true,
                    key_file: Some(key_path.clone()),
                    ..StripedProtectOptions::default()
                },
            ))
            .expect("protect 10 MiB striped (6,2)");

        assert_eq!(protect.durable_class, STRIPED_DURABLE_CLASS);
        assert_eq!(protect.coding_profile, STRIPED_PROFILE_ID);
        assert_eq!(protect.stripe_k, 6);
        assert_eq!(protect.stripe_m, 2);
        assert_eq!(protect.domain_count, 8);
        assert_eq!(protect.objects_protected, protect.objects_in_closure);
        assert_eq!(protect.chunked_large_objects_protected, 1);
        assert!(
            protect.chunks_created >= 3,
            "10 MiB blob must produce at least 3 x 4 MiB chunks"
        );
        assert!(
            protect.total_storage_amplification_per_mille < 1_450,
            "({format:?}) total striped storage amplification must be < 1.45x (1450 permille), got {}",
            protect.total_storage_amplification_per_mille
        );

        // First, wipe ONLY loose primary `objects/` (which removes the 10 MiB blob
        // while keeping `commit_oid` intact for a real authority-head race) + wipe
        // 2 full domains (domain-00 and domain-06).
        let removed_loose = remove_all_files_recursively(&storage_root.join("objects"));
        assert!(
            removed_loose >= 1,
            "primary 10 MiB loose object must be deleted"
        );
        assert!(node.read_git_object(large_oid).is_err());

        fs::remove_dir_all(&domains[0]).expect("wipe domain 0");
        fs::remove_dir_all(&domains[6]).expect("wipe domain 6");

        // Temporarily tamper a shard on a 3rd domain (domain-02) -> leaves < k=6 valid domains,
        // so repair MUST fail closed!
        let d2_shard = domains[2]
            .join("striped_v2")
            .join("shards")
            .join(format!("{large_oid}.c0000.d02.fgrs"));
        let original_d2 = fs::read(&d2_shard).expect("read d2 shard");
        let mut tampered_d2 = original_d2.clone();
        tampered_d2[original_d2.len() / 2] ^= 0xA5;
        fs::write(&d2_shard, &tampered_d2).expect("write tampered d2 shard");

        let three_lost = node
            .runtime()
            .block_on(node.repair_raptorq_striped_in(
                &node.request_context(),
                StripedRepairOptions {
                    apply: true,
                    domain_stores: domains.clone(),
                    geometry: StripeGeometry::preset_6_2(),
                    allow_logical_domain_test_only: true,
                    heal_missing_domains: false,
                    key_file: Some(key_path.clone()),
                    ..StripedRepairOptions::default()
                },
            ))
            .expect("an object that cannot be restored does not end the run");
        // The small objects were lost with it, and their pieces are intact.
        assert_eq!(three_lost.objects_repaired, protect.objects_protected - 1);
        assert_eq!(three_lost.repairs_refused, 1);
        assert_eq!(three_lost.unrepaired.len(), 1);
        assert_eq!(three_lost.unrepaired[0].oid, large_oid);
        assert!(node.read_git_object(large_oid).is_err());
        // Restore domain-02 so exactly 2 domains (domain-00 & domain-06) remain wiped.
        fs::write(&d2_shard, &original_d2).expect("restore d2 shard");

        // Revoking key epoch 1 must refuse repair fail-closed before touching primary.
        let mut revoked_ring = RaptorKeyRing::load_private_file(&key_path).expect("load ring");
        revoked_ring
            .rotate_random()
            .expect("rotate to epoch 2 before revoking epoch 1");
        revoked_ring
            .revoke(KeyEpoch::new(1).expect("epoch 1"))
            .expect("revoke epoch 1");
        let err_revoked = node
            .runtime()
            .block_on(node.repair_raptorq_striped_in(
                &node.request_context(),
                StripedRepairOptions {
                    apply: true,
                    domain_stores: domains.clone(),
                    geometry: StripeGeometry::preset_6_2(),
                    allow_logical_domain_test_only: true,
                    key_ring: Some(revoked_ring),
                    ..StripedRepairOptions::default()
                },
            ))
            .expect_err("revoked key epoch must refuse repair");
        assert!(matches!(
            err_revoked,
            StorageMaintenanceRefusal::Raptor(RaptorRefusal::AuthenticationRejected)
                | StorageMaintenanceRefusal::KeyLifecycle(_)
        ));
        assert!(node.read_git_object(large_oid).is_err());

        // Stale-head race: advance refs/heads/race-head during before_revalidate hook ->
        // must refuse StaleAuthorityBasis without restoring primary!
        let race_ref = RefName::try_new(b"refs/heads/race-head").expect("race ref");
        let err_stale = node
            .runtime()
            .block_on(node.repair_raptorq_striped_controlled_in(
                &node.request_context(),
                StripedRepairOptions {
                    apply: true,
                    domain_stores: domains.clone(),
                    geometry: StripeGeometry::preset_6_2(),
                    allow_logical_domain_test_only: true,
                    key_file: Some(key_path.clone()),
                    ..StripedRepairOptions::default()
                },
                &mut || true,
                || {
                    let sess = LoopbackReceiveSession::authenticated(
                        OWNER,
                        IdempotencyKey::new(b"striped-stale-race".to_vec()).expect("key"),
                    );
                    let _ = node
                        .runtime()
                        .block_on(node.admit_branch_updates_durable_in(
                            &node.request_context(),
                            &sess,
                            &[RefCommand {
                                name: race_ref.clone(),
                                expected_old: ExpectedOld::Absent,
                                proposed_new: ProposedNew::Update(commit_oid),
                                force: false,
                            }],
                            Default::default(),
                        ))
                        .expect("advance authority head during before_revalidate hook");
                },
            ))
            .expect_err("moved authority head before publish must fail closed");
        assert!(matches!(
            err_stale,
            StorageMaintenanceRefusal::StaleAuthorityBasis { .. }
        ));
        assert!(node.read_git_object(large_oid).is_err());

        // Now destroy EVERY remaining primary object (segments/ + manifests/ + objects/)
        // so ALL 5 objects (including small/medium/tree/commit + 10 MiB blob) are gone!
        let _ = remove_all_files_recursively(&storage_root.join("objects"));
        let _ = remove_all_files_recursively(&storage_root.join("segments"));
        let _ = remove_all_files_recursively(&storage_root.join("manifests"));
        assert!(node.read_git_object(commit_oid).is_err());

        // Dry-run proves recoverability of ALL objects without modifying primary or wiped domains.
        let dry_run = node
            .runtime()
            .block_on(node.repair_raptorq_striped_in(
                &node.request_context(),
                StripedRepairOptions {
                    apply: false,
                    domain_stores: domains.clone(),
                    geometry: StripeGeometry::preset_6_2(),
                    allow_logical_domain_test_only: true,
                    key_file: Some(key_path.clone()),
                    ..StripedRepairOptions::default()
                },
            ))
            .expect("dry-run repair");
        assert_eq!(
            dry_run.objects_missing_or_corrupt,
            protect.objects_protected
        );
        assert_eq!(
            dry_run.dry_run_repairable_objects,
            protect.objects_protected
        );
        assert_eq!(dry_run.objects_repaired, 0);
        assert!(node.read_git_object(large_oid).is_err());

        // Apply repair: restores ALL primary objects including the 10 MiB blob AND
        // heals the 2 wiped failure domains cleanly!
        let applied = node
            .runtime()
            .block_on(node.repair_raptorq_striped_in(
                &node.request_context(),
                StripedRepairOptions {
                    apply: true,
                    domain_stores: domains.clone(),
                    geometry: StripeGeometry::preset_6_2(),
                    allow_logical_domain_test_only: true,
                    heal_missing_domains: true,
                    key_file: Some(key_path.clone()),
                    ..StripedRepairOptions::default()
                },
            ))
            .expect("apply striped repair");
        assert_eq!(applied.objects_repaired, protect.objects_protected);
        assert_eq!(applied.chunked_large_objects_repaired, 1);
        assert!(applied.domain_shards_healed > 0);
        assert_eq!(applied.repairs_refused, 0);
        assert_eq!(applied.surviving_domains_min, 6);

        // Verify byte-exact recovery of the 10 MiB blob and commit object!
        let restored_large = node
            .read_git_object(large_oid)
            .expect("read repaired 10 MiB blob");
        assert_eq!(restored_large.payload(), large_payload.as_slice());
        assert!(node.read_git_object(commit_oid).is_ok());

        // Follow-up scrub confirms all 8 domains are healthy again!
        let follow_up = node
            .runtime()
            .block_on(node.repair_raptorq_striped_in(
                &node.request_context(),
                StripedRepairOptions {
                    apply: false,
                    domain_stores: domains.clone(),
                    geometry: StripeGeometry::preset_6_2(),
                    allow_logical_domain_test_only: true,
                    key_file: Some(key_path),
                    ..StripedRepairOptions::default()
                },
            ))
            .expect("follow-up clean scrub");
        assert_eq!(follow_up.objects_missing_or_corrupt, 0);
        assert_eq!(follow_up.surviving_domains_min, 8);

        // Cleanly delete race_ref before shutdown check.
        let cleanup_sess = LoopbackReceiveSession::authenticated(
            OWNER,
            IdempotencyKey::new(b"striped-cleanup-race".to_vec()).expect("cleanup key"),
        );
        let _ = node
            .runtime()
            .block_on(node.admit_branch_updates_durable_in(
                &node.request_context(),
                &cleanup_sess,
                &[RefCommand {
                    name: race_ref,
                    expected_old: ExpectedOld::Exactly(commit_oid),
                    proposed_new: ProposedNew::Delete,
                    force: false,
                }],
                Default::default(),
            ));

        node.shutdown().expect("shutdown");
    }
}

#[test]
fn interrupted_migration_from_unstriped_dur002_preserves_legacy_custody_and_clean_retry_activates_root_last()
 {
    let scratch = Scratch::new("migration");
    let (node, storage_root) = open_node(&scratch.0, "node", GitHashAlgorithm::Sha1);
    let (git_dir, _, _, _) =
        seed_repo_with_large_blob(&scratch.0, GitHashAlgorithm::Sha1, 128 * 1024, 99);
    seed_node(&node, &git_dir, b"seed-migration");
    let req = node.request_context();

    // Step 1: Protect with legacy unstriped DUR-002 first.
    let legacy = node
        .runtime()
        .block_on(node.protect_raptorq_microsegments_in(
            &req,
            RaptorProtectOptions {
                segment_profile_mode: RaptorSegmentProfileMode::MultiTier,
                ..RaptorProtectOptions::default()
            },
        ))
        .expect("legacy DUR-002 protect");
    assert!(legacy.objects_protected >= 5);
    let legacy_rq_dir = storage_root.join("maintenance").join("raptorq");
    let legacy_rq_before: usize = fs::read_dir(&legacy_rq_dir)
        .expect("read legacy dir")
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".rq"))
        .count();
    assert!(legacy_rq_before >= 1);

    // Step 2: Interrupt migration mid-stripe via cooperative cancellation ->
    // MUST fail Cancelled, leave 0 .pending files, NOT activate striped_profile.active,
    // and leave legacy .rq files completely untouched!
    let domains = domain_dirs(&scratch.0, 8);
    let polls = AtomicUsize::new(0);
    let mut live = || polls.fetch_add(1, Ordering::Relaxed) < 12;
    let err = node
        .runtime()
        .block_on(node.protect_raptorq_striped_controlled_in(
            &req,
            StripedProtectOptions {
                domain_stores: domains.clone(),
                allow_logical_domain_test_only: true,
                migrate_from_unstriped: true,
                ..StripedProtectOptions::default()
            },
            &mut live,
        ))
        .expect_err("interrupted migration must cancel");
    assert!(matches!(err, StorageMaintenanceRefusal::Cancelled));
    assert!(!striped_profile_active_path(&storage_root).exists());
    assert_eq!(count_pending_files(&storage_root), 0);
    for d in &domains {
        assert_eq!(count_pending_files(d), 0);
    }
    let legacy_rq_after: usize = fs::read_dir(&legacy_rq_dir)
        .expect("read legacy dir after cancel")
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".rq"))
        .count();
    assert_eq!(legacy_rq_after, legacy_rq_before);

    // Step 3: Clean retry completes readback verification and activates root-last!
    let completed = node
        .runtime()
        .block_on(node.protect_raptorq_striped_in(
            &req,
            StripedProtectOptions {
                domain_stores: domains,
                allow_logical_domain_test_only: true,
                migrate_from_unstriped: true,
                ..StripedProtectOptions::default()
            },
        ))
        .expect("clean retry migration");
    assert!(completed.migration_activated);
    assert!(completed.legacy_unstriped_retained);
    let active_json =
        fs::read_to_string(striped_profile_active_path(&storage_root)).expect("active file");
    assert!(active_json.contains("DUR-002-STRIPED-V2"));
    assert!(active_json.contains("striped_km_v2"));
    assert_eq!(count_pending_files(&storage_root), 0);

    node.shutdown().expect("shutdown");
}

#[test]
fn cancelled_striped_repair_mid_chunk_leaves_zero_pending_files_and_no_partial_writes() {
    let scratch = Scratch::new("cancel-repair");
    let (node, storage_root) = open_node(&scratch.0, "node", GitHashAlgorithm::Sha256);
    let eight_mib = 8 * 1024 * 1024;
    let (git_dir, large_oid, _, _) =
        seed_repo_with_large_blob(&scratch.0, GitHashAlgorithm::Sha256, eight_mib, 555);
    seed_node(&node, &git_dir, b"seed-cancel-repair");
    let req = node.request_context();
    let domains = domain_dirs(&scratch.0, 8);

    node.runtime()
        .block_on(node.protect_raptorq_striped_in(
            &req,
            StripedProtectOptions {
                domain_stores: domains.clone(),
                allow_logical_domain_test_only: true,
                ..StripedProtectOptions::default()
            },
        ))
        .expect("protect 8 MiB");

    remove_all_files_recursively(&storage_root.join("objects"));
    fs::remove_dir_all(&domains[1]).expect("wipe domain 1");
    fs::remove_dir_all(&domains[7]).expect("wipe domain 7");

    let polls = AtomicUsize::new(0);
    let mut live = || polls.fetch_add(1, Ordering::Relaxed) < 4;
    let err = node
        .runtime()
        .block_on(node.repair_raptorq_striped_controlled_in(
            &req,
            StripedRepairOptions {
                apply: true,
                domain_stores: domains.clone(),
                allow_logical_domain_test_only: true,
                ..StripedRepairOptions::default()
            },
            &mut live,
            || {},
        ))
        .expect_err("mid-chunk cancellation must refuse with Cancelled");
    assert!(matches!(err, StorageMaintenanceRefusal::Cancelled));
    assert_eq!(count_pending_files(&storage_root), 0);
    for d in &domains {
        assert_eq!(count_pending_files(d), 0);
    }
    // Primary 8 MiB blob was NOT partially written.
    assert!(node.read_git_object(large_oid).is_err());

    node.shutdown().expect("shutdown");
}

/// Adds one commit with one new file on a second branch and returns its objects.
fn add_later_branch(node: &OneNode, git_dir: &Path, format: GitHashAlgorithm) -> Vec<GitOid> {
    let blob = write_loose_object(
        git_dir,
        format,
        GitObjectKind::Blob,
        "blob",
        b"pushed after the protection run\n",
    );
    let tree = write_tree(
        git_dir,
        format,
        vec![("100644", "later.txt".to_owned(), blob)],
    );
    let commit = write_commit(git_dir, format, tree, &[], "later", 1_700_000_100);
    fs::remove_file(git_dir.join("refs/heads/main")).expect("only the new branch is imported");
    fs::write(git_dir.join("refs/heads/later"), format!("{commit}\n")).expect("ref later");
    seed_node(node, git_dir, b"seed-later");
    let mut added = vec![blob, tree, commit];
    added.sort();
    added
}

fn wipe_primary(storage_root: &Path) {
    for folder in ["objects", "segments", "manifests"] {
        let _ = remove_all_files_recursively(&storage_root.join(folder));
    }
}

#[test]
fn objects_added_after_the_protection_do_not_hold_up_the_others() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("later-push");
        let (node, storage_root) = open_node(&scratch.0, "node", format);
        let (git_dir, large_oid, large_payload, _) =
            seed_repo_with_large_blob(&scratch.0, format, 5 * 1024 * 1024, 7);
        seed_node(&node, &git_dir, b"seed-first");
        let domains = domain_dirs(&scratch.0, 3);
        let geometry = StripeGeometry::new(2, 1).expect("two and one");
        let request = node.request_context();
        let protected = node
            .runtime()
            .block_on(node.protect_raptorq_striped_in(
                &request,
                StripedProtectOptions {
                    domain_stores: domains.clone(),
                    geometry,
                    allow_logical_domain_test_only: true,
                    ..StripedProtectOptions::default()
                },
            ))
            .expect("protect");
        assert_eq!(protected.objects_protected, 5);
        assert!(protected.unprotected.is_empty());
        let added = add_later_branch(&node, &git_dir, format);
        let repair = |apply| {
            node.runtime()
                .block_on(node.repair_raptorq_striped_in(
                    &request,
                    StripedRepairOptions {
                        apply,
                        domain_stores: domains.clone(),
                        geometry,
                        allow_logical_domain_test_only: true,
                        ..StripedRepairOptions::default()
                    },
                ))
                .expect("repair")
        };

        // Intact, only without repair data.
        let healthy = repair(false);
        assert_eq!(healthy.objects_missing_or_corrupt, 0);
        assert_eq!(healthy.without_repair_data, added);
        assert!(healthy.unrepaired.is_empty());

        // The store and one folder are lost: everything protected comes back, and
        // exactly the later objects are named as lost.
        wipe_primary(&storage_root);
        fs::remove_dir_all(&domains[0]).expect("lose one folder");
        let restored = repair(true);
        assert_eq!(restored.objects_missing_or_corrupt, 8);
        assert_eq!(restored.objects_repaired, 5);
        assert!(restored.without_repair_data.is_empty());
        let named: Vec<GitOid> = restored.unrepaired.iter().map(|lost| lost.oid).collect();
        assert_eq!(named, added);
        assert_eq!(restored.repairs_refused, 3);
        let large = node.read_git_object(large_oid).expect("restored file");
        assert_eq!(large.payload(), large_payload.as_slice());
        node.shutdown().expect("shutdown");
    }
}

#[test]
fn a_damaged_description_of_the_pieces_is_written_again() {
    let scratch = Scratch::new("description");
    let (node, storage_root) = open_node(&scratch.0, "node", GitHashAlgorithm::Sha1);
    let (git_dir, large_oid, _, _) =
        seed_repo_with_large_blob(&scratch.0, GitHashAlgorithm::Sha1, 128 * 1024, 11);
    seed_node(&node, &git_dir, b"seed-description");
    let domains = domain_dirs(&scratch.0, 3);
    let geometry = StripeGeometry::new(2, 1).expect("two and one");
    let request = node.request_context();
    node.runtime()
        .block_on(node.protect_raptorq_striped_in(
            &request,
            StripedProtectOptions {
                domain_stores: domains.clone(),
                geometry,
                allow_logical_domain_test_only: true,
                ..StripedProtectOptions::default()
            },
        ))
        .expect("protect");
    let repair = || {
        node.runtime()
            .block_on(node.repair_raptorq_striped_in(
                &request,
                StripedRepairOptions {
                    apply: true,
                    domain_stores: domains.clone(),
                    geometry,
                    allow_logical_domain_test_only: true,
                    ..StripedRepairOptions::default()
                },
            ))
            .expect("repair")
    };
    // The description is kept in m + 1 = 2 folders. One copy is damaged and
    // repaired; then the folder with the other copy is lost together with the store.
    let copy = |folder: &PathBuf| {
        folder
            .join("striped_v2/manifests")
            .join(format!("{large_oid}.fgcm"))
    };
    let intact = fs::read(copy(&domains[0])).expect("description");
    fs::write(copy(&domains[0]), &intact[..intact.len() / 2]).expect("damage it");
    repair();
    assert!(fs::read(copy(&domains[0])).expect("written again") == intact);
    fs::remove_dir_all(&domains[1]).expect("lose the other copy");
    wipe_primary(&storage_root);
    let restored = repair();
    assert_eq!(restored.objects_repaired, 5);
    assert!(restored.unrepaired.is_empty());

    // Folders without any repair data are a mistake, not a clean result.
    let empty: Vec<PathBuf> = (0..3)
        .map(|i| scratch.0.join(format!("unmounted-{i}")))
        .collect();
    let refused = node
        .runtime()
        .block_on(node.repair_raptorq_striped_in(
            &request,
            StripedRepairOptions {
                domain_stores: empty,
                geometry,
                allow_logical_domain_test_only: true,
                ..StripedRepairOptions::default()
            },
        ))
        .expect_err("empty folders must refuse");
    assert!(matches!(
        refused,
        StorageMaintenanceRefusal::InvalidQuery(reason) if reason.contains("mounted")
    ));
    node.shutdown().expect("shutdown");
}

#[test]
fn a_repeated_protection_writes_only_what_is_missing() {
    let scratch = Scratch::new("repeated");
    let (node, storage_root) = open_node(&scratch.0, "node", GitHashAlgorithm::Sha256);
    let (git_dir, large_oid, large_payload, _) =
        seed_repo_with_large_blob(&scratch.0, GitHashAlgorithm::Sha256, 9 * 1024 * 1024, 19);
    seed_node(&node, &git_dir, b"seed-repeated");
    let domains = domain_dirs(&scratch.0, 3);
    let geometry = StripeGeometry::new(2, 1).expect("two and one");
    let request = node.request_context();
    let protect = |checks: usize| {
        let asked = AtomicUsize::new(0);
        node.runtime()
            .block_on(node.protect_raptorq_striped_controlled_in(
                &request,
                StripedProtectOptions {
                    domain_stores: domains.clone(),
                    geometry,
                    allow_logical_domain_test_only: true,
                    ..StripedProtectOptions::default()
                },
                &mut || asked.fetch_add(1, Ordering::Relaxed) < checks,
            ))
    };
    let first = protect(usize::MAX).expect("protect");
    // Three folders with a piece of every chunk, and two copies of each description.
    let files = 3 * first.chunks_created + 2 * first.objects_protected;
    assert_eq!(first.files_written, files);
    let again = protect(usize::MAX).expect("protect again");
    assert_eq!(again.files_written, 0);
    assert_eq!(
        again.total_striped_stored_bytes,
        first.total_striped_stored_bytes
    );

    // One piece is damaged and one is missing: exactly these two are written.
    let piece = |folder: usize, chunk: usize| {
        domains[folder]
            .join("striped_v2/shards")
            .join(format!("{large_oid}.c{chunk:04}.d{folder:02}.fgrs"))
    };
    let intact = fs::read(piece(1, 2)).expect("a piece of the last chunk");
    fs::write(piece(1, 2), vec![0; intact.len()]).expect("same size, other bytes");
    fs::remove_file(piece(0, 1)).expect("lose a piece");
    assert_eq!(protect(usize::MAX).expect("protect").files_written, 2);
    assert!(fs::read(piece(1, 2)).expect("written again") == intact);

    // A stopped run leaves no temporary file, and the next one completes it.
    for folder in &domains {
        remove_all_files_recursively(folder);
    }
    assert!(matches!(
        protect(30),
        Err(StorageMaintenanceRefusal::Cancelled)
    ));
    assert_eq!(count_pending_files(&scratch.0), 0);
    protect(usize::MAX).expect("complete it");
    wipe_primary(&storage_root);
    remove_all_files_recursively(&domains[2]);
    let restored = node
        .runtime()
        .block_on(node.repair_raptorq_striped_in(
            &request,
            StripedRepairOptions {
                apply: true,
                domain_stores: domains.clone(),
                geometry,
                allow_logical_domain_test_only: true,
                ..StripedRepairOptions::default()
            },
        ))
        .expect("repair");
    assert!(restored.unrepaired.is_empty());
    let large = node.read_git_object(large_oid).expect("restored file");
    assert!(large.payload() == large_payload.as_slice());
    node.shutdown().expect("shutdown");
}

#[test]
fn one_set_of_repair_data_names_the_objects_it_leaves_out() {
    let scratch = Scratch::new("left-out");
    let (node, _) = open_node(&scratch.0, "node", GitHashAlgorithm::Sha256);
    let length = 5 * 1024 * 1024;
    let (git_dir, large_oid, _, _) =
        seed_repo_with_large_blob(&scratch.0, GitHashAlgorithm::Sha256, length, 13);
    seed_node(&node, &git_dir, b"seed-left-out");
    let report = node
        .runtime()
        .block_on(node.protect_raptorq_microsegments_in(
            &node.request_context(),
            RaptorProtectOptions::multi_tier(),
        ))
        .expect("protect");
    assert_eq!(report.objects_protected, 4);
    assert_eq!(report.objects_oversized_skipped, 1);
    assert_eq!(
        report.unprotected,
        [UnprotectedObject {
            oid: large_oid,
            bytes: length as u64
        }]
    );
    node.shutdown().expect("shutdown");
}

#[test]
fn a_conversion_stopped_at_any_point_keeps_the_old_repair_data_usable() {
    let scratch = Scratch::new("conversion");
    let (node, storage_root) = open_node(&scratch.0, "node", GitHashAlgorithm::Sha1);
    let (git_dir, large_oid, large_payload, _) =
        seed_repo_with_large_blob(&scratch.0, GitHashAlgorithm::Sha1, 128 * 1024, 17);
    seed_node(&node, &git_dir, b"seed-conversion");
    let request = node.request_context();
    let old_folder = scratch.0.join("old-repair-data");
    node.runtime()
        .block_on(node.protect_raptorq_microsegments_in(
            &request,
            RaptorProtectOptions {
                repair_store: Some(old_folder.clone()),
                ..RaptorProtectOptions::multi_tier()
            },
        ))
        .expect("one set of repair data");
    let convert = |folders: Vec<PathBuf>, checks: usize| {
        let asked = AtomicUsize::new(0);
        let result = node
            .runtime()
            .block_on(node.protect_raptorq_striped_controlled_in(
                &request,
                StripedProtectOptions {
                    domain_stores: folders,
                    geometry: StripeGeometry::new(2, 1).expect("two and one"),
                    allow_logical_domain_test_only: true,
                    migrate_from_unstriped: true,
                    ..StripedProtectOptions::default()
                },
                &mut || asked.fetch_add(1, Ordering::Relaxed) < checks,
            ));
        (result, asked.into_inner())
    };
    let (done, all_checks) = convert(domain_dirs(&scratch.0.join("whole"), 3), usize::MAX);
    assert!(done.expect("a whole conversion").migration_activated);
    let active = striped_profile_active_path(&storage_root);
    fs::remove_file(&active).expect("back to the state before the conversion");
    assert!(all_checks > 50, "{all_checks} points");

    // About thirty of the points, and the last ten one by one: they lie around the
    // step that records the new layout.
    let points = (0..all_checks)
        .step_by(all_checks / 30 + 1)
        .chain(all_checks - 10..all_checks);
    for point in points {
        let folders = domain_dirs(&scratch.0.join(format!("stopped-{point}")), 3);
        let (stopped, _) = convert(folders, point);
        if let Err(refusal) = &stopped {
            assert!(
                matches!(refusal, StorageMaintenanceRefusal::Cancelled),
                "{point}: {refusal}"
            );
        }
        assert_eq!(
            active.exists(),
            stopped.is_ok(),
            "point {point}: recorded only when complete"
        );
        if stopped.is_ok() {
            fs::remove_file(&active).expect("back again");
        }
        wipe_primary(&storage_root);
        let restored = node
            .runtime()
            .block_on(node.scrub_and_repair_in(
                &request,
                NodeRepairOptions {
                    apply: true,
                    repair_store: Some(old_folder.clone()),
                    ..NodeRepairOptions::default()
                },
            ))
            .expect("restore the lost store from the old repair data");
        assert_eq!(restored.objects_repaired, 5, "point {point}");
        assert_eq!(restored.health.repairs_refused, 0, "point {point}");
    }
    let large = node.read_git_object(large_oid).expect("restored file");
    assert_eq!(large.payload(), large_payload.as_slice());
    node.shutdown().expect("shutdown");
}
