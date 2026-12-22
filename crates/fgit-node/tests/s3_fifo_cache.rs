#![forbid(unsafe_code)]

//! End-to-end integration tests for pure-Rust S3-FIFO cache eviction,
//! compiled `A11` asymmetric admission loss matrix, sharded concurrency,
//! multi-tenant/hash-domain isolation, route residency protection, and
//! byte-for-byte `OneNode` pack/blob response isomorphism (`frankengit-b74j`).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_node::s3_fifo::{
    A11LossMatrix, AdmissionAction, CacheDomainKey, CacheKeyKind, EvictionPolicy, InsertOutcome,
    PPM_SCALE, RouteResidencyEvictionTracker, S3FifoCache, S3FifoConfig, ShardedS3FifoCache,
};
use fgit_node::{CatalogResidencyPolicy, NodeConfig, OneNode};
use fgit_types::{
    GitHashAlgorithm, GitOid, PrincipalId, RefName, RepositoryId, RootLayoutVersion, TenantId,
};
use fgit_verified_read::blob::verify_blob_against_head;
use fgit_wire::visibility::RefVisibility;

const OWNER: PrincipalId = PrincipalId::from_bytes([0x51; 16]);
const TENANT_A: TenantId = TenantId::from_bytes([0x61; 16]);
const TENANT_B: TenantId = TenantId::from_bytes([0x62; 16]);
const REPO_A: RepositoryId = RepositoryId::from_bytes([0x71; 16]);
static NEXT_SCRATCH: AtomicU64 = AtomicU64::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "fg-s3fifo-{label}-{}-{}",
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
    let (a, b) = raw.iter().fold((1_u32, 0_u32), |(a, b), byte| {
        let next = (a + u32::from(*byte)) % 65_521;
        (next, (b + next) % 65_521)
    });
    encoded.extend(((b << 16) | a).to_be_bytes());
    let hex = id.to_string();
    fs::create_dir_all(git_dir.join("objects").join(&hex[..2])).expect("create loose object dir");
    fs::write(
        git_dir.join("objects").join(&hex[..2]).join(&hex[2..]),
        encoded,
    )
    .expect("write loose object");
    id
}

fn write_tree(
    git_dir: &Path,
    format: GitHashAlgorithm,
    mut entries: Vec<(&'static str, String, GitOid)>,
) -> GitOid {
    entries.sort_by(|left, right| {
        let mut l = left.1.as_bytes().to_vec();
        if left.0 == "40000" {
            l.push(b'/');
        }
        let mut r = right.1.as_bytes().to_vec();
        if right.0 == "40000" {
            r.push(b'/');
        }
        l.cmp(&r)
    });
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
    timestamp: u64,
) -> GitOid {
    let mut body = format!("tree {tree}\n");
    for parent in parents {
        let _ = std::fmt::Write::write_fmt(&mut body, format_args!("parent {parent}\n"));
    }
    let _ = std::fmt::Write::write_fmt(
        &mut body,
        format_args!(
            "author Cache Test <cache@frankengit.invalid> {timestamp} +0000\n\
             committer Cache Test <cache@frankengit.invalid> {timestamp} +0000\n\n{message}\n"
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

fn build_fixture_git_dir(
    root: &Path,
    format: GitHashAlgorithm,
    hot_count: usize,
    cold_count: usize,
) -> (PathBuf, Vec<String>, Vec<String>) {
    let git_dir = root.join(format!("fixture-{format:?}"));
    fs::create_dir_all(git_dir.join("refs/heads")).expect("refs/heads");
    fs::create_dir_all(git_dir.join("refs/tags")).expect("refs/tags");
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

    let mut entries = Vec::with_capacity(hot_count + cold_count);
    let mut hot_paths = Vec::with_capacity(hot_count);
    let mut cold_paths = Vec::with_capacity(cold_count);

    for idx in 0..hot_count {
        let name = format!("hot_{idx:03}.txt");
        let payload = format!("hot-working-set-file-{idx:03}\n{}", "H".repeat(256));
        let oid = write_loose_object(
            &git_dir,
            format,
            GitObjectKind::Blob,
            "blob",
            payload.as_bytes(),
        );
        entries.push(("100644", name.clone(), oid));
        hot_paths.push(name);
    }
    for idx in 0..cold_count {
        let name = format!("cold_{idx:04}.txt");
        let payload = format!("cold-clone-scan-file-{idx:04}\n{}", "C".repeat(256));
        let oid = write_loose_object(
            &git_dir,
            format,
            GitObjectKind::Blob,
            "blob",
            payload.as_bytes(),
        );
        entries.push(("100644", name.clone(), oid));
        cold_paths.push(name);
    }

    let tree = write_tree(&git_dir, format, entries);
    let commit = write_commit(&git_dir, format, tree, &[], "initial corpus", 1_760_000_000);
    fs::write(git_dir.join("refs/heads/main"), format!("{commit}\n")).expect("write main");
    (git_dir, hot_paths, cold_paths)
}

fn open_node_with_policy(
    dir: &Path,
    format: GitHashAlgorithm,
    policy: EvictionPolicy,
    obj_cache_bytes: usize,
    pack_cache_bytes: usize,
) -> OneNode {
    let cfg = NodeConfig::new(dir.to_path_buf(), TENANT_A, REPO_A)
        .with_object_format(format)
        .with_root_layout(RootLayoutVersion::RefStateMerkleV2)
        .with_eviction_policy(policy)
        .with_object_decode_cache_bytes(obj_cache_bytes)
        .with_pack_cache_bytes(pack_cache_bytes)
        .with_worker_threads(2);
    let (mut node, _) = OneNode::init(cfg).expect("init node");
    let head = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .expect("auth head");
    node.bring_into_service(head.receipt().generation())
        .expect("bring into service");
    node
}

#[test]
fn one_node_object_decode_and_pack_caches_preserve_exact_isomorphism_and_resist_scan_pollution_sha1_and_sha256()
 {
    let scratch = Scratch::new("node-isomorphism-scan");
    let main_ref = RefName::try_new(b"refs/heads/main").expect("main ref");

    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (git_dir, hot_paths, cold_paths) = build_fixture_git_dir(&scratch.0, format, 16, 120);

        let mut bundle_bytes_by_policy: Vec<(EvictionPolicy, Vec<u8>)> = Vec::new();
        let mut hot_hits_by_policy: Vec<(EvictionPolicy, u64)> = Vec::new();

        for policy in [
            EvictionPolicy::LruBaseline,
            EvictionPolicy::S3FifoStatic,
            EvictionPolicy::S3FifoAdaptive,
        ] {
            let node_dir = scratch.0.join(format!("node-{format:?}-{policy:?}"));
            // Tight object decode cache (~24 KiB across 16 shards -> ~1.5 KiB/shard,
            // enough for hot files + root tree/commit, much smaller than 120 cold files).
            let node = open_node_with_policy(&node_dir, format, policy, 24 * 1024, 128 * 1024);
            assert_eq!(node.eviction_policy(), policy);

            let req = node.request_context();
            let seed_key = format!("seed-{format:?}-{policy:?}");
            let _ = node
                .runtime()
                .block_on(node.import_loose_git_directory_durable_in(
                    &req,
                    &git_dir,
                    OWNER,
                    seed_key.as_bytes(),
                ))
                .expect("import fixture");

            let head_id = node
                .runtime()
                .block_on(node.materialize_admission_in(&req))
                .expect("materialize head")
                .basis()
                .id();

            // 1. Export full bundle twice (cold + warm) to verify pack byte isomorphism.
            let (_, bundle_cold) = node
                .runtime()
                .block_on(node.export_full_git_bundle_in(
                    &req,
                    &RefVisibility::default(),
                    Some(head_id),
                ))
                .expect("export cold bundle");
            let (_, bundle_warm) = node
                .runtime()
                .block_on(node.export_full_git_bundle_in(
                    &req,
                    &RefVisibility::default(),
                    Some(head_id),
                ))
                .expect("export warm bundle");
            assert_eq!(
                bundle_cold.bytes(),
                bundle_warm.bytes(),
                "warm cached bundle must be byte-identical to cold bundle ({format:?}, {policy:?})"
            );
            bundle_bytes_by_policy.push((policy, bundle_cold.bytes().to_vec()));

            // 2. Warm the 16 hot files via real `verified_blob_in` (3 accesses each).
            for _round in 0..3 {
                for path in &hot_paths {
                    let env = node
                        .runtime()
                        .block_on(node.verified_blob_in(
                            &req,
                            &RefVisibility::default(),
                            &main_ref,
                            path.as_bytes(),
                            head_id,
                        ))
                        .expect("verified hot blob read");
                    let verified =
                        verify_blob_against_head(head_id, &main_ref, path.as_bytes(), &env)
                            .expect("verify hot blob proof");
                    assert!(
                        verified.bytes.starts_with(b"hot-working-set-file-"),
                        "unexpected hot payload"
                    );
                }
            }

            // 3. Sweep all 120 one-hit cold files through the node!
            for path in &cold_paths {
                let env = node
                    .runtime()
                    .block_on(node.verified_blob_in(
                        &req,
                        &RefVisibility::default(),
                        &main_ref,
                        path.as_bytes(),
                        head_id,
                    ))
                    .expect("verified cold blob read");
                let verified = verify_blob_against_head(head_id, &main_ref, path.as_bytes(), &env)
                    .expect("verify cold blob proof");
                assert!(verified.bytes.starts_with(b"cold-clone-scan-file-"));
            }

            // 4. Re-read the 16 hot files and measure cache hits earned right after the scan!
            let hits_before = node.object_decode_cache_stats().hits;
            for path in &hot_paths {
                let env = node
                    .runtime()
                    .block_on(node.verified_blob_in(
                        &req,
                        &RefVisibility::default(),
                        &main_ref,
                        path.as_bytes(),
                        head_id,
                    ))
                    .expect("post-scan hot blob read");
                let verified = verify_blob_against_head(head_id, &main_ref, path.as_bytes(), &env)
                    .expect("verify post-scan hot blob proof");
                assert!(verified.bytes.starts_with(b"hot-working-set-file-"));
            }
            let stats_after = node.object_decode_cache_stats();
            let post_scan_hits = stats_after.hits.saturating_sub(hits_before);
            assert!(
                stats_after.bytes_resident <= 24 * 1024,
                "object decode cache must respect strict byte ceiling: {stats_after:?}"
            );
            assert!(
                stats_after
                    .to_ndjson_json("object_decode")
                    .contains("\"schema\":\"frankengit.e2e.v1\"")
            );
            hot_hits_by_policy.push((policy, post_scan_hits));

            node.shutdown().expect("shutdown node");
        }

        // Exact byte-for-byte bundle isomorphism across all three eviction policies!
        assert_eq!(bundle_bytes_by_policy[0].1, bundle_bytes_by_policy[1].1);
        assert_eq!(bundle_bytes_by_policy[0].1, bundle_bytes_by_policy[2].1);

        // S3-FIFO Adaptive & Static MUST outperform or equal LRU on post-scan hot reads!
        let lru_hits = hot_hits_by_policy[0].1;
        let static_hits = hot_hits_by_policy[1].1;
        let adaptive_hits = hot_hits_by_policy[2].1;
        assert!(
            static_hits > lru_hits && adaptive_hits > lru_hits,
            "S3-FIFO must resist cold scan pollution better than LRU ({format:?}): lru={lru_hits}, static={static_hits}, adaptive={adaptive_hits}"
        );
    }
}

#[test]
fn route_residency_tracker_protects_hot_routes_and_rolls_back_to_lru_baseline() {
    let policy_s3 = CatalogResidencyPolicy::try_new(4, Duration::from_secs(60), 2)
        .expect("valid policy")
        .with_eviction_policy(EvictionPolicy::S3FifoAdaptive);
    assert_eq!(policy_s3.eviction_policy, EvictionPolicy::S3FifoAdaptive);

    let policy_lru = policy_s3.with_eviction_policy(EvictionPolicy::LruBaseline);
    assert_eq!(policy_lru.eviction_policy, EvictionPolicy::LruBaseline);

    let t_old = Instant::now();
    let t_new = t_old + Duration::from_secs(5);

    let mut s3_tracker = RouteResidencyEvictionTracker::new(4, EvictionPolicy::S3FifoAdaptive);
    // Warm route `/hot.git` repeatedly, then sweep one-hit `/cold.git` more recently.
    s3_tracker.touch_route("/hot.git");
    s3_tracker.touch_route("/hot.git");
    s3_tracker.touch_route("/hot.git");
    s3_tracker.touch_route("/cold.git");

    let hot_prio = s3_tracker.eviction_priority_key("/hot.git", 2, t_old);
    let cold_prio = s3_tracker.eviction_priority_key("/cold.git", 0, t_new);
    assert!(
        cold_prio < hot_prio,
        "S3-FIFO must evict newer one-hit cold route before older hot reused route: cold={cold_prio:?}, hot={hot_prio:?}"
    );

    // Rollback to LruBaseline restores pure timestamp ordering (older route evicted first).
    let mut lru_tracker = RouteResidencyEvictionTracker::new(4, EvictionPolicy::LruBaseline);
    lru_tracker.touch_route("/hot.git");
    lru_tracker.touch_route("/cold.git");
    let lru_hot = lru_tracker.eviction_priority_key("/hot.git", 2, t_old);
    let lru_cold = lru_tracker.eviction_priority_key("/cold.git", 0, t_new);
    assert!(
        lru_hot < lru_cold,
        "LruBaseline must preserve pure LRU timestamp eviction order"
    );
}

#[test]
fn peak_measures_simultaneous_charges_across_shards_and_survives_clear() {
    let key = |id: u64| {
        CacheDomainKey::new(
            TENANT_A,
            REPO_A,
            GitHashAlgorithm::Sha1,
            CacheKeyKind::ObjectDecode,
            id,
        )
    };
    // Two shards select the low bit of the big-endian digest prefix.
    let a = key(0);
    let b = (1..128)
        .map(key)
        .find(|k| k.digest()[7] & 1 != a.digest()[7] & 1)
        .expect("a key in the other shard");
    for policy in [
        EvictionPolicy::LruBaseline,
        EvictionPolicy::S3FifoStatic,
        EvictionPolicy::S3FifoAdaptive,
    ] {
        let cache = ShardedS3FifoCache::new(8_192, 32, policy, 2);
        assert_eq!(cache.stats().peak_bytes_resident, 0);
        cache.insert(a.clone(), 1, 80);
        assert_eq!(cache.remove(&a), Some(1));
        cache.insert(b.clone(), 2, 90);
        assert_eq!(cache.stats().peak_bytes_resident, 90);
        cache.insert(a.clone(), 3, 70);
        cache.insert(a.clone(), 4, 30);
        cache.insert(b.clone(), 5, 100);
        assert_eq!(cache.stats().bytes_resident, 130);
        assert_eq!(cache.stats().peak_bytes_resident, 160);
        assert_eq!(
            cache.insert(b.clone(), 6, 4097),
            InsertOutcome::RejectedOversize
        );
        assert_eq!(cache.get_cloned(&b), Some(5));
        cache.clear();
        let drained = cache.stats();
        assert_eq!(drained.bytes_resident, 0);
        assert_eq!(drained.peak_bytes_resident, 160);
        let json = drained.to_ndjson_json("object_decode");
        assert!(json.contains("\"peak_bytes_resident\":160,"));
        assert!(json.contains("\"max_cache_bytes\":8192,"));
        cache.insert(a.clone(), 7, 100);
        assert_eq!(cache.stats().peak_bytes_resident, 160);
        cache.insert(b.clone(), 8, 100);
        assert_eq!(cache.stats().peak_bytes_resident, 200);
    }
}

#[test]
fn sixteen_shard_concurrent_stress_enforces_byte_ceilings_domain_isolation_and_clean_drain() {
    let cache = Arc::new(ShardedS3FifoCache::<u64, Vec<u8>>::new(
        64 * 1024,
        512,
        EvictionPolicy::S3FifoAdaptive,
        16,
    ));
    assert_eq!(cache.shard_count(), 16);

    let mut handles = Vec::new();
    for worker in 0_u64..16 {
        let shared = Arc::clone(&cache);
        let tenant = if worker % 2 == 0 { TENANT_A } else { TENANT_B };
        let alg = if worker % 2 == 0 {
            GitHashAlgorithm::Sha1
        } else {
            GitHashAlgorithm::Sha256
        };
        handles.push(std::thread::spawn(move || {
            for step in 0_u64..200 {
                let raw_key = if step % 4 == 0 {
                    step % 8
                } else {
                    10_000 + worker * 1_000 + step
                };
                let key =
                    CacheDomainKey::new(tenant, REPO_A, alg, CacheKeyKind::ObjectDecode, raw_key);
                if let Some(val) = shared.get_cloned(&key) {
                    assert_eq!(val[0], u8::from(tenant == TENANT_A));
                } else {
                    let payload = vec![u8::from(tenant == TENANT_A); 128];
                    let _ = shared.insert(key, payload, 128);
                }
            }
        }));
    }
    for h in handles {
        h.join().expect("worker joined cleanly");
    }

    let stats = cache.stats();
    assert!(
        stats.bytes_resident <= 64 * 1024,
        "concurrent sharded cache exceeded byte cap: {stats:?}"
    );
    assert!(stats.hits > 0 && stats.misses > 0);
    assert!((stats.bytes_resident..=64 * 1024).contains(&stats.peak_bytes_resident));

    // Oversize entry > per-shard cap rejected cleanly without panicking.
    let huge_key = CacheDomainKey::new(
        TENANT_A,
        REPO_A,
        GitHashAlgorithm::Sha1,
        CacheKeyKind::ObjectDecode,
        999_999,
    );
    assert_eq!(
        cache.insert(huge_key, vec![0_u8; 1024 * 1024], 1024 * 1024),
        InsertOutcome::RejectedOversize
    );

    // Clean shutdown drain leaves zero resident entries/bytes.
    cache.clear();
    let drained = cache.stats();
    assert_eq!(drained.entries_resident, 0);
    assert_eq!(drained.bytes_resident, 0);
    assert_eq!(drained.peak_bytes_resident, stats.peak_bytes_resident);

    // Verify A11 loss matrix exact asymmetric costs.
    let matrix = A11LossMatrix::default();
    let (a_main, l_main, l_small, l_rej) = matrix.evaluate(PPM_SCALE, 0, 0, true);
    assert_eq!(a_main, AdmissionAction::AdmitMain);
    assert!(l_main < l_small && l_small < l_rej);

    let mut single: S3FifoCache<u64, u64> =
        S3FifoCache::new(S3FifoConfig::new(1024, 16, EvictionPolicy::S3FifoAdaptive));
    assert!(single.is_empty());
    single.clear();
}

#[test]
fn open_existing_rebind_preserves_shared_object_decode_cache_across_requests() {
    let scratch = Scratch::new("rebind-shared-cache");
    let main_ref = RefName::try_new(b"refs/heads/main").expect("main ref");

    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (git_dir, hot_paths, _cold_paths) = build_fixture_git_dir(&scratch.0, format, 4, 2);
        let node_dir = scratch.0.join(format!("node-{format:?}"));

        // Process 1: initialize and seed repository under its original incarnation.
        let init_node = open_node_with_policy(
            &node_dir,
            format,
            EvictionPolicy::S3FifoAdaptive,
            64 * 1024,
            0,
        );
        let req_init = init_node.request_context();
        let _ = init_node
            .runtime()
            .block_on(init_node.import_loose_git_directory_durable_in(
                &req_init,
                &git_dir,
                OWNER,
                format!("seed-rebind-{format:?}").as_bytes(),
            ))
            .expect("import fixture");
        let head_id = init_node
            .runtime()
            .block_on(init_node.materialize_admission_in(&req_init))
            .expect("materialize head")
            .basis()
            .id();
        init_node.shutdown().expect("shutdown init");

        // Process 2 (`fg serve-http`): fresh `NodeConfig::new` has a distinct
        // preliminary `creation_repository_incarnation_id`, so EVERY
        // `OneNode::open_existing(server_config.clone())` enters
        // `rebind_object_fabric`. It MUST NOT wipe the shared `object_decode_cache`!
        let server_config = NodeConfig::new(node_dir.clone(), TENANT_A, REPO_A)
            .with_object_format(format)
            .with_eviction_policy(EvictionPolicy::S3FifoAdaptive)
            .with_object_decode_cache_bytes(256 * 1024)
            .with_pack_cache_bytes(0)
            .with_worker_threads(2);

        let mut req1 = OneNode::open_existing(server_config.clone()).expect("open_existing req1");
        let head1 = req1
            .runtime()
            .block_on(req1.authenticate_authority_head())
            .expect("auth head req1");
        req1.bring_into_service(head1.receipt().generation())
            .expect("req1 live");
        let cx1 = req1.request_context();
        let _ = req1
            .runtime()
            .block_on(req1.verified_blob_in(
                &cx1,
                &RefVisibility::default(),
                &main_ref,
                hot_paths[0].as_bytes(),
                head_id,
            ))
            .expect("warm read on req1");
        let entries_before = req1.object_decode_cache_stats().entries_resident;
        assert!(
            entries_before > 0,
            "req1 must populate shared object_decode_cache ({format:?})"
        );
        req1.shutdown().expect("shutdown req1");

        let mut req2 = OneNode::open_existing(server_config).expect("open_existing req2");
        let head2 = req2
            .runtime()
            .block_on(req2.authenticate_authority_head())
            .expect("auth head req2");
        req2.bring_into_service(head2.receipt().generation())
            .expect("req2 live");
        assert_eq!(
            req2.object_decode_cache_stats().entries_resident,
            entries_before,
            "rebind_object_fabric on open_existing must NOT wipe shared object_decode_cache ({format:?})"
        );
        let hits_before = req2.object_decode_cache_stats().hits;
        let cx2 = req2.request_context();
        let env = req2
            .runtime()
            .block_on(req2.verified_blob_in(
                &cx2,
                &RefVisibility::default(),
                &main_ref,
                hot_paths[0].as_bytes(),
                head_id,
            ))
            .expect("cached read across open_existing");
        let verified = verify_blob_against_head(head_id, &main_ref, hot_paths[0].as_bytes(), &env)
            .expect("verify blob");
        assert!(verified.bytes.starts_with(b"hot-working-set-file-000"));
        assert!(
            req2.object_decode_cache_stats().hits > hits_before,
            "second request handle opening same incarnation must earn object_decode_cache hits ({format:?})"
        );
        req2.shutdown().expect("shutdown req2");
    }
}
