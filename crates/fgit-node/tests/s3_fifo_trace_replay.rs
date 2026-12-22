#![forbid(unsafe_code)]

//! Deterministic three-workload trace-replay comparator, planted-regression
//! mutation control, oversized-object bypass, and live ref/visibility freshness
//! verification for S3-FIFO vs LRU (`frankengit-qi3s`, companion to `b74j`).
//!
//! Strictly `#![forbid(unsafe_code)]` and ZERO floating point (`f32`/`f64`):
//! Zipf-like (`α ≈ 1.0`) sampling uses an exact integer harmonic cumulative
//! distribution scaled in parts-per-million (`1_000_000`).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_crypto::{GitObjectKind, git_object_id, sha256_digest};
use fgit_node::s3_fifo::{
    CacheDomainKey, CacheKeyKind, EvictionPolicy, InsertOutcome, S3FifoCache, S3FifoConfig,
    S3FifoStats,
};
use fgit_node::{NodeConfig, OneNode};
use fgit_types::{
    GitHashAlgorithm, GitOid, PrincipalId, RefName, RepositoryId, RootLayoutVersion, TenantId,
};
use fgit_verified_read::blob::verify_blob_against_head;
use fgit_wire::visibility::RefVisibility;

const OWNER: PrincipalId = PrincipalId::from_bytes([0x41; 16]);
const TENANT: TenantId = TenantId::from_bytes([0x61; 16]);
const REPO: RepositoryId = RepositoryId::from_bytes([0x71; 16]);
const PPM_ONE: u64 = 1_000_000;
static NEXT_SCRATCH: AtomicU64 = AtomicU64::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "fg-qi3s-{label}-{}-{}",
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

struct SplitMix64(u64);

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

/// Exact integer Zipfian (`s = 1`, `α ≈ 1.0`) cumulative weight table.
struct IntegerZipf {
    cdf: Vec<u64>,
    total: u64,
}

impl IntegerZipf {
    fn new(n: usize) -> Self {
        const SCALE: u64 = 100_000_000;
        let mut cdf = Vec::with_capacity(n);
        let mut acc = 0_u64;
        for rank in 1..=n {
            acc = acc.saturating_add(SCALE / (rank as u64));
            cdf.push(acc);
        }
        Self { cdf, total: acc }
    }

    fn sample(&self, rng: &mut SplitMix64) -> usize {
        let target = rng.next_u64() % self.total;
        self.cdf.partition_point(|&w| w <= target)
    }
}

#[derive(Clone, Debug)]
struct ReplaySummary {
    policy: EvictionPolicy,
    hits: u64,
    misses: u64,
    hit_ppm: u64,
    peak_bytes_resident: usize,
    stats: S3FifoStats,
}

fn replay_trace(
    trace: &[(u64, usize)],
    max_cache_bytes: usize,
    max_entries: usize,
    policy: EvictionPolicy,
) -> ReplaySummary {
    let mut cache: S3FifoCache<u64, Vec<u8>> =
        S3FifoCache::new(S3FifoConfig::new(max_cache_bytes, max_entries, policy));
    let mut peak_bytes = 0_usize;

    for &(key, size) in trace {
        if let Some(bytes) = cache.get(&key) {
            assert_eq!(bytes.len(), size);
        } else {
            let payload = vec![(key & 0xff) as u8; size];
            let _ = cache.insert(key, sha256_digest(&key.to_be_bytes()), payload, size);
        }
        let st = cache.stats();
        assert!(
            st.bytes_resident <= max_cache_bytes,
            "cache policy {policy:?} exceeded byte cap: {} > {max_cache_bytes}",
            st.bytes_resident
        );
        if st.bytes_resident > peak_bytes {
            peak_bytes = st.bytes_resident;
        }
        assert_eq!(st.peak_bytes_resident, peak_bytes, "{policy:?}, key {key}");
        assert_eq!(st.max_cache_bytes, max_cache_bytes);
    }

    let stats = cache.stats();
    let total = stats.hits.saturating_add(stats.misses).max(1);
    let hit_ppm = stats.hits.saturating_mul(PPM_ONE) / total;
    ReplaySummary {
        policy,
        hits: stats.hits,
        misses: stats.misses,
        hit_ppm,
        peak_bytes_resident: peak_bytes,
        stats,
    }
}

/// Comparator asserting S3-FIFO strictly beats LRU on scan-heavy traffic while
/// honoring the strict byte cap. Fails loudly if LRU is substituted under the
/// S3-FIFO label (planted-regression mutation control).
fn assert_s3_fifo_beats_lru(
    candidate: &ReplaySummary,
    lru: &ReplaySummary,
    max_cache_bytes: usize,
) -> Result<(), String> {
    if candidate.peak_bytes_resident > max_cache_bytes {
        return Err(format!(
            "candidate {:?} exceeded byte ceiling: {} > {max_cache_bytes}",
            candidate.policy, candidate.peak_bytes_resident
        ));
    }
    if candidate.hit_ppm <= lru.hit_ppm {
        return Err(format!(
            "S3-FIFO scan-immunity regression: candidate ({:?}) hit_ppm={} <= lru hit_ppm={}",
            candidate.policy, candidate.hit_ppm, lru.hit_ppm
        ));
    }
    Ok(())
}

fn build_scan_heavy_mixed_trace() -> Vec<(u64, usize)> {
    // 48 hot blobs @ 512 B = 24 KiB hot set; budget = 32 KiB.
    // Interleave Zipf hot browse bursts with 4 sequential full-repo cold clone
    // sweeps (250 unique one-hit blobs @ 512 B = 128 KiB per sweep >> 32 KiB cap!).
    let zipf = IntegerZipf::new(48);
    let mut rng = SplitMix64::new(0x0913_5001_2026_1220);
    let mut trace = Vec::with_capacity(3_400);
    let mut next_cold = 10_000_u64;

    // Warm the hot working set first (realistic active forge traffic).
    for _ in 0..400 {
        let hot = zipf.sample(&mut rng) as u64;
        trace.push((hot, 512));
    }
    for _sweep in 0..4 {
        // Sequential full-repo clone sweep (250 cold one-hit blobs).
        for _ in 0..250 {
            trace.push((next_cold, 512));
            next_cold += 1;
        }
        // Post-clone hot browse burst (500 Zipf hot requests).
        for _ in 0..500 {
            let hot = zipf.sample(&mut rng) as u64;
            trace.push((hot, 512));
        }
    }
    trace
}

fn build_bursty_pr_ci_trace() -> Vec<(u64, usize)> {
    // 4 branch epochs with shifted working sets + cold diff reads.
    let zipf = IntegerZipf::new(40);
    let mut rng = SplitMix64::new(0x0913_5002_2026_1220);
    let mut trace = Vec::with_capacity(2_800);
    let mut next_cold = 50_000_u64;

    for epoch in 0_u64..4 {
        let epoch_base = epoch * 28;
        for step in 0..700 {
            if step % 7 == 0 {
                trace.push((next_cold, 512));
                next_cold += 1;
            } else {
                let rank = zipf.sample(&mut rng) as u64;
                let key = if rank < 12 {
                    // 12 shared core repository objects across all branches.
                    rank
                } else {
                    100 + epoch_base + (rank - 12)
                };
                trace.push((key, 512));
            }
        }
    }
    trace
}

fn build_adversarial_thrash_trace() -> Vec<(u64, usize)> {
    // Working set = 1.2x cache capacity (78 items @ 512 B = 39.9 KiB > 32 KiB cap).
    let mut trace = Vec::with_capacity(1_560);
    for _round in 0..20 {
        for key in 0_u64..78 {
            trace.push((key, 512));
        }
    }
    trace
}

#[test]
fn deterministic_three_workload_trace_replay_proves_s3_fifo_beats_lru_and_respects_byte_cap() {
    const BUDGET_BYTES: usize = 32 * 1024;
    const MAX_ENTRIES: usize = 256;

    // 1. Scan-Heavy Mixed workload: BOTH S3FifoStatic and S3FifoAdaptive MUST
    // strictly outperform LruBaseline while honoring <= 32 KiB at every step.
    let scan_trace = build_scan_heavy_mixed_trace();
    let lru_scan = replay_trace(
        &scan_trace,
        BUDGET_BYTES,
        MAX_ENTRIES,
        EvictionPolicy::LruBaseline,
    );
    let static_scan = replay_trace(
        &scan_trace,
        BUDGET_BYTES,
        MAX_ENTRIES,
        EvictionPolicy::S3FifoStatic,
    );
    let adaptive_scan = replay_trace(
        &scan_trace,
        BUDGET_BYTES,
        MAX_ENTRIES,
        EvictionPolicy::S3FifoAdaptive,
    );

    assert_s3_fifo_beats_lru(&static_scan, &lru_scan, BUDGET_BYTES)
        .expect("S3FifoStatic must beat LruBaseline under scan pollution");
    assert_s3_fifo_beats_lru(&adaptive_scan, &lru_scan, BUDGET_BYTES)
        .expect("S3FifoAdaptive must beat LruBaseline under scan pollution");

    // Bit-exact replay determinism across repeated runs!
    let adaptive_repeat = replay_trace(
        &scan_trace,
        BUDGET_BYTES,
        MAX_ENTRIES,
        EvictionPolicy::S3FifoAdaptive,
    );
    assert_eq!(adaptive_scan.hits, adaptive_repeat.hits);
    assert_eq!(adaptive_scan.misses, adaptive_repeat.misses);
    assert_eq!(
        adaptive_scan.peak_bytes_resident,
        adaptive_repeat.peak_bytes_resident
    );

    // 2. Bursty PR/CI workload: ghost queue catches shifted/returning items cleanly.
    let burst_trace = build_bursty_pr_ci_trace();
    let lru_burst = replay_trace(
        &burst_trace,
        BUDGET_BYTES,
        MAX_ENTRIES,
        EvictionPolicy::LruBaseline,
    );
    let adaptive_burst = replay_trace(
        &burst_trace,
        BUDGET_BYTES,
        MAX_ENTRIES,
        EvictionPolicy::S3FifoAdaptive,
    );
    assert!(adaptive_burst.peak_bytes_resident <= BUDGET_BYTES);
    assert!(lru_burst.peak_bytes_resident <= BUDGET_BYTES);
    // On pure recency-shifted epochs without heavy scans, S3-FIFO stays tightly
    // competitive with LRU (within 2.5%) while exercising ghost re-admission.
    assert!(
        adaptive_burst.hit_ppm.saturating_add(25_000) >= lru_burst.hit_ppm,
        "S3FifoAdaptive regressed unexpectedly on bursty PR/CI: s3={} lru={}",
        adaptive_burst.hit_ppm,
        lru_burst.hit_ppm
    );
    assert!(
        adaptive_burst.stats.ghost_hits > 0,
        "bursty shifted working set should exercise ghost re-admission"
    );

    // 3. Adversarial 1.2x Thrash workload: strict byte ceiling, zero panic.
    let thrash_trace = build_adversarial_thrash_trace();
    for policy in [
        EvictionPolicy::LruBaseline,
        EvictionPolicy::S3FifoStatic,
        EvictionPolicy::S3FifoAdaptive,
    ] {
        let rep = replay_trace(&thrash_trace, BUDGET_BYTES, MAX_ENTRIES, policy);
        assert!(rep.peak_bytes_resident <= BUDGET_BYTES);
        assert!(
            rep.stats
                .to_ndjson_json("trace_replay")
                .contains("\"schema\":\"frankengit.e2e.v1\"")
        );
    }
}

#[test]
fn planted_regression_mutation_control_fails_loudly_when_lru_masquerades_as_s3_fifo() {
    const BUDGET_BYTES: usize = 32 * 1024;
    let scan_trace = build_scan_heavy_mixed_trace();
    let lru = replay_trace(&scan_trace, BUDGET_BYTES, 256, EvictionPolicy::LruBaseline);
    let real_s3 = replay_trace(
        &scan_trace,
        BUDGET_BYTES,
        256,
        EvictionPolicy::S3FifoAdaptive,
    );

    // Clean real S3-FIFO passes comparator.
    assert_s3_fifo_beats_lru(&real_s3, &lru, BUDGET_BYTES).expect("real S3-FIFO passes");

    // Planted regression: substitute LRU results under the S3FifoAdaptive label -> MUST FAIL!
    let mut disguised_lru = lru.clone();
    disguised_lru.policy = EvictionPolicy::S3FifoAdaptive;
    let err = assert_s3_fifo_beats_lru(&disguised_lru, &lru, BUDGET_BYTES)
        .expect_err("comparator must fail loudly when LRU is substituted for S3-FIFO");
    assert!(
        err.contains("scan-immunity regression"),
        "unexpected comparator error: {err}"
    );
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
    timestamp: u64,
) -> GitOid {
    let mut body = format!("tree {tree}\n");
    for parent in parents {
        let _ = std::fmt::Write::write_fmt(&mut body, format_args!("parent {parent}\n"));
    }
    let _ = std::fmt::Write::write_fmt(
        &mut body,
        format_args!(
            "author QI3S <qi3s@frankengit.invalid> {timestamp} +0000\n\
             committer QI3S <qi3s@frankengit.invalid> {timestamp} +0000\n\n{message}\n"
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

#[test]
fn oversized_object_bypass_ref_advance_freshness_and_visibility_revocation_sha1_and_sha256() {
    // 1. Direct S3-FIFO oversize bypass leaves hot working set untouched:
    //    - 64 B hot entry fits inside small_cap/4 (409/4 = 102 B) -> InsertedSmall
    //    - 256 B medium-oversize entry (> small_cap/4, <= max_bytes) bypasses Small
    //      via A11 on first access and promotes directly to Main on second access!
    //    - 16 KiB giant entry (> max_bytes) returns RejectedOversize and leaves
    //      both resident entries completely untouched.
    let mut direct: S3FifoCache<CacheDomainKey<u64>, Vec<u8>> =
        S3FifoCache::new(S3FifoConfig::new(4096, 32, EvictionPolicy::S3FifoAdaptive));
    let hot_key = CacheDomainKey::new(
        TENANT,
        REPO,
        GitHashAlgorithm::Sha256,
        CacheKeyKind::ObjectDecode,
        1,
    );
    assert_eq!(
        direct.insert(
            hot_key.clone(),
            sha256_digest(&1_u64.to_be_bytes()),
            vec![0xAA; 64],
            64,
        ),
        InsertOutcome::InsertedSmall
    );
    assert!(direct.get(&hot_key).is_some());

    let medium_key = CacheDomainKey::new(
        TENANT,
        REPO,
        GitHashAlgorithm::Sha256,
        CacheKeyKind::ObjectDecode,
        3,
    );
    let medium_digest = sha256_digest(&3_u64.to_be_bytes());
    assert_eq!(
        direct.insert(medium_key.clone(), medium_digest, vec![0xCC; 256], 256),
        InsertOutcome::RejectedByA11
    );
    assert_eq!(
        direct.insert(medium_key.clone(), medium_digest, vec![0xCC; 256], 256),
        InsertOutcome::InsertedMain
    );
    assert!(direct.get(&medium_key).is_some());

    let huge_key = CacheDomainKey::new(
        TENANT,
        REPO,
        GitHashAlgorithm::Sha256,
        CacheKeyKind::ObjectDecode,
        2,
    );
    assert_eq!(
        direct.insert(
            huge_key.clone(),
            sha256_digest(&2_u64.to_be_bytes()),
            vec![0xBB; 16 * 1024],
            16 * 1024,
        ),
        InsertOutcome::RejectedOversize
    );
    assert!(
        direct.get(&hot_key).is_some(),
        "oversized bypass must not evict hot entry"
    );
    assert!(
        direct.get(&medium_key).is_some(),
        "oversized bypass must not evict promoted medium entry"
    );
    assert!(direct.stats().bytes_resident <= 4096);

    // 2. Live OneNode across BOTH SHA-1 and SHA-256:
    //    - Oversized 128 KiB blob bypasses 32 KiB cache while serving exact bytes
    //    - Advancing refs/heads/main invalidates stale reads cleanly
    //    - Restricted RefVisibility refuses access even when blob is hot in cache!
    let scratch = Scratch::new("edge-freshness");
    let main_ref = RefName::try_new(b"refs/heads/main").expect("main ref");
    let oversized_payload = vec![0x5Au8; 128 * 1024];

    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let git_v1 = scratch.0.join(format!("git-v1-{format:?}"));
        fs::create_dir_all(git_v1.join("refs/heads")).expect("refs");
        fs::write(git_v1.join("HEAD"), "ref: refs/heads/main\n").expect("HEAD");
        fs::write(
            git_v1.join("config"),
            match format {
                GitHashAlgorithm::Sha1 => "[core]\nrepositoryformatversion = 0\nbare = true\n",
                GitHashAlgorithm::Sha256 => {
                    "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n"
                }
            },
        )
        .expect("config");

        let b_hot_v1 =
            write_loose_object(&git_v1, format, GitObjectKind::Blob, "blob", b"VERSION-ONE");
        let b_huge = write_loose_object(
            &git_v1,
            format,
            GitObjectKind::Blob,
            "blob",
            &oversized_payload,
        );
        let t_v1 = write_tree(
            &git_v1,
            format,
            vec![
                ("100644", "hot.txt".to_owned(), b_hot_v1),
                ("100644", "oversized.bin".to_owned(), b_huge),
            ],
        );
        let c_v1 = write_commit(&git_v1, format, t_v1, &[], "v1", 1_760_000_000);
        fs::write(git_v1.join("refs/heads/main"), format!("{c_v1}\n")).expect("main v1");

        let node_dir = scratch.0.join(format!("node-{format:?}"));
        let cfg = NodeConfig::new(node_dir, TENANT, REPO)
            .with_object_format(format)
            .with_root_layout(RootLayoutVersion::RefStateMerkleV2)
            .with_eviction_policy(EvictionPolicy::S3FifoAdaptive)
            .with_object_decode_cache_bytes(32 * 1024)
            .with_worker_threads(2);
        let (mut node, _) = OneNode::init(cfg).expect("init node");
        let head = node
            .runtime()
            .block_on(node.authenticate_authority_head())
            .expect("auth");
        node.bring_into_service(head.receipt().generation())
            .expect("serve");
        let req = node.request_context();

        let _ = node
            .runtime()
            .block_on(node.import_loose_git_directory_durable_in(&req, &git_v1, OWNER, b"seed-v1"))
            .expect("import v1");
        let head_v1 = node
            .runtime()
            .block_on(node.materialize_admission_in(&req))
            .expect("mat v1")
            .basis()
            .id();

        // Warm hot.txt at v1
        let env_v1 = node
            .runtime()
            .block_on(node.verified_blob_in(
                &req,
                &RefVisibility::default(),
                &main_ref,
                b"hot.txt",
                head_v1,
            ))
            .expect("read hot v1");
        let ver_v1 =
            verify_blob_against_head(head_v1, &main_ref, b"hot.txt", &env_v1).expect("ver v1");
        assert_eq!(ver_v1.bytes, b"VERSION-ONE");

        // Read oversized 128 KiB blob through 32 KiB cache: exact bytes, zero cap breach!
        let env_big = node
            .runtime()
            .block_on(node.verified_blob_in(
                &req,
                &RefVisibility::default(),
                &main_ref,
                b"oversized.bin",
                head_v1,
            ))
            .expect("read oversized blob");
        let ver_big = verify_blob_against_head(head_v1, &main_ref, b"oversized.bin", &env_big)
            .expect("verify oversized blob");
        assert_eq!(ver_big.bytes, oversized_payload);
        assert!(node.object_decode_cache_stats().bytes_resident <= 32 * 1024);

        // Restricted/revoked visibility MUST refuse even while hot.txt is warm in cache!
        let mut deny_main = RefVisibility::new();
        deny_main
            .push_rule(b"refs/heads/main", &fgit_wire::WireLimits::default())
            .expect("hide main rule");
        let denied = node
            .runtime()
            .block_on(node.verified_blob_in(&req, &deny_main, &main_ref, b"hot.txt", head_v1));
        assert!(
            denied.is_err(),
            "restricted visibility must refuse warm cached ref ({format:?})"
        );

        // Publish refs/heads/v2 with mutated hot.txt ("VERSION-TWO"), advancing
        // the canonical authority head from head_v1 -> head_v2. Verify:
        // (a) reading with the stale head_v1 pin REFUSES (never returns stale cached bytes),
        // (b) reading hot.txt on refs/heads/v2 at head_v2 returns exact "VERSION-TWO",
        // (c) reading hot.txt on refs/heads/main at head_v2 still returns "VERSION-ONE".
        let v2_ref = RefName::try_new(b"refs/heads/v2").expect("v2 ref");
        let b_hot_v2 =
            write_loose_object(&git_v1, format, GitObjectKind::Blob, "blob", b"VERSION-TWO");
        let t_v2 = write_tree(
            &git_v1,
            format,
            vec![
                ("100644", "hot.txt".to_owned(), b_hot_v2),
                ("100644", "oversized.bin".to_owned(), b_huge),
            ],
        );
        let c_v2 = write_commit(&git_v1, format, t_v2, &[c_v1], "v2", 1_760_000_010);
        // Remove the already-imported main ref file from the loose source dir so
        // the atomic v2 import carries only the new refs/heads/v2 ref.
        fs::remove_file(git_v1.join("refs/heads/main")).expect("remove imported main ref");
        fs::write(git_v1.join("HEAD"), "ref: refs/heads/v2\n").expect("HEAD v2");
        fs::write(git_v1.join("refs/heads/v2"), format!("{c_v2}\n")).expect("v2 ref file");

        let _ = node
            .runtime()
            .block_on(node.import_loose_git_directory_durable_in(&req, &git_v1, OWNER, b"seed-v2"))
            .expect("import v2");
        let head_v2 = node
            .runtime()
            .block_on(node.materialize_admission_in(&req))
            .expect("mat v2")
            .basis()
            .id();
        assert_ne!(head_v1, head_v2);

        let stale_head_read = node.runtime().block_on(node.verified_blob_in(
            &req,
            &RefVisibility::default(),
            &main_ref,
            b"hot.txt",
            head_v1,
        ));
        assert!(
            stale_head_read.is_err(),
            "stale pinned head_v1 must refuse after authority head advances ({format:?})"
        );

        let env_v2 = node
            .runtime()
            .block_on(node.verified_blob_in(
                &req,
                &RefVisibility::default(),
                &v2_ref,
                b"hot.txt",
                head_v2,
            ))
            .expect("read hot v2");
        let ver_v2 =
            verify_blob_against_head(head_v2, &v2_ref, b"hot.txt", &env_v2).expect("ver v2");
        assert_eq!(ver_v2.bytes, b"VERSION-TWO");

        let env_main_v2 = node
            .runtime()
            .block_on(node.verified_blob_in(
                &req,
                &RefVisibility::default(),
                &main_ref,
                b"hot.txt",
                head_v2,
            ))
            .expect("read main at head_v2");
        let ver_main_v2 = verify_blob_against_head(head_v2, &main_ref, b"hot.txt", &env_main_v2)
            .expect("ver main at head_v2");
        assert_eq!(ver_main_v2.bytes, b"VERSION-ONE");

        node.shutdown().expect("clean shutdown");
    }
}
