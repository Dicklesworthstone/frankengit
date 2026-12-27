#![forbid(unsafe_code)]
//! Unit & integration tests for Bounded-RAM Sharded Cold Index Ingestion &
//! Typed Per-Path SkippedOversizedBlob Provenance (`frankengit-mfu9`) across
//! BOTH SHA-1 and SHA-256:
//! - Shard-size invariance (`shard_size = 32` vs `shard_size = 512`) produces
//!   bit-identical lexical, symbol, exclusion, and root manifest SHA-256 digests.
//! - Giant-file resilience: 1,000 normal `.rs` files + one 48 MiB `.jsonl` blob
//!   converges cleanly, indexes all 1,000 `.rs` files, and records exact
//!   `SkippedOversizedBlob` provenance (plus `SkippedDeclarationLimit` provenance).
//! - Mid-build cancellation / crash resume skips completed shard checkpoints
//!   (`shards_resumed_from_checkpoint >= 2`) and yields bit-identical digests.
//! - Corrupted staging checkpoint falls back deterministically to a clean
//!   single-shard conservative scan with zero partial corruption.
//! - Unauthorized principal ACL filtering strips private paths from BOTH indexed
//!   hits AND `skipped_paths` provenance before disclosure.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_crypto::{GitObjectKind, git_object_id, sha256_digest};
use fgit_forge::source_search::sharded_cold::{
    ColdBlobRead, ColdIndexError, ColdSourceReader, DEFAULT_MAX_FILE_BYTES, ShardConfig,
    SkippedPathReason, run_sharded_cold_ingestion,
};
use fgit_node::{NodeConfig, OneNode};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, GitOid, PrincipalId, RefName, RepositoryId, TenantId,
};

const OWNER: PrincipalId = PrincipalId::from_bytes([0x41; 16]);
const TENANT: TenantId = TenantId::from_bytes([0x71; 16]);
const REPO: RepositoryId = RepositoryId::from_bytes([0x72; 16]);
static NEXT_SCRATCH: AtomicU64 = AtomicU64::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "fg-mfu9-{label}-{}-{}",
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

fn open_node(root: &Path, format: GitHashAlgorithm) -> OneNode {
    let config = NodeConfig::new(root.join("node"), TENANT, REPO)
        .with_object_format(format)
        .with_max_object_bytes(64 * 1024 * 1024)
        .with_worker_threads(2);
    let (mut node, _) = OneNode::init(config).expect("init OneNode");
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

fn build_tree(
    git_dir: &Path,
    format: GitHashAlgorithm,
    entries: &[(&[u8], &[u8], GitOid)],
) -> GitOid {
    let mut sorted: Vec<(&[u8], &[u8], GitOid)> = entries.to_vec();
    sorted.sort_by(|a, b| {
        let mut ak = a.1.to_vec();
        if a.0 == b"40000" {
            ak.push(b'/');
        }
        let mut bk = b.1.to_vec();
        if b.0 == b"40000" {
            bk.push(b'/');
        }
        ak.cmp(&bk)
    });
    let mut body = Vec::new();
    for (mode, name, oid) in sorted {
        body.extend_from_slice(mode);
        body.push(b' ');
        body.extend_from_slice(name);
        body.push(0);
        body.extend_from_slice(oid.as_bytes());
    }
    write_loose_object(git_dir, format, GitObjectKind::Tree, "tree", &body)
}

fn write_commit(git_dir: &Path, format: GitHashAlgorithm, tree: GitOid, msg: &str) -> GitOid {
    let body = format!(
        "tree {tree}\nauthor Cold <cold@example.invalid> 1700000000 +0000\n\
         committer Cold <cold@example.invalid> 1700000000 +0000\n\n{msg}\n"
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

#[test]
fn real_node_sharded_cold_ingestion_shard_invariance_oversized_skip_and_acl_sha1_and_sha256() {
    for (idx, format) in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256]
        .into_iter()
        .enumerate()
    {
        let scratch = Scratch::new(&format!("node-inv-{idx}"));
        let node = open_node(&scratch.0, format);
        let git_dir = scratch.0.join("seed.git");
        init_bare_git_dir(&git_dir, format);

        // 80 real Rust files + 1 real 10 MiB (> 8 MiB max_file_bytes) JSONL blob +
        // 1 private Rust file + 1 private oversized blob + 1 symlink.
        let mut src_entries = Vec::new();
        for i in 0..80u32 {
            let content = format!(
                "pub fn cold_symbol_{i:03}() -> u64 {{ {i} }}\npub struct ColdRecord{i:03};\n"
            );
            let blob = write_loose_object(
                &git_dir,
                format,
                GitObjectKind::Blob,
                "blob",
                content.as_bytes(),
            );
            src_entries.push((
                b"100644".as_slice(),
                format!("mod_{i:03}.rs").into_bytes(),
                blob,
            ));
        }
        let src_refs: Vec<(&[u8], &[u8], GitOid)> = src_entries
            .iter()
            .map(|(m, n, o)| (*m, n.as_slice(), *o))
            .collect();
        let src_tree = build_tree(&git_dir, format, &src_refs);

        // Real 10 MiB JSONL blob (exceeds default 8 MiB per-file cap) stored in real ObjectFabric!
        let oversized_bytes = vec![b'x'; 10 * 1024 * 1024];
        let oversized_blob = write_loose_object(
            &git_dir,
            format,
            GitObjectKind::Blob,
            "blob",
            &oversized_bytes,
        );
        let beads_tree = build_tree(
            &git_dir,
            format,
            &[(b"100644", b"issues.jsonl", oversized_blob)],
        );

        let private_rs = write_loose_object(
            &git_dir,
            format,
            GitObjectKind::Blob,
            "blob",
            b"pub fn secret_internal_fn() -> u64 { 999 }\n",
        );
        let private_tree = build_tree(
            &git_dir,
            format,
            &[
                (b"100644", b"secret.rs", private_rs),
                (b"100644", b"secret_giant.jsonl", oversized_blob),
            ],
        );

        let sym_blob = write_loose_object(
            &git_dir,
            format,
            GitObjectKind::Blob,
            "blob",
            b"/etc/passwd",
        );

        let root_tree = build_tree(
            &git_dir,
            format,
            &[
                (b"40000", b".beads", beads_tree),
                (b"40000", b"private", private_tree),
                (b"40000", b"src", src_tree),
                (b"120000", b"link_out", sym_blob),
            ],
        );
        let commit = write_commit(&git_dir, format, root_tree, "cold ingestion seed");
        fs::write(git_dir.join("refs/heads/main"), format!("{commit}\n")).expect("main ref");

        // One request for each step, as each command has: its time limit is meant for one.
        let imp = node
            .runtime()
            .block_on(node.import_loose_git_directory_durable_in(
                &node.request_context(),
                &git_dir,
                OWNER,
                b"cold-seed",
            ))
            .expect("import seed");
        assert!(
            imp.commands
                .iter()
                .all(|c| matches!(c.terminal.outcome, DecisionOutcome::Committed { .. }))
        );

        let main_ref = RefName::try_new(b"refs/heads/main").expect("main ref");

        // Run cold build with shard_size = 32 vs shard_size = 512 -> MUST be bit-identical!
        let cfg_32 = ShardConfig {
            max_files_per_shard: 32,
            ..ShardConfig::default()
        };
        let cfg_512 = ShardConfig {
            max_files_per_shard: 512,
            ..ShardConfig::default()
        };
        let m32 = node
            .runtime()
            .block_on(node.build_sharded_cold_index_in(
                &node.request_context(),
                &main_ref,
                cfg_32,
                Some(&scratch.0.join("staging-32")),
            ))
            .expect("cold build shard 32");
        let m512 = node
            .runtime()
            .block_on(node.build_sharded_cold_index_in(
                &node.request_context(),
                &main_ref,
                cfg_512,
                Some(&scratch.0.join("staging-512")),
            ))
            .expect("cold build shard 512");

        assert_eq!(m32.shards_total, 3); // ceil(83 / 32) = 3
        assert_eq!(m512.shards_total, 1); // ceil(83 / 512) = 1
        assert_eq!(m32.manifest_sha256, m512.manifest_sha256);
        assert_eq!(m32.lexical_digest, m512.lexical_digest);
        assert_eq!(m32.symbol_digest, m512.symbol_digest);
        assert_eq!(m32.exclusion_digest, m512.exclusion_digest);
        assert_eq!(m32.indexed_files, 81); // 80 src + 1 private.rs
        assert_eq!(m32.indexed_rust_files, 81);
        assert_eq!(m32.total_symbols, 80 * 2 + 1);
        assert_eq!(m32.non_regular_entries, 1); // link_out symlink
        assert_eq!(m32.skipped_paths.len(), 2);
        assert!(m32.skipped_paths.iter().all(|s| {
            s.reason == SkippedPathReason::SkippedOversizedBlob
                && s.observed == 10 * 1024 * 1024
                && s.limit == DEFAULT_MAX_FILE_BYTES as u64
        }));
        assert!(node.sharded_cold_manifest_path(&main_ref).is_file());

        // Principal ACL filtering BEFORE disclosure: unauthorized caller cannot see
        // private/secret.rs OR private/secret_giant.jsonl in hits OR skipped_paths!
        let restricted = m32.filter_authorized(|path| !path.starts_with(b"private/"));
        assert_eq!(restricted.authorized_documents.len(), 80);
        assert_eq!(restricted.authorized_skipped_paths.len(), 1);
        assert_eq!(
            restricted.authorized_skipped_paths[0].path,
            b".beads/issues.jsonl"
        );
        let restricted_json = restricted.to_json();
        assert!(!restricted_json.contains("private/"));
        assert!(!restricted_json.contains("secret_giant.jsonl"));
        assert!(restricted_json.contains(".beads/issues.jsonl"));
        assert!(restricted_json.contains("\"coverage_complete\":false"));
    }
}

/// Deterministic in-memory `ColdSourceReader` supporting 1,000+ Rust files +
/// a 48 MiB oversized blob + declaration-limit pathological file + cancellation
/// injection without allocating 48 MiB in heap!
struct GiantCorpusReader {
    files: Vec<(Vec<u8>, GitOid)>,
    blobs: BTreeMap<GitOid, ColdBlobRead>,
    reads_count: AtomicU64,
    cancel_after_reads: Option<u64>,
}

impl GiantCorpusReader {
    fn make_oid(format: GitHashAlgorithm, domain: &[u8], tag: &[u8]) -> GitOid {
        let mut buf = Vec::with_capacity(domain.len() + tag.len() + 1);
        buf.extend_from_slice(domain);
        buf.push(0);
        buf.extend_from_slice(tag);
        let h = sha256_digest(&buf);
        let mut hex = String::with_capacity(64);
        for &b in &h {
            use std::fmt::Write as _;
            let _ = write!(hex, "{b:02x}");
        }
        match format {
            GitHashAlgorithm::Sha1 => GitOid::from_hex(format, &hex[..40]).unwrap(),
            GitHashAlgorithm::Sha256 => GitOid::from_hex(format, &hex).unwrap(),
        }
    }

    fn build_1000_rs_plus_48mib_jsonl(format: GitHashAlgorithm) -> Self {
        let mut files = Vec::with_capacity(1002);
        let mut blobs = BTreeMap::new();
        for i in 0..1000u32 {
            let path = format!("crates/pkg_{:02}/src/file_{i:04}.rs", i / 100).into_bytes();
            let body = format!("pub fn fn_{i:04}() -> u64 {{ {i} }}\n").into_bytes();
            let oid = Self::make_oid(format, b"rs-blob", &path);
            files.push((path, oid));
            blobs.insert(oid, ColdBlobRead::Loaded(body));
        }
        // 48 MiB oversized `.beads/issues.jsonl` (never allocated in RAM!).
        let giant_path = b".beads/issues.jsonl".to_vec();
        let giant_oid = Self::make_oid(format, b"giant-48mib", &giant_path);
        files.push((giant_path, giant_oid));
        blobs.insert(
            giant_oid,
            ColdBlobRead::Oversized {
                byte_len: 48 * 1024 * 1024,
            },
        );

        // Pathological file exceeding custom per-file declaration cap (12 > 5).
        let decl_path = b"crates/generated/too_many_decls.rs".to_vec();
        let mut decl_body = String::new();
        for j in 0..12u32 {
            decl_body.push_str(&format!("pub fn gen_fn_{j}() {{}}\n"));
        }
        let decl_oid = Self::make_oid(format, b"decl-limit", &decl_path);
        files.push((decl_path, decl_oid));
        blobs.insert(decl_oid, ColdBlobRead::Loaded(decl_body.into_bytes()));

        Self {
            files,
            blobs,
            reads_count: AtomicU64::new(0),
            cancel_after_reads: None,
        }
    }
}

impl ColdSourceReader for GiantCorpusReader {
    fn list_regular_files(
        &self,
        _tree_oid: GitOid,
        _max_depth: usize,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<(Vec<(Vec<u8>, GitOid)>, u64), ColdIndexError> {
        if cancelled() {
            return Err(ColdIndexError::Cancelled);
        }
        Ok((self.files.clone(), 0))
    }

    fn read_or_skip_oversized(
        &self,
        blob_oid: GitOid,
        _max_file_bytes: usize,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<ColdBlobRead, ColdIndexError> {
        if cancelled() {
            return Err(ColdIndexError::Cancelled);
        }
        let n = self.reads_count.fetch_add(1, Ordering::SeqCst) + 1;
        if self.cancel_after_reads.is_some_and(|cap| n > cap) {
            return Err(ColdIndexError::Cancelled);
        }
        self.blobs
            .get(&blob_oid)
            .cloned()
            .ok_or_else(|| ColdIndexError::Source(format!("missing blob {blob_oid}")))
    }
}

#[test]
fn giant_1000_rs_plus_48mib_jsonl_resilience_crash_resume_and_corrupt_checkpoint_fallback() {
    for (idx, format) in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256]
        .into_iter()
        .enumerate()
    {
        let scratch = Scratch::new(&format!("giant-{idx}"));
        let commit_oid = GiantCorpusReader::make_oid(format, b"commit", b"c1");
        let tree_oid = GiantCorpusReader::make_oid(format, b"tree", b"t1");

        let cfg_32 = ShardConfig {
            max_files_per_shard: 32,
            max_declarations_per_file: 5,
            ..ShardConfig::default()
        };
        let cfg_512 = ShardConfig {
            max_files_per_shard: 512,
            max_declarations_per_file: 5,
            ..ShardConfig::default()
        };

        // 1. Clean baseline at shard_size = 32 and shard_size = 512.
        let reader_clean = GiantCorpusReader::build_1000_rs_plus_48mib_jsonl(format);
        let m32 = run_sharded_cold_ingestion(
            commit_oid,
            tree_oid,
            &reader_clean,
            cfg_32,
            Some(&scratch.0.join("clean-32")),
            &|| false,
        )
        .expect("clean shard 32");
        let m512 = run_sharded_cold_ingestion(
            commit_oid,
            tree_oid,
            &reader_clean,
            cfg_512,
            Some(&scratch.0.join("clean-512")),
            &|| false,
        )
        .expect("clean shard 512");

        assert_eq!(m32.indexed_files, 1000);
        assert_eq!(m32.indexed_rust_files, 1000);
        assert_eq!(m32.total_symbols, 1000);
        assert_eq!(m32.skipped_paths.len(), 2);
        assert!(m32.skipped_paths.iter().any(|s| {
            s.path == b".beads/issues.jsonl"
                && s.reason == SkippedPathReason::SkippedOversizedBlob
                && s.observed == 48 * 1024 * 1024
                && s.limit == DEFAULT_MAX_FILE_BYTES as u64
        }));
        assert!(m32.skipped_paths.iter().any(|s| {
            s.path == b"crates/generated/too_many_decls.rs"
                && s.reason == SkippedPathReason::SkippedDeclarationLimit
                && s.limit == 5
        }));
        assert_eq!(m32.manifest_sha256, m512.manifest_sha256);
        assert_eq!(m32.lexical_digest, m512.lexical_digest);
        assert_eq!(m32.symbol_digest, m512.symbol_digest);
        assert_eq!(m32.exclusion_digest, m512.exclusion_digest);

        // 2. Crash / mid-build cancellation after 2 complete shards (64+ files) ->
        // resume skips completed checkpoints and matches baseline bit-for-bit!
        let resume_dir = scratch.0.join("resume-staging");
        let mut reader_crash = GiantCorpusReader::build_1000_rs_plus_48mib_jsonl(format);
        reader_crash.cancel_after_reads = Some(70); // completes shards 0 & 1 (64 files), cancels inside shard 2!
        let err = run_sharded_cold_ingestion(
            commit_oid,
            tree_oid,
            &reader_crash,
            cfg_32,
            Some(&resume_dir),
            &|| false,
        )
        .expect_err("mid-build cancellation must return Cancelled");
        assert!(matches!(err, ColdIndexError::Cancelled));
        assert!(resume_dir.join("shard-000000.ckpt").is_file());
        assert!(resume_dir.join("shard-000001.ckpt").is_file());
        // Verify zero orphaned `.tmp-*` files after cancellation!
        let tmp_orphans: Vec<_> = fs::read_dir(&resume_dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(tmp_orphans.is_empty());

        let reader_resume = GiantCorpusReader::build_1000_rs_plus_48mib_jsonl(format);
        let resumed = run_sharded_cold_ingestion(
            commit_oid,
            tree_oid,
            &reader_resume,
            cfg_32,
            Some(&resume_dir),
            &|| false,
        )
        .expect("resume after crash");
        assert_eq!(resumed.shards_resumed_from_checkpoint, 2);
        assert!(!resumed.corrupt_checkpoint_fallback);
        assert_eq!(resumed.manifest_sha256, m32.manifest_sha256);
        // Completed checkpoints cleaned up after final manifest merge.
        assert!(!resume_dir.join("shard-000000.ckpt").exists());

        // 3. Corrupted staging checkpoint -> deterministic single-shard conservative fallback!
        let corrupt_dir = scratch.0.join("corrupt-staging");
        fs::create_dir_all(&corrupt_dir).unwrap();
        fs::write(
            corrupt_dir.join("shard-000000.ckpt"),
            "FGIT-COLD-SHARD-CKPT-V1|CORRUPTED-TAMPERED-PAYLOAD\nSHA256|0000\n",
        )
        .unwrap();
        let reader_fallback = GiantCorpusReader::build_1000_rs_plus_48mib_jsonl(format);
        let recovered = run_sharded_cold_ingestion(
            commit_oid,
            tree_oid,
            &reader_fallback,
            cfg_32,
            Some(&corrupt_dir),
            &|| false,
        )
        .expect("corrupt checkpoint fallback must succeed cleanly");
        assert!(recovered.corrupt_checkpoint_fallback);
        assert_eq!(
            recovered.fallback_reason,
            Some("corrupt_staging_checkpoint_single_shard_fallback")
        );
        assert_eq!(recovered.shards_total, 1);
        assert_eq!(recovered.manifest_sha256, m32.manifest_sha256);
        assert!(!corrupt_dir.join("shard-000000.ckpt").exists());
    }
}
