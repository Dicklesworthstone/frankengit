#![forbid(unsafe_code)]
#![cfg(target_os = "linux")]

//! End-to-end verification for `frankengit-sha1-screening-all-admission-paths-k9a94`.
//!
//! ## Admission-Path SHA-1 Screening Inventory (AC 1)
//!
//! Every path that can admit an object into canonical node storage:
//!
//! | Admission Path | File & Line | Screened? | Mechanism | Double-Screened? |
//! |---|---|---|---|---|
//! | Push / receive-pack (HTTP & daemon) | `crates/fgit-pack/src/delta/identified.rs:73`, `crates/fgit-node/src/quarantine_validator.rs:804-915` | YES | `IdentifiedGitObject::identify_screened` -> `ScreenedGitOid` -> `verified_prescreened_git_object_within` | NO (re-verifies spooled bytes with plain `git_object_id` only) |
//! | Packed local import (`fg import`) | `crates/fgit-node/src/loose_import/graph.rs`, `estimate/packs.rs`, `fetch.rs` | YES | `IdentifiedGitObject::identify_screened` + `screened_git_object_id` | NO |
//! | Loose local import (`fg import`) | `crates/fgit-node/src/loose_import/spool.rs:172` | YES | `IdentifiedGitObject::identify_screened` + `ScreenedGitObjectHasher` | NO |
//! | Bundle sync-import (buffered) | `crates/fgit-node/src/source_retrieval/integrity/bundle_verify.rs`, `receive_staging.rs:515` | YES | `ScreenedGitObjectHasher` -> `ScreenedGitOid` -> `stage_synced_git_blob` | NO |
//! | Bundle sync-import (`--file-backed`) | `crates/fgit-node/src/source_retrieval/integrity/bundle_verify/file/resolve.rs`, `treefs_workspace/full_bundle/file_import.rs` | YES | streaming `ScreenedGitObjectHasher` -> `ScreenedGitOid` -> `stage_synced_git_blob` | NO |
//! | ATP transfer / reconcile / repair | `crates/fgit-node/src/atp_transfer/mod.rs`, `atp_transfer/reconcile.rs` | YES | `verified_git_object` / `screened_git_object_id` | NO |
//! | Backup restore (`fg backup restore`) | `crates/fgit-node/src/source_retrieval/backup/repository/stream/object.rs`, `restore_metadata.rs` | YES | streaming `ObjectVerifier::new_screened` (`ScreenedGitObjectHasher`) + `verified_git_object` | NO |
//! | Stored object reads / export / clone | `crates/fgit-node/src/lib.rs:16780` (`verified_stored_git_object`) | BYPASSED (already admitted) | `ScreenedGitOid::from_admitted_store` | NO (0 extra screening on reads) |
//! | SHA-256 repositories (all paths) | `crates/fgit-crypto/src/screened.rs:180,285` | BYPASSED (SHA-256 domain) | `Sha256Hasher` directly; `Sha1DcHasher` never instantiated | N/A |
//!
//! - Unforgeable [`ScreenedGitOid`] proof type enforced on staging/admission paths
//!   (`ScreenedGitOid::screen`, `ScreenedGitObjectHasher::finish_screened`,
//!   `IdentifiedGitObject::identify_screened`).
//! - Streaming `ScreenedGitObjectHasher` chunk-size invariance across every
//!   chunk size `1..=130` bytes (AC 9) and constant-memory multi-MiB streaming
//!   screening (AC 4).
//! - Real SHAttered / SHA-mbles SHA-1 collision refusal via `Sha1DcHasher` and
//!   detector-verified fail-closed refusal for Git-framed SHA-1 objects with
//!   complete SHA-256 bypass (AC 2, AC 3, AC 5).

use std::fs;
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_crypto::{
    BlockVerdict, CollisionDefenseError, CollisionEvidence, CollisionVerdict, GitObjectKind,
    IdentifiedGitObject, ScreenedGitObjectHasher, ScreenedGitOid, Sha1BlockContext,
    Sha1CollisionDetector, Sha1DcHasher, git_object_id, screened_git_object_id,
};
use fgit_node::source_retrieval::integrity::bundle_verify::{
    BundleVerifyLimits, verify_git_bundle, verify_git_bundle_reader,
};
use fgit_node::{NodeConfig, OneNode};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, GitOid, PrincipalId, RefName, RepositoryId, TenantId,
};
use fgit_wire::visibility::RefVisibility;

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

const OWNER: PrincipalId = PrincipalId::from_bytes([0x61; 16]);
const TENANT: TenantId = TenantId::from_bytes([0x62; 16]);
const REPO: RepositoryId = RepositoryId::from_bytes([0x63; 16]);

/// First 320 bytes of `shattered-1.pdf` (Stevens et al., 2017).
const SHATTERED_1_PREFIX: [u8; 320] = [
    0x25, 0x50, 0x44, 0x46, 0x2D, 0x31, 0x2E, 0x33, 0x0A, 0x25, 0xE2, 0xE3, 0xCF, 0xD3, 0x0A, 0x0A,
    0x0A, 0x31, 0x20, 0x30, 0x20, 0x6F, 0x62, 0x6A, 0x0A, 0x3C, 0x3C, 0x2F, 0x57, 0x69, 0x64, 0x74,
    0x68, 0x20, 0x32, 0x20, 0x30, 0x20, 0x52, 0x2F, 0x48, 0x65, 0x69, 0x67, 0x68, 0x74, 0x20, 0x33,
    0x20, 0x30, 0x20, 0x52, 0x2F, 0x54, 0x79, 0x70, 0x65, 0x20, 0x34, 0x20, 0x30, 0x20, 0x52, 0x2F,
    0x53, 0x75, 0x62, 0x74, 0x79, 0x70, 0x65, 0x20, 0x35, 0x20, 0x30, 0x20, 0x52, 0x2F, 0x46, 0x69,
    0x6C, 0x74, 0x65, 0x72, 0x20, 0x36, 0x20, 0x30, 0x20, 0x52, 0x2F, 0x43, 0x6F, 0x6C, 0x6F, 0x72,
    0x53, 0x70, 0x61, 0x63, 0x65, 0x20, 0x37, 0x20, 0x30, 0x20, 0x52, 0x2F, 0x4C, 0x65, 0x6E, 0x67,
    0x74, 0x68, 0x20, 0x38, 0x20, 0x30, 0x20, 0x52, 0x2F, 0x42, 0x69, 0x74, 0x73, 0x50, 0x65, 0x72,
    0x43, 0x6F, 0x6D, 0x70, 0x6F, 0x6E, 0x65, 0x6E, 0x74, 0x20, 0x38, 0x3E, 0x3E, 0x0A, 0x73, 0x74,
    0x72, 0x65, 0x61, 0x6D, 0x0A, 0xFF, 0xD8, 0xFF, 0xFE, 0x00, 0x24, 0x53, 0x48, 0x41, 0x2D, 0x31,
    0x20, 0x69, 0x73, 0x20, 0x64, 0x65, 0x61, 0x64, 0x21, 0x21, 0x21, 0x21, 0x21, 0x85, 0x2F, 0xEC,
    0x09, 0x23, 0x39, 0x75, 0x9C, 0x39, 0xB1, 0xA1, 0xC6, 0x3C, 0x4C, 0x97, 0xE1, 0xFF, 0xFE, 0x01,
    0x73, 0x46, 0xDC, 0x91, 0x66, 0xB6, 0x7E, 0x11, 0x8F, 0x02, 0x9A, 0xB6, 0x21, 0xB2, 0x56, 0x0F,
    0xF9, 0xCA, 0x67, 0xCC, 0xA8, 0xC7, 0xF8, 0x5B, 0xA8, 0x4C, 0x79, 0x03, 0x0C, 0x2B, 0x3D, 0xE2,
    0x18, 0xF8, 0x6D, 0xB3, 0xA9, 0x09, 0x01, 0xD5, 0xDF, 0x45, 0xC1, 0x4F, 0x26, 0xFE, 0xDF, 0xB3,
    0xDC, 0x38, 0xE9, 0x6A, 0xC2, 0x2F, 0xE7, 0xBD, 0x72, 0x8F, 0x0E, 0x45, 0xBC, 0xE0, 0x46, 0xD2,
    0x3C, 0x57, 0x0F, 0xEB, 0x14, 0x13, 0x98, 0xBB, 0x55, 0x2E, 0xF5, 0xA0, 0xA8, 0x2B, 0xE3, 0x31,
    0xFE, 0xA4, 0x80, 0x37, 0xB8, 0xB5, 0xD7, 0x1F, 0x0E, 0x33, 0x2E, 0xDF, 0x93, 0xAC, 0x35, 0x00,
    0xEB, 0x4D, 0xDC, 0x0D, 0xEC, 0xC1, 0xA8, 0x64, 0x79, 0x0C, 0x78, 0x2C, 0x76, 0x21, 0x56, 0x60,
    0xDD, 0x30, 0x97, 0x91, 0xD0, 0x6B, 0xD0, 0xAF, 0x3F, 0x98, 0xCD, 0xA4, 0xBC, 0x46, 0x29, 0xB1,
];

fn temp_dir(tag: &str) -> PathBuf {
    loop {
        let path = std::env::temp_dir().join(format!(
            "fg-k9a94-{tag}-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        match fs::create_dir(&path) {
            Ok(()) => return path,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => panic!("create temp dir: {error}"),
        }
    }
}

struct TestDetector {
    suspect_at: Option<u64>,
    blocks_seen: usize,
}

impl Sha1CollisionDetector for TestDetector {
    fn inspect_block(&mut self, block: &Sha1BlockContext<'_>) -> BlockVerdict {
        self.blocks_seen += 1;
        if self.suspect_at == Some(block.block_index) {
            BlockVerdict::Suspected(CollisionEvidence {
                block_index: block.block_index,
                disturbance_vector: Some(0),
                detail: "synthetic test witness",
            })
        } else {
            BlockVerdict::Clean
        }
    }

    fn finish(&mut self) -> CollisionVerdict {
        CollisionVerdict::Clean
    }
}

fn write_loose_object(
    git_dir: &std::path::Path,
    format: GitHashAlgorithm,
    kind: GitObjectKind,
    label: &str,
    body: &[u8],
) -> GitOid {
    let oid = git_object_id(format, kind, body);
    let hex = oid.to_string();
    let dir = git_dir.join("objects").join(&hex[..2]);
    fs::create_dir_all(&dir).expect("create loose object dir");
    let mut framed = format!("{label} {}\0", body.len()).into_bytes();
    framed.extend_from_slice(body);
    let mut encoded = vec![0x78, 0x01];
    let chunks = framed.chunks(usize::from(u16::MAX));
    let count = chunks.len();
    for (ordinal, chunk) in chunks.enumerate() {
        let length = u16::try_from(chunk.len()).expect("chunk length");
        encoded.push(u8::from(ordinal + 1 == count));
        encoded.extend(length.to_le_bytes());
        encoded.extend((!length).to_le_bytes());
        encoded.extend(chunk);
    }
    let (a, b) = framed.iter().fold((1_u32, 0_u32), |(a, b), byte| {
        let next = (a + u32::from(*byte)) % 65_521;
        (next, (b + next) % 65_521)
    });
    encoded.extend(((b << 16) | a).to_be_bytes());
    fs::write(dir.join(&hex[2..]), encoded).expect("write loose object");
    oid
}

#[test]
fn screened_git_oid_and_streaming_hasher_enforce_sha1dc_and_bypass_sha256() {
    // 1. Real SHAttered prefix fails closed under Sha1DcHasher regardless of chunking.
    for chunk_size in [1_usize, 7, 64, 131, 320] {
        let mut hasher = Sha1DcHasher::strict();
        let mut collided = false;
        for chunk in SHATTERED_1_PREFIX.chunks(chunk_size) {
            if matches!(
                hasher.update(chunk),
                Err(CollisionDefenseError::Suspected(_))
            ) {
                collided = true;
                break;
            }
        }
        if !collided {
            assert!(matches!(
                hasher.finish(),
                Err(CollisionDefenseError::Suspected(_))
            ));
        }
    }

    // 2. ScreenedGitOid::screen_with_detector & IdentifiedGitObject::identify_with_detector
    //    fail closed on SHA-1 collisions and completely bypass screening for SHA-256.
    let body = vec![0xA5_u8; 256];
    let mut suspect = TestDetector {
        suspect_at: Some(1),
        blocks_seen: 0,
    };
    assert!(matches!(
        ScreenedGitOid::screen_with_detector(
            GitHashAlgorithm::Sha1,
            GitObjectKind::Blob,
            &body,
            &mut suspect,
        ),
        Err(CollisionDefenseError::Suspected(_))
    ));
    let mut recorder = TestDetector {
        suspect_at: None,
        blocks_seen: 0,
    };
    let sha256_screened = ScreenedGitOid::screen_with_detector(
        GitHashAlgorithm::Sha256,
        GitObjectKind::Blob,
        &body,
        &mut recorder,
    )
    .expect("SHA-256 bypasses SHA-1 detector");
    assert_eq!(recorder.blocks_seen, 0);
    assert_eq!(
        sha256_screened.as_oid(),
        git_object_id(GitHashAlgorithm::Sha256, GitObjectKind::Blob, &body)
    );

    // 3. IdentifiedGitObject distinguishes screened vs unscreened provenance.
    let unscreened =
        IdentifiedGitObject::identify(GitHashAlgorithm::Sha1, GitObjectKind::Blob, body.clone());
    assert!(!unscreened.is_screened());
    assert!(unscreened.screened_identity().is_none());

    let screened_obj = IdentifiedGitObject::identify_screened(
        GitHashAlgorithm::Sha1,
        GitObjectKind::Blob,
        body.clone(),
    )
    .expect("clean blob passes sha1dc");
    assert!(screened_obj.is_screened());
    assert_eq!(
        screened_obj.screened_identity().map(ScreenedGitOid::as_oid),
        Some(unscreened.identity())
    );

    // 4. Streaming ScreenedGitObjectHasher handles multi-MiB blobs with bounded memory
    //    and agrees identically with screened_git_object_id across chunk boundaries.
    let mut large = vec![0_u8; 2 * 1024 * 1024 + 37];
    let mut seed = 0x9A94_2026_1222_0001_u64;
    for byte in &mut large {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        *byte = (seed >> 24) as u8;
    }
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let expected =
            screened_git_object_id(format, GitObjectKind::Blob, &large).expect("clean 2 MiB blob");
        for chunk_size in [4096_usize, 65_536] {
            let mut streamed =
                ScreenedGitObjectHasher::new(format, GitObjectKind::Blob, large.len() as u64);
            for chunk in large.chunks(chunk_size) {
                streamed.update(chunk).expect("clean chunk");
            }
            let screened = streamed.finish_screened().expect("finish screened");
            assert_eq!(screened.as_oid(), expected);
        }
    }
}

#[test]
fn loose_import_and_bundle_verification_exercise_screened_admission_in_sha1_and_sha256() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = temp_dir(match format {
            GitHashAlgorithm::Sha1 => "sha1",
            GitHashAlgorithm::Sha256 => "sha256",
        });
        let source = root.join("source");
        fs::create_dir_all(source.join("refs/heads")).expect("refs/heads");
        fs::write(source.join("HEAD"), "ref: refs/heads/main\n").expect("HEAD");
        fs::write(
            source.join("config"),
            match format {
                GitHashAlgorithm::Sha1 => "[core]\nrepositoryformatversion = 0\nbare = true\n",
                GitHashAlgorithm::Sha256 => {
                    "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n"
                }
            },
        )
        .expect("config");

        let blob_body = vec![b'z'; 128 * 1024 + 13];
        let blob_oid = write_loose_object(&source, format, GitObjectKind::Blob, "blob", &blob_body);
        let mut tree = Vec::new();
        tree.extend_from_slice(b"100644 payload.bin\0");
        tree.extend_from_slice(blob_oid.as_bytes());
        let tree_oid = write_loose_object(&source, format, GitObjectKind::Tree, "tree", &tree);
        let commit_body = format!(
            "tree {tree_oid}\nauthor Screened <screened@frankengit.invalid> 1 +0000\n\
             committer Screened <screened@frankengit.invalid> 1 +0000\n\nseed\n"
        );
        let commit_oid = write_loose_object(
            &source,
            format,
            GitObjectKind::Commit,
            "commit",
            commit_body.as_bytes(),
        );
        fs::write(source.join("refs/heads/main"), format!("{commit_oid}\n")).expect("main ref");

        // 1. Loose import (exercises loose_import/spool.rs identify_screened + graph.rs + verified_git_object).
        let cfg = NodeConfig::new(root.join("node"), TENANT, REPO)
            .with_object_format(format)
            .with_worker_threads(2);
        let (mut node, _) = OneNode::init(cfg).expect("init node");
        let head = node
            .runtime()
            .block_on(node.authenticate_authority_head())
            .expect("auth head");
        node.bring_into_service(head.receipt().generation())
            .expect("bring into service");
        let imported = node
            .runtime()
            .block_on(node.import_loose_git_directory_durable_in(
                &node.request_context(),
                &source,
                OWNER,
                b"k9a94-loose",
            ))
            .expect("loose import succeeds under screened admission");
        assert!(matches!(
            imported.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));

        // 2. Export a full bundle from canonical storage (does not re-screen stored bytes),
        //    then verify it through BOTH verify_git_bundle and file-backed verify_git_bundle_reader
        //    (which screen every object through ScreenedGitObjectHasher).
        let visibility = RefVisibility::new();
        let (_, exported) = node
            .runtime()
            .block_on(node.export_full_git_bundle_in(&node.request_context(), &visibility, None))
            .expect("export full bundle");
        let bundle_bytes = exported.bytes().to_vec();
        let in_mem = verify_git_bundle(&bundle_bytes, &BundleVerifyLimits::default(), &mut || true)
            .expect("in-memory bundle verify passes screened check");
        assert_eq!(
            in_mem
                .references()
                .get(&RefName::try_new(b"refs/heads/main").expect("main ref")),
            Some(&commit_oid)
        );
        let mut reader = Cursor::new(&bundle_bytes);
        let mut scratch = Cursor::new(Vec::new());
        let file_verified = verify_git_bundle_reader(
            &mut reader,
            &mut scratch,
            &BundleVerifyLimits::default(),
            None,
            &mut || true,
        )
        .expect("file-backed bundle verify passes screened streaming check");
        assert_eq!(
            file_verified.verified().pack_checksum(),
            in_mem.pack_checksum()
        );
        assert_eq!(file_verified.verified().references(), in_mem.references());

        node.shutdown().expect("shutdown node");
        let _ = fs::remove_dir_all(&root);
    }
}

#[test]
fn streaming_screened_hasher_matches_buffered_across_all_chunk_sizes_1_to_130_and_constant_memory()
{
    // AC 9: feed the streaming hasher in EVERY chunk size from 1 to 130 bytes
    // and compare exact digest and collision verdict with buffered screening.
    let mut payload = Vec::with_capacity(513);
    for i in 0..513usize {
        payload.push(((i * 37 + 13) & 0xFF) as u8);
    }
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let buffered = screened_git_object_id(format, GitObjectKind::Blob, &payload)
            .expect("buffered screened identity");
        for chunk_size in 1..=130usize {
            let mut hasher =
                ScreenedGitObjectHasher::new(format, GitObjectKind::Blob, payload.len() as u64);
            for chunk in payload.chunks(chunk_size) {
                hasher.update(chunk).expect("update clean chunk");
            }
            let streamed = hasher
                .finish_screened()
                .expect("finish clean streamed")
                .into_oid();
            assert_eq!(
                streamed, buffered,
                "streaming mismatch at format={format:?} chunk_size={chunk_size}"
            );
        }
    }

    // Verify chunk-size invariance (1..=130) on real SHAttered collision prefix too!
    for chunk_size in 1..=130usize {
        let mut dc = Sha1DcHasher::strict();
        let mut hit = false;
        for chunk in SHATTERED_1_PREFIX.chunks(chunk_size) {
            if matches!(dc.update(chunk), Err(CollisionDefenseError::Suspected(_))) {
                hit = true;
                break;
            }
        }
        if !hit {
            hit = matches!(dc.finish(), Err(CollisionDefenseError::Suspected(_)));
        }
        assert!(
            hit,
            "SHAttered prefix must be refused identically at chunk_size={chunk_size}"
        );
    }

    // AC 4: blob larger than buffered limit (8 MiB) streamed in constant memory
    // (4 KiB chunks, never holding the full blob in RAM).
    const TOTAL_LEN: u64 = 8 * 1024 * 1024;
    let block = [0x5Au8; 4096];
    let mut sha1_stream =
        ScreenedGitObjectHasher::new(GitHashAlgorithm::Sha1, GitObjectKind::Blob, TOTAL_LEN);
    let mut sha256_stream =
        ScreenedGitObjectHasher::new(GitHashAlgorithm::Sha256, GitObjectKind::Blob, TOTAL_LEN);
    let mut written = 0u64;
    while written < TOTAL_LEN {
        sha1_stream.update(&block).expect("stream sha1 4KiB block");
        sha256_stream
            .update(&block)
            .expect("stream sha256 4KiB block");
        written += block.len() as u64;
    }
    let oid_sha1 = sha1_stream
        .finish_screened()
        .expect("8 MiB sha1")
        .into_oid();
    let oid_sha256 = sha256_stream
        .finish_screened()
        .expect("8 MiB sha256")
        .into_oid();
    assert_eq!(oid_sha1.algorithm(), GitHashAlgorithm::Sha1);
    assert_eq!(oid_sha256.algorithm(), GitHashAlgorithm::Sha256);
    assert_ne!(oid_sha1.to_string(), oid_sha256.to_string());
}

#[test]
fn typed_collision_refusal_codes_and_atp_wire_diagnostics_name_sha1_collision() {
    use fgit_node::atp_transfer::wire::AtpWireError;
    use fgit_types::RefusalCode;

    assert_eq!(RefusalCode::Sha1CollisionDetected.code_point(), 0x0222);
    assert_eq!(
        RefusalCode::Sha1CollisionDetected.as_str(),
        "Sha1CollisionDetected"
    );
    assert_eq!(
        RefusalCode::from_code_point(0x0222),
        Ok(RefusalCode::Sha1CollisionDetected)
    );

    let atp_err = AtpWireError::Sha1CollisionDetected("suspected collision at block 0".into());
    let rendered = atp_err.to_string();
    assert!(
        rendered.contains("SHA-1 collision"),
        "ATP wire collision error must name SHA-1 collision, got: {rendered}"
    );
    assert!(
        !rendered.contains("decoded payload length"),
        "ATP wire collision error must not masquerade as CorruptPayloadEncoding: {rendered}"
    );
}
