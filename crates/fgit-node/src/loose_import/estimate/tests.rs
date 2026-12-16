//! Pure-Rust unit and integration tests for `fg estimate` (`frankengit-epic-zy8q.47`).
//!
//! Constructs all loose, non-delta pack, OFS_DELTA pack, REF_DELTA pack, bare,
//! checkout, gitfile, linked-worktree, shallow, promisor, corrupt, and rewritten
//! large-file repositories directly in pure Rust using `fgit-deflate`, `fgit-pack`,
//! and `fgit-crypto` (zero external `git` invocations in first-party `src/`).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_crypto::{DigestHasher, Sha1Hasher, Sha256Hasher, git_object_id};
use fgit_deflate::{DeflateLimits, DeflateProfile, Deflater};
use fgit_forge::source_search::SearchLimits;
use fgit_git_object::ObjectType;
use fgit_object_fabric::{ObjectEnvelope, ObjectKind, SegmentLimits};
use fgit_pack::{
    DeltaSearch, IndexedDeltaBase, PackLimits, build_pack_index_v2, encode_delta_program,
};
use fgit_types::{
    GitHashAlgorithm, GitOid, HeadGeneration, PrincipalId, RefName, RepositoryId,
    RepositoryIncarnationId, TenantId,
};

use super::super::control::ImportControl;
use super::super::placement;
use super::{
    ESTIMATE_MODEL_VERSION, ESTIMATE_SCHEMA, EstimateRefusal, batch_segment_framing_bytes,
    estimate_local_git_repository, fgob_per_object_envelope_bytes,
};
use crate::{NodeConfig, OneNode};

static NEXT_SCRATCH: AtomicU64 = AtomicU64::new(1);

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(label: &str) -> Self {
        let seq = NEXT_SCRATCH.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "fg-estimate-test-{label}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create scratch dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn compress_zlib(input: &[u8]) -> Vec<u8> {
    let mut deflater = Deflater::new(DeflateLimits::GIT_OBJECT, DeflateProfile::ADAPTIVE).unwrap();
    for chunk in input.chunks(16 * 1024) {
        let _ = deflater.push(chunk).unwrap();
    }
    deflater.finish().unwrap();
    deflater.take_output()
}

fn write_git_config(git_dir: &Path, format: GitHashAlgorithm) {
    fs::create_dir_all(git_dir.join("objects")).unwrap();
    fs::create_dir_all(git_dir.join("refs/heads")).unwrap();
    let cfg = match format {
        GitHashAlgorithm::Sha1 => "[core]\n\trepositoryformatversion = 0\n\tbare = true\n",
        GitHashAlgorithm::Sha256 => {
            "[core]\n\trepositoryformatversion = 1\n\tbare = true\n[extensions]\n\tobjectformat = sha256\n"
        }
    };
    fs::write(git_dir.join("config"), cfg).unwrap();
    fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
}

fn write_loose_object(
    git_dir: &Path,
    format: GitHashAlgorithm,
    kind: ObjectType,
    body: &[u8],
) -> GitOid {
    let oid = git_object_id(format, kind, body);
    let label = match kind {
        ObjectType::Commit => "commit",
        ObjectType::Tree => "tree",
        ObjectType::Blob => "blob",
        ObjectType::Tag => "tag",
    };
    let mut framed = format!("{label} {}\0", body.len()).into_bytes();
    framed.extend_from_slice(body);
    let compressed = compress_zlib(&framed);
    let hex = oid.to_string();
    let dir = git_dir.join("objects").join(&hex[..2]);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(&hex[2..]), compressed).unwrap();
    oid
}

fn make_tree_body(entries: &[(&str, &str, GitOid)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (mode, name, oid) in entries {
        out.extend_from_slice(mode.as_bytes());
        out.push(b' ');
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        out.extend_from_slice(oid.as_bytes());
    }
    out
}

fn make_commit_body(tree: GitOid, parent: Option<GitOid>, msg: &str) -> Vec<u8> {
    let mut out = format!("tree {tree}\n");
    if let Some(p) = parent {
        let _ = std::fmt::Write::write_fmt(&mut out, format_args!("parent {p}\n"));
    }
    out.push_str("author Test <t@example.invalid> 1700000000 +0000\n");
    out.push_str("committer Test <t@example.invalid> 1700000000 +0000\n\n");
    out.push_str(msg);
    out.push('\n');
    out.into_bytes()
}

fn encode_pack_entry_header(kind_code: u8, mut size: u64) -> Vec<u8> {
    let mut out = Vec::new();
    let mut first = (kind_code << 4) | ((size & 0x0f) as u8);
    size >>= 4;
    if size > 0 {
        first |= 0x80;
    }
    out.push(first);
    while size > 0 {
        let mut b = (size & 0x7f) as u8;
        size >>= 7;
        if size > 0 {
            b |= 0x80;
        }
        out.push(b);
    }
    out
}

fn encode_ofs_delta_varint(mut dist: u64) -> Vec<u8> {
    let mut bytes = vec![(dist & 0x7f) as u8];
    dist >>= 7;
    while dist > 0 {
        dist -= 1;
        bytes.push(0x80 | ((dist & 0x7f) as u8));
        dist >>= 7;
    }
    bytes.reverse();
    bytes
}

enum RawPackMember<'a> {
    Whole {
        oid: GitOid,
        kind: ObjectType,
        body: &'a [u8],
    },
    OfsDelta {
        oid: GitOid,
        base_index: usize,
        delta_program: Vec<u8>,
    },
    RefDelta {
        oid: GitOid,
        base_oid: GitOid,
        delta_program: Vec<u8>,
    },
}

fn write_pack_pair(
    git_dir: &Path,
    format: GitHashAlgorithm,
    members: &[RawPackMember<'_>],
) -> (PathBuf, PathBuf) {
    let mut pack = Vec::new();
    pack.extend_from_slice(b"PACK");
    pack.extend_from_slice(&2_u32.to_be_bytes());
    pack.extend_from_slice(&(members.len() as u32).to_be_bytes());

    let mut offsets = Vec::with_capacity(members.len());
    let mut locations = Vec::with_capacity(members.len());

    for member in members {
        let offset = pack.len() as u64;
        offsets.push(offset);
        match member {
            RawPackMember::Whole { oid, kind, body } => {
                let code = match kind {
                    ObjectType::Commit => 1,
                    ObjectType::Tree => 2,
                    ObjectType::Blob => 3,
                    ObjectType::Tag => 4,
                };
                pack.extend_from_slice(&encode_pack_entry_header(code, body.len() as u64));
                pack.extend_from_slice(&compress_zlib(body));
                locations.push((*oid, offset));
            }
            RawPackMember::OfsDelta {
                oid,
                base_index,
                delta_program,
            } => {
                let base_offset = offsets[*base_index];
                let rel = offset - base_offset;
                pack.extend_from_slice(&encode_pack_entry_header(6, delta_program.len() as u64));
                pack.extend_from_slice(&encode_ofs_delta_varint(rel));
                pack.extend_from_slice(&compress_zlib(delta_program));
                locations.push((*oid, offset));
            }
            RawPackMember::RefDelta {
                oid,
                base_oid,
                delta_program,
            } => {
                pack.extend_from_slice(&encode_pack_entry_header(7, delta_program.len() as u64));
                pack.extend_from_slice(base_oid.as_bytes());
                pack.extend_from_slice(&compress_zlib(delta_program));
                locations.push((*oid, offset));
            }
        }
    }

    let trailer: Vec<u8> = match format {
        GitHashAlgorithm::Sha1 => {
            let mut h = Sha1Hasher::new();
            h.update(&pack);
            h.finish().to_vec()
        }
        GitHashAlgorithm::Sha256 => {
            let mut h = Sha256Hasher::new();
            h.update(&pack);
            h.finish().to_vec()
        }
    };
    pack.extend_from_slice(&trailer);

    let limits = PackLimits::default();
    let idx = build_pack_index_v2(&pack, format, &locations, &limits, &mut || true).unwrap();

    let pack_dir = git_dir.join("objects/pack");
    fs::create_dir_all(&pack_dir).unwrap();
    let pack_path = pack_dir.join("pack-test.pack");
    let idx_path = pack_dir.join("pack-test.idx");
    fs::write(&pack_path, &pack).unwrap();
    fs::write(&idx_path, &idx).unwrap();
    (pack_path, idx_path)
}

fn build_delta(base: &[u8], target: &[u8]) -> Vec<u8> {
    let limits = PackLimits::default();
    let idx = IndexedDeltaBase::build(base, &limits, &mut || true)
        .unwrap()
        .expect("indexed base");
    encode_delta_program(
        base,
        target,
        DeltaSearch::IndexedBlocks,
        Some(&idx),
        base.len().max(target.len()).saturating_add(64),
        &mut || true,
    )
    .unwrap()
    .expect("delta program")
}

fn dir_apparent_bytes(path: &Path) -> u64 {
    if !path.exists() {
        return 0;
    }
    if path.is_file() {
        return fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    }
    let mut total = 0_u64;
    for entry in fs::read_dir(path).unwrap() {
        let p = entry.unwrap().path();
        total = total.saturating_add(dir_apparent_bytes(&p));
    }
    total
}

fn actual_storage_components(root: &Path) -> (u64, u64, u64, u64) {
    let mut objects = 0_u64;
    let mut authority_db = 0_u64;
    let mut derived_index = 0_u64;
    let mut other = 0_u64;
    for entry in fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let bytes = dir_apparent_bytes(&path);
        if name == "objects"
            || name == "segments"
            || name == "compacted"
            || name == "manifests"
            || name == "retention"
            || name == "object-publication-v1.lock"
        {
            objects += bytes;
        } else if name.starts_with("authority") || name == ".fsqlite-migration-state" {
            authority_db += bytes;
        } else if name.starts_with("derived-index") {
            derived_index += bytes;
        } else {
            other += bytes;
        }
    }
    (objects, authority_db, derived_index, other)
}

#[test]
fn envelope_bytes_match_real_fabric_encoder_in_sha1_and_sha256() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let expected = fgob_per_object_envelope_bytes(format).unwrap();
        let scratch = ScratchDir::new("env");
        let tenant = TenantId::from_bytes([0x11; 16]);
        let repo = RepositoryId::from_bytes([0x22; 16]);
        let cfg =
            NodeConfig::new(scratch.path().to_path_buf(), tenant, repo).with_object_format(format);
        let (mut node, _) = OneNode::init(cfg).unwrap();
        node.bring_into_service(HeadGeneration::FIRST).unwrap();
        let payload = b"hello fabric envelope measurement".to_vec();
        let oid = git_object_id(format, ObjectType::Blob, &payload);
        let verified = node
            .verified_git_object_within(ObjectType::Blob, payload.clone(), 1024 * 1024)
            .unwrap();
        node.put_verified_git_objects(&[verified], &mut || true)
            .unwrap();
        node.shutdown().unwrap();

        let mut found_len = None;
        let mut stack = vec![scratch.path().join("objects")];
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(dir).unwrap() {
                let p = entry.unwrap().path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.file_name().unwrap().to_string_lossy() == oid.to_string() {
                    found_len = Some(fs::metadata(&p).unwrap().len());
                }
            }
        }
        let actual_file_len = found_len.expect("placed FGOB object file");
        assert_eq!(
            actual_file_len - payload.len() as u64,
            expected,
            "envelope bytes must match real LocalFilesystemFabric output for {format:?}"
        );

        let env = ObjectEnvelope::new(
            crate::object_namespace(repo, RepositoryIncarnationId::from_bytes([0; 16])),
            oid,
            ObjectKind::Blob,
            payload.len() as u64,
            [0; 32],
            crate::OBJECT_CODEC_NAMESPACE.to_vec(),
            [0; 32],
            None,
            &SegmentLimits::default(),
        )
        .unwrap();
        assert_eq!(expected, 8 + env.encode().unwrap().len() as u64);
    }
}

#[test]
fn batch_segment_framing_matches_real_fabric_encoder_in_sha1_and_sha256() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let framing = batch_segment_framing_bytes(format).unwrap();
        let scratch = ScratchDir::new("seg-frame");
        let tenant = TenantId::from_bytes([0x11; 16]);
        let repo = RepositoryId::from_bytes([0x22; 16]);
        let cfg =
            NodeConfig::new(scratch.path().to_path_buf(), tenant, repo).with_object_format(format);
        let (mut node, _) = OneNode::init(cfg).unwrap();
        node.bring_into_service(HeadGeneration::FIRST).unwrap();
        let mut blobs = Vec::new();
        let mut total_payload = 0_u64;
        for idx in 0..70_u32 {
            let payload = format!("batch-segment-framing-sample-{idx:04}").into_bytes();
            total_payload += payload.len() as u64;
            let verified = node
                .verified_git_object_within(ObjectType::Blob, payload, 1024 * 1024)
                .unwrap();
            blobs.push(verified);
        }
        blobs.sort_by_key(|v| v.identity());
        let mut live = || true;
        let control = ImportControl::new(&mut live);
        let mut placements = placement::Placements::new(&node).with_segment_batches(true);
        for verified in blobs {
            let oid = verified.identity();
            let ident = fgit_crypto::IdentifiedGitObject::identify(
                format,
                ObjectType::Blob,
                verified.payload().to_vec(),
            );
            placements.push(oid, ident, &control).unwrap();
        }
        placements.finish(&control).unwrap();
        node.shutdown().unwrap();

        let seg_bytes = dir_apparent_bytes(&scratch.path().join("segments"));
        let expected_seg_bytes =
            total_payload + framing.per_segment_bytes + 70_u64 * framing.per_record_bytes;
        assert_eq!(
            seg_bytes, expected_seg_bytes,
            "batch segment framing must match real LocalFilesystemFabric .seg size to the byte for {format:?}"
        );
    }
}

#[test]
fn size_extraction_matches_loose_non_delta_ofs_delta_and_ref_delta_in_sha1_and_sha256() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        // Build 3 revisions of a multi-KiB file plus an annotated tag.
        let blob1: Vec<u8> = (0..200)
            .flat_map(|i| format!("line-{i:04}: base content payload\n").into_bytes())
            .collect();
        let mut blob2 = blob1.clone();
        blob2.extend_from_slice(b"revision-2: appended delta payload bytes\n");
        let mut blob3 = blob2.clone();
        blob3.extend_from_slice(b"revision-3: chained ref delta payload bytes\n");

        let b1_oid = git_object_id(format, ObjectType::Blob, &blob1);
        let b2_oid = git_object_id(format, ObjectType::Blob, &blob2);
        let b3_oid = git_object_id(format, ObjectType::Blob, &blob3);

        let t1_body = make_tree_body(&[("100644", "data.txt", b1_oid)]);
        let t1_oid = git_object_id(format, ObjectType::Tree, &t1_body);
        let c1_body = make_commit_body(t1_oid, None, "c1");
        let c1_oid = git_object_id(format, ObjectType::Commit, &c1_body);

        let t2_body = make_tree_body(&[("100644", "data.txt", b2_oid)]);
        let t2_oid = git_object_id(format, ObjectType::Tree, &t2_body);
        let c2_body = make_commit_body(t2_oid, Some(c1_oid), "c2");
        let c2_oid = git_object_id(format, ObjectType::Commit, &c2_body);

        let t3_body = make_tree_body(&[("100644", "data.txt", b3_oid)]);
        let t3_oid = git_object_id(format, ObjectType::Tree, &t3_body);
        let c3_body = make_commit_body(t3_oid, Some(c2_oid), "c3");
        let c3_oid = git_object_id(format, ObjectType::Commit, &c3_body);

        let tag_body = format!(
            "object {c3_oid}\ntype commit\ntag v1\ntagger Test <t@example.invalid> 1700000000 +0000\n\nrelease v1\n"
        )
        .into_bytes();
        let tag_oid = git_object_id(format, ObjectType::Tag, &tag_body);

        // 1. Loose repository baseline.
        let loose_dir = ScratchDir::new("loose");
        write_git_config(loose_dir.path(), format);
        for (k, b) in [
            (ObjectType::Blob, blob1.as_slice()),
            (ObjectType::Blob, blob2.as_slice()),
            (ObjectType::Blob, blob3.as_slice()),
            (ObjectType::Tree, t1_body.as_slice()),
            (ObjectType::Tree, t2_body.as_slice()),
            (ObjectType::Tree, t3_body.as_slice()),
            (ObjectType::Commit, c1_body.as_slice()),
            (ObjectType::Commit, c2_body.as_slice()),
            (ObjectType::Commit, c3_body.as_slice()),
            (ObjectType::Tag, tag_body.as_slice()),
        ] {
            write_loose_object(loose_dir.path(), format, k, b);
        }
        fs::write(
            loose_dir.path().join("refs/heads/main"),
            format!("{c3_oid}\n"),
        )
        .unwrap();
        fs::create_dir_all(loose_dir.path().join("refs/tags")).unwrap();
        fs::write(
            loose_dir.path().join("refs/tags/v1"),
            format!("{tag_oid}\n"),
        )
        .unwrap();

        let loose_est = estimate_local_git_repository(loose_dir.path(), &mut || true).unwrap();
        assert_eq!(loose_est.object_format, format);
        assert_eq!(loose_est.objects.count, 10);
        assert_eq!(loose_est.objects.by_kind.commit, 3);
        assert_eq!(loose_est.objects.by_kind.tree, 3);
        assert_eq!(loose_est.objects.by_kind.blob, 3);
        assert_eq!(loose_est.objects.by_kind.tag, 1);
        assert_eq!(loose_est.tip_tree_bytes, blob3.len() as u64);
        assert_eq!(loose_est.packed_bytes, 0);
        assert_eq!(loose_est.a_obj_ppm, None);

        // 2. Non-delta pack.
        let nondelta_dir = ScratchDir::new("nondelta");
        write_git_config(nondelta_dir.path(), format);
        write_pack_pair(
            nondelta_dir.path(),
            format,
            &[
                RawPackMember::Whole {
                    oid: b1_oid,
                    kind: ObjectType::Blob,
                    body: &blob1,
                },
                RawPackMember::Whole {
                    oid: b2_oid,
                    kind: ObjectType::Blob,
                    body: &blob2,
                },
                RawPackMember::Whole {
                    oid: b3_oid,
                    kind: ObjectType::Blob,
                    body: &blob3,
                },
                RawPackMember::Whole {
                    oid: t1_oid,
                    kind: ObjectType::Tree,
                    body: &t1_body,
                },
                RawPackMember::Whole {
                    oid: t2_oid,
                    kind: ObjectType::Tree,
                    body: &t2_body,
                },
                RawPackMember::Whole {
                    oid: t3_oid,
                    kind: ObjectType::Tree,
                    body: &t3_body,
                },
                RawPackMember::Whole {
                    oid: c1_oid,
                    kind: ObjectType::Commit,
                    body: &c1_body,
                },
                RawPackMember::Whole {
                    oid: c2_oid,
                    kind: ObjectType::Commit,
                    body: &c2_body,
                },
                RawPackMember::Whole {
                    oid: c3_oid,
                    kind: ObjectType::Commit,
                    body: &c3_body,
                },
                RawPackMember::Whole {
                    oid: tag_oid,
                    kind: ObjectType::Tag,
                    body: &tag_body,
                },
            ],
        );
        fs::write(
            nondelta_dir.path().join("refs/heads/main"),
            format!("{c3_oid}\n"),
        )
        .unwrap();
        fs::create_dir_all(nondelta_dir.path().join("refs/tags")).unwrap();
        fs::write(
            nondelta_dir.path().join("refs/tags/v1"),
            format!("{tag_oid}\n"),
        )
        .unwrap();
        let nondelta_est =
            estimate_local_git_repository(nondelta_dir.path(), &mut || true).unwrap();
        assert_eq!(nondelta_est.objects, loose_est.objects);
        assert_eq!(nondelta_est.tip_tree_bytes, loose_est.tip_tree_bytes);
        assert!(nondelta_est.packed_bytes > 0);

        // 3. Mixed OFS_DELTA + REF_DELTA pack (blob2 = OFS_DELTA(blob1), blob3 = REF_DELTA(blob2),
        //    commit2 = OFS_DELTA(commit1), commit3 = REF_DELTA(commit2)).
        let delta_dir = ScratchDir::new("deltas");
        write_git_config(delta_dir.path(), format);
        let d_b2 = build_delta(&blob1, &blob2);
        let d_b3 = build_delta(&blob2, &blob3);
        let d_c2 = build_delta(&c1_body, &c2_body);
        let d_c3 = build_delta(&c2_body, &c3_body);
        write_pack_pair(
            delta_dir.path(),
            format,
            &[
                RawPackMember::Whole {
                    oid: b1_oid,
                    kind: ObjectType::Blob,
                    body: &blob1,
                },
                RawPackMember::OfsDelta {
                    oid: b2_oid,
                    base_index: 0,
                    delta_program: d_b2,
                },
                RawPackMember::RefDelta {
                    oid: b3_oid,
                    base_oid: b2_oid,
                    delta_program: d_b3,
                },
                RawPackMember::Whole {
                    oid: t1_oid,
                    kind: ObjectType::Tree,
                    body: &t1_body,
                },
                RawPackMember::Whole {
                    oid: t2_oid,
                    kind: ObjectType::Tree,
                    body: &t2_body,
                },
                RawPackMember::Whole {
                    oid: t3_oid,
                    kind: ObjectType::Tree,
                    body: &t3_body,
                },
                RawPackMember::Whole {
                    oid: c1_oid,
                    kind: ObjectType::Commit,
                    body: &c1_body,
                },
                RawPackMember::OfsDelta {
                    oid: c2_oid,
                    base_index: 6,
                    delta_program: d_c2,
                },
                RawPackMember::RefDelta {
                    oid: c3_oid,
                    base_oid: c2_oid,
                    delta_program: d_c3,
                },
                RawPackMember::Whole {
                    oid: tag_oid,
                    kind: ObjectType::Tag,
                    body: &tag_body,
                },
            ],
        );
        fs::write(
            delta_dir.path().join("refs/heads/main"),
            format!("{c3_oid}\n"),
        )
        .unwrap();
        fs::create_dir_all(delta_dir.path().join("refs/tags")).unwrap();
        fs::write(
            delta_dir.path().join("refs/tags/v1"),
            format!("{tag_oid}\n"),
        )
        .unwrap();

        let delta_est = estimate_local_git_repository(delta_dir.path(), &mut || true).unwrap();
        assert_eq!(delta_est.objects, loose_est.objects);
        assert_eq!(delta_est.tip_tree_bytes, loose_est.tip_tree_bytes);
        assert!(delta_est.packed_bytes > 0);
        assert!(delta_est.a_obj_ppm.is_some());
    }
}

#[test]
fn paired_refusals_cover_every_required_source_failure_mode() {
    let scratch = ScratchDir::new("refusals");
    let fmt = GitHashAlgorithm::Sha1;

    // Construct a clean 2-commit accepted repository twin.
    let good = scratch.path().join("good.git");
    write_git_config(&good, fmt);
    let b1 = write_loose_object(&good, fmt, ObjectType::Blob, b"hello world\n");
    let t1 = write_loose_object(
        &good,
        fmt,
        ObjectType::Tree,
        &make_tree_body(&[("100644", "a.txt", b1)]),
    );
    let c1 = write_loose_object(
        &good,
        fmt,
        ObjectType::Commit,
        &make_commit_body(t1, None, "c1"),
    );
    let b2 = write_loose_object(&good, fmt, ObjectType::Blob, b"second commit\n");
    let t2 = write_loose_object(
        &good,
        fmt,
        ObjectType::Tree,
        &make_tree_body(&[("100644", "b.txt", b2)]),
    );
    let c2 = write_loose_object(
        &good,
        fmt,
        ObjectType::Commit,
        &make_commit_body(t2, Some(c1), "c2"),
    );
    fs::write(good.join("refs/heads/main"), format!("{c2}\n")).unwrap();
    assert!(estimate_local_git_repository(&good, &mut || true).is_ok());

    // 1. Not a repository (paired with `good`).
    let not_repo = scratch.path().join("not_repo");
    fs::create_dir_all(&not_repo).unwrap();
    assert_eq!(
        estimate_local_git_repository(&not_repo, &mut || true)
            .unwrap_err()
            .cause_code(),
        "not_a_repository"
    );

    // 2. Unreadable / missing path (paired with `good`).
    let missing_path = scratch.path().join("does_not_exist");
    assert_eq!(
        estimate_local_git_repository(&missing_path, &mut || true)
            .unwrap_err()
            .cause_code(),
        "unreadable_path"
    );

    // 3. Unsupported object format (paired with clean `sha1` twin).
    let bad_fmt = scratch.path().join("bad_fmt.git");
    write_git_config(&bad_fmt, fmt);
    let _ = write_loose_object(&bad_fmt, fmt, ObjectType::Blob, b"hello world\n");
    let _ = write_loose_object(
        &bad_fmt,
        fmt,
        ObjectType::Tree,
        &make_tree_body(&[("100644", "a.txt", b1)]),
    );
    let _ = write_loose_object(
        &bad_fmt,
        fmt,
        ObjectType::Commit,
        &make_commit_body(t1, None, "c1"),
    );
    fs::write(bad_fmt.join("refs/heads/main"), format!("{c1}\n")).unwrap();
    assert!(estimate_local_git_repository(&bad_fmt, &mut || true).is_ok());
    fs::write(
        bad_fmt.join("config"),
        "[core]\n\trepositoryformatversion = 1\n[extensions]\n\tobjectformat = blake3\n",
    )
    .unwrap();
    let err = estimate_local_git_repository(&bad_fmt, &mut || true).unwrap_err();
    assert_eq!(err.cause_code(), "unsupported_object_format");
    assert!(matches!(
        err,
        EstimateRefusal::UnsupportedObjectFormat { .. }
    ));

    // 4. Corrupt pack & corrupt index (paired with clean packed twin).
    let packed = scratch.path().join("packed.git");
    write_git_config(&packed, fmt);
    let pb = b"packed blob content\n".as_slice();
    let pb_oid = git_object_id(fmt, ObjectType::Blob, pb);
    let pt = make_tree_body(&[("100644", "p.txt", pb_oid)]);
    let pt_oid = git_object_id(fmt, ObjectType::Tree, &pt);
    let pc = make_commit_body(pt_oid, None, "pc");
    let pc_oid = git_object_id(fmt, ObjectType::Commit, &pc);
    let (pack_file, idx_file) = write_pack_pair(
        &packed,
        fmt,
        &[
            RawPackMember::Whole {
                oid: pb_oid,
                kind: ObjectType::Blob,
                body: pb,
            },
            RawPackMember::Whole {
                oid: pt_oid,
                kind: ObjectType::Tree,
                body: &pt,
            },
            RawPackMember::Whole {
                oid: pc_oid,
                kind: ObjectType::Commit,
                body: &pc,
            },
        ],
    );
    fs::write(packed.join("refs/heads/main"), format!("{pc_oid}\n")).unwrap();
    assert!(estimate_local_git_repository(&packed, &mut || true).is_ok());

    let orig_pack = fs::read(&pack_file).unwrap();
    let orig_idx = fs::read(&idx_file).unwrap();

    let mut bad_pack = orig_pack.clone();
    let mid = bad_pack.len() / 2;
    bad_pack[mid] ^= 0xff;
    fs::write(&pack_file, &bad_pack).unwrap();
    assert_eq!(
        estimate_local_git_repository(&packed, &mut || true)
            .unwrap_err()
            .cause_code(),
        "corrupt_pack_or_index"
    );
    fs::write(&pack_file, &orig_pack).unwrap();
    assert!(estimate_local_git_repository(&packed, &mut || true).is_ok());

    let mut bad_idx = orig_idx.clone();
    bad_idx[10] ^= 0xff;
    fs::write(&idx_file, &bad_idx).unwrap();
    assert_eq!(
        estimate_local_git_repository(&packed, &mut || true)
            .unwrap_err()
            .cause_code(),
        "corrupt_pack_or_index"
    );
    fs::write(&idx_file, &orig_idx).unwrap();
    assert!(estimate_local_git_repository(&packed, &mut || true).is_ok());

    // 5. Missing loose object (paired with intact twin).
    let missing_obj = scratch.path().join("missing_obj.git");
    write_git_config(&missing_obj, fmt);
    let _ = write_loose_object(&missing_obj, fmt, ObjectType::Blob, b"hello world\n");
    let _ = write_loose_object(
        &missing_obj,
        fmt,
        ObjectType::Tree,
        &make_tree_body(&[("100644", "a.txt", b1)]),
    );
    let _ = write_loose_object(
        &missing_obj,
        fmt,
        ObjectType::Commit,
        &make_commit_body(t1, None, "c1"),
    );
    fs::write(missing_obj.join("refs/heads/main"), format!("{c1}\n")).unwrap();
    assert!(estimate_local_git_repository(&missing_obj, &mut || true).is_ok());
    let b1_hex = b1.to_string();
    fs::remove_file(
        missing_obj
            .join("objects")
            .join(&b1_hex[..2])
            .join(&b1_hex[2..]),
    )
    .unwrap();
    assert_eq!(
        estimate_local_git_repository(&missing_obj, &mut || true)
            .unwrap_err()
            .cause_code(),
        "missing_object"
    );

    // 6. Shallow repository missing parent history (paired with full twin `good`).
    let shallow = scratch.path().join("shallow.git");
    write_git_config(&shallow, fmt);
    let _ = write_loose_object(&shallow, fmt, ObjectType::Blob, b"second commit\n");
    let _ = write_loose_object(
        &shallow,
        fmt,
        ObjectType::Tree,
        &make_tree_body(&[("100644", "b.txt", b2)]),
    );
    let _ = write_loose_object(
        &shallow,
        fmt,
        ObjectType::Commit,
        &make_commit_body(t2, Some(c1), "c2"),
    );
    fs::write(shallow.join("refs/heads/main"), format!("{c2}\n")).unwrap();
    fs::write(shallow.join("shallow"), format!("{c2}\n")).unwrap();
    let err = estimate_local_git_repository(&shallow, &mut || true).unwrap_err();
    assert_eq!(err.cause_code(), "shallow_source_missing_history");
    assert!(matches!(
        err,
        EstimateRefusal::ShallowSourceMissingHistory { missing } if missing == c1
    ));

    // 7. Promisor repository missing blob (paired with intact twin).
    let promisor = scratch.path().join("promisor.git");
    write_git_config(&promisor, fmt);
    let _ = write_loose_object(
        &promisor,
        fmt,
        ObjectType::Tree,
        &make_tree_body(&[("100644", "a.txt", b1)]),
    );
    let _ = write_loose_object(
        &promisor,
        fmt,
        ObjectType::Commit,
        &make_commit_body(t1, None, "c1"),
    );
    fs::write(promisor.join("refs/heads/main"), format!("{c1}\n")).unwrap();
    fs::create_dir_all(promisor.join("objects/pack")).unwrap();
    fs::write(promisor.join("objects/pack/pack-0000.promisor"), b"").unwrap();
    let err = estimate_local_git_repository(&promisor, &mut || true).unwrap_err();
    assert_eq!(err.cause_code(), "promisor_source_missing_object");
    assert!(matches!(
        err,
        EstimateRefusal::PromisorSourceMissingObject { missing } if missing == b1
    ));
}

#[test]
fn checkout_gitfile_linked_worktree_detached_head_and_cancellation() {
    let scratch = ScratchDir::new("layouts");
    let fmt = GitHashAlgorithm::Sha1;

    // Checkout with `.git` directory.
    let checkout = scratch.path().join("checkout");
    let dot_git = checkout.join(".git");
    write_git_config(&dot_git, fmt);
    let b = write_loose_object(
        &dot_git,
        fmt,
        ObjectType::Blob,
        b"pub fn x() -> u32 { 7 }\n",
    );
    let t = write_loose_object(
        &dot_git,
        fmt,
        ObjectType::Tree,
        &make_tree_body(&[("100644", "lib.rs", b)]),
    );
    let c = write_loose_object(
        &dot_git,
        fmt,
        ObjectType::Commit,
        &make_commit_body(t, None, "init"),
    );
    fs::write(dot_git.join("refs/heads/main"), format!("{c}\n")).unwrap();

    // Linked worktree using `gitdir:` gitfile + `commondir`.
    let wt_admin = dot_git.join("worktrees/feat");
    fs::create_dir_all(&wt_admin).unwrap();
    fs::write(wt_admin.join("commondir"), "../..\n").unwrap();
    fs::write(wt_admin.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    let linked = scratch.path().join("linked_wt");
    fs::create_dir_all(&linked).unwrap();
    fs::write(
        linked.join(".git"),
        format!("gitdir: {}\n", wt_admin.display()),
    )
    .unwrap();

    let est_bare = estimate_local_git_repository(&dot_git, &mut || true).unwrap();
    let est_checkout = estimate_local_git_repository(&checkout, &mut || true).unwrap();
    let est_linked = estimate_local_git_repository(&linked, &mut || true).unwrap();
    assert_eq!(est_bare.objects, est_checkout.objects);
    assert_eq!(est_bare.objects, est_linked.objects);
    assert!(est_bare.import_admission.admitted);

    // Detached HEAD still returns full prediction + HeadNotSymbolic refusal.
    fs::write(wt_admin.join("HEAD"), format!("{c}\n")).unwrap();
    let est_detached = estimate_local_git_repository(&linked, &mut || true).unwrap();
    assert_eq!(est_detached.objects, est_bare.objects);
    assert!(!est_detached.import_admission.admitted);
    assert!(
        est_detached
            .import_admission
            .refusals
            .iter()
            .any(|r| r.cause == "HeadNotSymbolic")
    );

    // Cancellation stops cleanly with `interrupted`.
    assert_eq!(
        estimate_local_git_repository(&dot_git, &mut || false)
            .unwrap_err()
            .cause_code(),
        "interrupted"
    );
}

#[test]
fn over_ref_limit_repository_still_returns_full_estimate_with_command_limit_refusal() {
    let scratch = ScratchDir::new("many_refs");
    let fmt = GitHashAlgorithm::Sha1;
    let repo = scratch.path().join("repo.git");
    write_git_config(&repo, fmt);
    let b = write_loose_object(&repo, fmt, ObjectType::Blob, b"hello\n");
    let t = write_loose_object(
        &repo,
        fmt,
        ObjectType::Tree,
        &make_tree_body(&[("100644", "a.txt", b)]),
    );
    let c = write_loose_object(
        &repo,
        fmt,
        ObjectType::Commit,
        &make_commit_body(t, None, "c1"),
    );
    fs::write(repo.join("refs/heads/main"), format!("{c}\n")).unwrap();

    let mut packed_refs = String::from("# pack-refs with: peeled fully-peeled sorted\n");
    for idx in 0..4_098 {
        let _ = std::fmt::Write::write_fmt(
            &mut packed_refs,
            format_args!("{c} refs/tags/t-{idx:05}\n"),
        );
    }
    fs::write(repo.join("packed-refs"), packed_refs).unwrap();

    let est = estimate_local_git_repository(&repo, &mut || true).unwrap();
    assert!(est.refs > 4_096);
    assert!(!est.import_admission.admitted);
    assert!(
        est.import_admission
            .refusals
            .iter()
            .any(|r| r.cause == "CommandLimitExceeded" && r.limit == 4_096)
    );
}

#[test]
fn json_output_validates_against_frankengit_estimate_v1_schema() {
    let scratch = ScratchDir::new("schema");
    let fmt = GitHashAlgorithm::Sha1;
    let repo = scratch.path().join("schema.git");
    write_git_config(&repo, fmt);
    let b = b"pub fn hi() -> u32 { 42 }\n".as_slice();
    let b_oid = git_object_id(fmt, ObjectType::Blob, b);
    let t = make_tree_body(&[("100644", "hello.rs", b_oid)]);
    let t_oid = git_object_id(fmt, ObjectType::Tree, &t);
    let c = make_commit_body(t_oid, None, "init");
    let c_oid = git_object_id(fmt, ObjectType::Commit, &c);
    write_pack_pair(
        &repo,
        fmt,
        &[
            RawPackMember::Whole {
                oid: b_oid,
                kind: ObjectType::Blob,
                body: b,
            },
            RawPackMember::Whole {
                oid: t_oid,
                kind: ObjectType::Tree,
                body: &t,
            },
            RawPackMember::Whole {
                oid: c_oid,
                kind: ObjectType::Commit,
                body: &c,
            },
        ],
    );
    fs::write(repo.join("refs/heads/main"), format!("{c_oid}\n")).unwrap();

    let est = estimate_local_git_repository(&repo, &mut || true).unwrap();
    let json_text = est.to_json("test-sha-1234");
    assert!(json_text.starts_with('{') && json_text.ends_with('}'));
    for required_key in [
        format!("\"schema\":\"{ESTIMATE_SCHEMA}\""),
        "\"schema_version\":1".to_owned(),
        "\"fg_sha\":\"test-sha-1234\"".to_owned(),
        "\"object_format\":\"sha1\"".to_owned(),
        "\"objects\":{".to_owned(),
        "\"by_kind\":{".to_owned(),
        "\"expanded_bytes\":".to_owned(),
        "\"envelope_bytes\":".to_owned(),
        "\"packed_bytes\":".to_owned(),
        "\"refs\":".to_owned(),
        "\"commits\":".to_owned(),
        "\"tip_tree_bytes\":".to_owned(),
        "\"components\":{".to_owned(),
        "\"authority_db\":".to_owned(),
        "\"derived_index\":".to_owned(),
        "\"other\":".to_owned(),
        "\"totals\":{".to_owned(),
        "\"with_index\":".to_owned(),
        "\"without_index\":".to_owned(),
        "\"a_obj\":".to_owned(),
        "\"a_total_with_index\":".to_owned(),
        "\"a_total_without_index\":".to_owned(),
        "\"import_admission\":{".to_owned(),
        "\"admitted\":true".to_owned(),
        "\"refusals\":[]".to_owned(),
        format!("\"model_version\":\"{ESTIMATE_MODEL_VERSION}\""),
        "\"elapsed_ms\":".to_owned(),
    ] {
        assert!(
            json_text.contains(&required_key),
            "missing required schema fragment {required_key} in {json_text}"
        );
    }
}

#[test]
fn integration_estimate_matches_real_import_and_index_on_rewritten_large_file_repo() {
    let scratch = ScratchDir::new("integration");
    let fmt = GitHashAlgorithm::Sha1;
    let repo = scratch.path().join("rewritten.git");
    write_git_config(&repo, fmt);

    // Generate 50 revisions of a ~140 KiB JSONL file (~7 MiB expanded), packed with OFS_DELTA.
    let mut big = String::new();
    for line in 0..2_200 {
        let _ = std::fmt::Write::write_fmt(
            &mut big,
            format_args!(
                "{{\"id\":\"bead-{line:05}\",\"title\":\"task {line}\",\"status\":\"open\"}}\n"
            ),
        );
    }
    let src_bytes = b"pub fn main() { println!(\"ok\"); }\n".to_vec();
    let src_oid = git_object_id(fmt, ObjectType::Blob, &src_bytes);

    let mut blobs: Vec<(GitOid, Vec<u8>)> = Vec::new();
    let mut trees: Vec<(GitOid, Vec<u8>)> = Vec::new();
    let mut commits: Vec<(GitOid, Vec<u8>)> = Vec::new();
    let mut parent: Option<GitOid> = None;

    for rev in 0..50 {
        let _ = std::fmt::Write::write_fmt(
            &mut big,
            format_args!(
                "{{\"id\":\"bead-rev-{rev:03}\",\"title\":\"update {rev}\",\"status\":\"closed\"}}\n"
            ),
        );
        let b_bytes = big.as_bytes().to_vec();
        let b_oid = git_object_id(fmt, ObjectType::Blob, &b_bytes);
        let t_bytes = make_tree_body(&[
            ("100644", "issues.jsonl", b_oid),
            ("100644", "src.rs", src_oid),
        ]);
        let t_oid = git_object_id(fmt, ObjectType::Tree, &t_bytes);
        let c_bytes = make_commit_body(t_oid, parent, &format!("rev {rev}"));
        let c_oid = git_object_id(fmt, ObjectType::Commit, &c_bytes);
        parent = Some(c_oid);
        blobs.push((b_oid, b_bytes));
        trees.push((t_oid, t_bytes));
        commits.push((c_oid, c_bytes));
    }

    let mut members: Vec<RawPackMember<'_>> = Vec::new();
    members.push(RawPackMember::Whole {
        oid: src_oid,
        kind: ObjectType::Blob,
        body: &src_bytes,
    });
    for (idx, (b_oid, b_bytes)) in blobs.iter().enumerate() {
        if idx == 0 {
            members.push(RawPackMember::Whole {
                oid: *b_oid,
                kind: ObjectType::Blob,
                body: b_bytes,
            });
        } else {
            let delta = build_delta(&blobs[idx - 1].1, b_bytes);
            members.push(RawPackMember::OfsDelta {
                oid: *b_oid,
                base_index: idx,
                delta_program: delta,
            });
        }
    }
    for (t_oid, t_bytes) in &trees {
        members.push(RawPackMember::Whole {
            oid: *t_oid,
            kind: ObjectType::Tree,
            body: t_bytes,
        });
    }
    for (c_oid, c_bytes) in &commits {
        members.push(RawPackMember::Whole {
            oid: *c_oid,
            kind: ObjectType::Commit,
            body: c_bytes,
        });
    }
    write_pack_pair(&repo, fmt, &members);
    let head_commit = commits.last().unwrap().0;
    fs::write(repo.join("refs/heads/main"), format!("{head_commit}\n")).unwrap();

    let est = estimate_local_git_repository(&repo, &mut || true).unwrap();
    assert!(est.import_admission.admitted);

    // Run real `OneNode` import + source index build and compare component by component.
    let storage = scratch.path().join("fg_storage");
    fs::create_dir_all(&storage).unwrap();
    let tenant = TenantId::from_bytes([0x11; 16]);
    let repo_id = RepositoryId::from_bytes([0x22; 16]);
    let principal = PrincipalId::from_bytes([0x33; 16]);
    let (mut node, _) = OneNode::init(
        NodeConfig::new(storage.clone(), tenant, repo_id)
            .with_object_format(fmt)
            .with_persistent_graph_ancestry(true),
    )
    .unwrap();
    node.bring_into_service(HeadGeneration::FIRST).unwrap();
    let req = node.import_request_context(None);
    let _import = node
        .runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &req,
            &repo,
            principal,
            b"estimate-integration-key",
        ))
        .unwrap();
    let idx_req = node.request_context();
    let main_ref = RefName::try_new(b"refs/heads/main").unwrap();
    let _index = node
        .runtime()
        .block_on(node.build_source_index_local_in(
            &idx_req,
            &main_ref,
            None,
            None,
            None,
            SearchLimits::default(),
        ))
        .unwrap();
    node.shutdown().unwrap();

    let (actual_objects, actual_auth, actual_idx, actual_other) =
        actual_storage_components(&storage);
    let actual_without_index = actual_objects + actual_auth + actual_other;
    let actual_with_index = actual_without_index + actual_idx;

    let obj_diff = est.components.objects.abs_diff(actual_objects);
    assert!(
        obj_diff.saturating_mul(200) <= actual_objects,
        "objects mismatch >0.5%: pred={} actual={} diff={}",
        est.components.objects,
        actual_objects,
        obj_diff
    );
    let no_idx_diff = est.totals.without_index.abs_diff(actual_without_index);
    assert!(
        no_idx_diff.saturating_mul(20) <= actual_without_index,
        "without_index mismatch >5%: pred={} actual={} (auth pred={} act={}, other pred={} act={})",
        est.totals.without_index,
        actual_without_index,
        est.components.authority_db,
        actual_auth,
        est.components.other,
        actual_other,
    );
    let with_idx_diff = est.totals.with_index.abs_diff(actual_with_index);
    assert!(
        with_idx_diff.saturating_mul(20) <= actual_with_index,
        "with_index mismatch >5%: pred={} actual={} (idx pred={} act={})",
        est.totals.with_index,
        actual_with_index,
        est.components.derived_index,
        actual_idx,
    );
}
