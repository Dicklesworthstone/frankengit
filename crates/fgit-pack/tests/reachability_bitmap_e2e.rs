#![forbid(unsafe_code)]

//! Companion E2E & Differential Isomorphism Campaign for `A1` (`frankengit-1okr`):
//! - 10,000-commit / 30,000+ object multi-branch, octopus-merge, tag-rich,
//!   unbitmapped-frontier, and hidden-ref corpus across BOTH `SHA-1` and `SHA-256`
//!   with 60 distinct `(wants, haves, filter)` combinations verified bit-for-bit
//!   against canonical `bfs_reference_closure`.
//! - Real Git wire-valid pack export (`roaring-{fmt}.pack` vs `bfs-{fmt}.pack`)
//!   for external pinned `git-2.54.0` `index-pack --strict`, `fsck --full --strict`,
//!   and `rev-list --objects` verification.
//! - Adversarial controls: hidden-ref non-disclosure + authorized twin, 1-byte
//!   persisted bitmap corruption fallback, stale generation fallback, tight memory
//!   budget refusal + BFS fallback, and mid-build atomic staging containment.
//! - Interleaved A/A baseline (`closure_bitmap_enabled=false`) and A/B candidate
//!   (`closure_bitmap_enabled=true`) closure-latency benchmark emitting raw samples
//!   and exact integer p50/p95/p99 tails (`AGENTS.md` §7).

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Instant;

use fgit_crypto::{git_object_id, sha256_digest};
use fgit_git_object::ObjectType;
use fgit_pack::{
    CanonicalObjectSource, CanonicalPackObject, ClosureFallbackReason, ClosureFilter, ClosureMode,
    ClosureQuery, MAX_BITMAP_MEMORY_BYTES, MemoryObjectGraph, ObjectFormat, ObjectId, PackLimits,
    PackPlanner, PackWriteError, PackWriteProfile, PackWriter, ReachabilityBitmapIndexV2,
    ReachabilityBitmapLimits, ReachabilityGraphNode, ReachabilityIndexRefusal,
    bfs_reference_closure, compute_upload_pack_closure, compute_upload_pack_closure_from_file,
    sorted_oids_sha256_hex,
};
use fgit_types::native::{GitOidSha1, GitOidSha256};

fn synthetic_oid(format: ObjectFormat, tag: &str) -> ObjectId {
    let d = sha256_digest(tag.as_bytes());
    match format {
        ObjectFormat::Sha1 => {
            let mut b = [0u8; 20];
            b.copy_from_slice(&d[..20]);
            GitOidSha1::from_bytes(b).into()
        }
        ObjectFormat::Sha256 => GitOidSha256::from_bytes(d).into(),
    }
}

struct LargeCorpus {
    graph: MemoryObjectGraph,
    trunk: Vec<ObjectId>,
    branch_a: Vec<ObjectId>,
    branch_b: Vec<ObjectId>,
    branch_c: Vec<ObjectId>,
    octopus_merge: ObjectId,
    unbitmapped_tip: ObjectId,
    annotated_tag: ObjectId,
    hidden_tip: ObjectId,
    hidden_secret_blob: ObjectId,
    ref_keys: Vec<(Vec<u8>, ObjectId)>,
}

/// Builds a deterministic 10,000-commit / 30,000+ object multi-branch, merge-heavy,
/// 3-parent octopus-merge, annotated-tag, unbitmapped-recent-tip, and hidden-ref DAG.
fn build_large_corpus(format: ObjectFormat, trunk_len: usize) -> LargeCorpus {
    let mut graph = MemoryObjectGraph::new(format);
    let mut trunk = Vec::with_capacity(trunk_len);
    let mut ref_keys = Vec::new();

    let mut prev: Option<ObjectId> = None;
    for i in 0..trunk_len {
        let blob = synthetic_oid(format, &format!("trunk-blob-{i}"));
        let tree = synthetic_oid(format, &format!("trunk-tree-{i}"));
        let commit = synthetic_oid(format, &format!("trunk-commit-{i}"));

        graph.insert(ReachabilityGraphNode {
            oid: blob,
            kind: ObjectType::Blob,
            size_bytes: if i % 7 == 0 { 8192 } else { 256 },
            children: Vec::new(),
            commit_parents: Vec::new(),
        });
        graph.insert(ReachabilityGraphNode {
            oid: tree,
            kind: ObjectType::Tree,
            size_bytes: 128,
            children: vec![blob],
            commit_parents: Vec::new(),
        });
        let mut children = vec![tree];
        let mut parents = Vec::new();
        if let Some(p) = prev {
            children.push(p);
            parents.push(p);
        }
        graph.insert(ReachabilityGraphNode {
            oid: commit,
            kind: ObjectType::Commit,
            size_bytes: 280,
            children,
            commit_parents: parents,
        });
        if i % 50 == 0 {
            ref_keys.push((format!("src/mod_{i:05}/lib.rs").into_bytes(), blob));
        }
        trunk.push(commit);
        prev = Some(commit);
    }

    let mut make_branch = |prefix: &str, fork_idx: usize, len: usize| -> Vec<ObjectId> {
        let mut out = Vec::with_capacity(len);
        let mut parent = trunk[fork_idx];
        for i in 0..len {
            let blob = synthetic_oid(format, &format!("{prefix}-blob-{i}"));
            let tree = synthetic_oid(format, &format!("{prefix}-tree-{i}"));
            let commit = synthetic_oid(format, &format!("{prefix}-commit-{i}"));
            graph.insert(ReachabilityGraphNode {
                oid: blob,
                kind: ObjectType::Blob,
                size_bytes: 512,
                children: Vec::new(),
                commit_parents: Vec::new(),
            });
            graph.insert(ReachabilityGraphNode {
                oid: tree,
                kind: ObjectType::Tree,
                size_bytes: 128,
                children: vec![blob],
                commit_parents: Vec::new(),
            });
            graph.insert(ReachabilityGraphNode {
                oid: commit,
                kind: ObjectType::Commit,
                size_bytes: 300,
                children: vec![tree, parent],
                commit_parents: vec![parent],
            });
            out.push(commit);
            parent = commit;
        }
        out
    };

    let branch_a = make_branch("branch-a", trunk_len / 4, 200);
    let branch_b = make_branch("branch-b", trunk_len / 2, 200);
    let branch_c = make_branch("branch-c", (trunk_len * 3) / 4, 200);

    // 3-parent octopus merge joining trunk tip, branch_a, branch_b, branch_c (4 parents!).
    let main_tip = *trunk.last().expect("trunk non-empty");
    let a_tip = *branch_a.last().expect("branch_a non-empty");
    let b_tip = *branch_b.last().expect("branch_b non-empty");
    let c_tip = *branch_c.last().expect("branch_c non-empty");
    let octo_tree = synthetic_oid(format, "octopus-tree");
    let octopus_merge = synthetic_oid(format, "octopus-merge-commit");
    graph.insert(ReachabilityGraphNode {
        oid: octo_tree,
        kind: ObjectType::Tree,
        size_bytes: 256,
        children: Vec::new(),
        commit_parents: Vec::new(),
    });
    graph.insert(ReachabilityGraphNode {
        oid: octopus_merge,
        kind: ObjectType::Commit,
        size_bytes: 420,
        children: vec![octo_tree, main_tip, a_tip, b_tip, c_tip],
        commit_parents: vec![main_tip, a_tip, b_tip, c_tip],
    });

    // Recent unbitmapped commit stacked ABOVE the bitmapped octopus_merge!
    let recent_blob = synthetic_oid(format, "recent-unbitmapped-blob");
    let recent_tree = synthetic_oid(format, "recent-unbitmapped-tree");
    let unbitmapped_tip = synthetic_oid(format, "recent-unbitmapped-tip");
    graph.insert(ReachabilityGraphNode {
        oid: recent_blob,
        kind: ObjectType::Blob,
        size_bytes: 333,
        children: Vec::new(),
        commit_parents: Vec::new(),
    });
    graph.insert(ReachabilityGraphNode {
        oid: recent_tree,
        kind: ObjectType::Tree,
        size_bytes: 128,
        children: vec![recent_blob],
        commit_parents: Vec::new(),
    });
    graph.insert(ReachabilityGraphNode {
        oid: unbitmapped_tip,
        kind: ObjectType::Commit,
        size_bytes: 310,
        children: vec![recent_tree, octopus_merge],
        commit_parents: vec![octopus_merge],
    });

    // Annotated release tag pointing at octopus_merge
    let annotated_tag = synthetic_oid(format, "tag-v1.0.0");
    graph.insert(ReachabilityGraphNode {
        oid: annotated_tag,
        kind: ObjectType::Tag,
        size_bytes: 192,
        children: vec![octopus_merge],
        commit_parents: Vec::new(),
    });

    // Confidential hidden ref sharing ancestor trunk[trunk_len / 2]
    let hidden_secret_blob = synthetic_oid(format, "hidden-secret-blob");
    let hidden_tree = synthetic_oid(format, "hidden-secret-tree");
    let hidden_tip = synthetic_oid(format, "hidden-secret-tip");
    graph.insert(ReachabilityGraphNode {
        oid: hidden_secret_blob,
        kind: ObjectType::Blob,
        size_bytes: 1024,
        children: Vec::new(),
        commit_parents: Vec::new(),
    });
    graph.insert(ReachabilityGraphNode {
        oid: hidden_tree,
        kind: ObjectType::Tree,
        size_bytes: 128,
        children: vec![hidden_secret_blob],
        commit_parents: Vec::new(),
    });
    graph.insert(ReachabilityGraphNode {
        oid: hidden_tip,
        kind: ObjectType::Commit,
        size_bytes: 300,
        children: vec![hidden_tree, trunk[trunk_len / 2]],
        commit_parents: vec![trunk[trunk_len / 2]],
    });

    ref_keys.push((b"refs/heads/main".to_vec(), octopus_merge));
    ref_keys.push((b"refs/heads/branch-a".to_vec(), a_tip));
    ref_keys.push((b"refs/heads/branch-b".to_vec(), b_tip));
    ref_keys.push((b"refs/heads/branch-c".to_vec(), c_tip));
    ref_keys.push((b"refs/tags/v1.0.0".to_vec(), annotated_tag));

    LargeCorpus {
        graph,
        trunk,
        branch_a,
        branch_b,
        branch_c,
        octopus_merge,
        unbitmapped_tip,
        annotated_tag,
        hidden_tip,
        hidden_secret_blob,
        ref_keys,
    }
}

struct MapSource {
    objects: BTreeMap<ObjectId, CanonicalPackObject>,
}

impl CanonicalObjectSource for MapSource {
    fn load(&self, id: &ObjectId) -> Result<CanonicalPackObject, PackWriteError> {
        Ok(self
            .objects
            .get(id)
            .expect("selected object in wire-valid fixture")
            .clone())
    }
}

fn build_wire_valid_pack_fixture(
    format: ObjectFormat,
) -> (
    MemoryObjectGraph,
    MapSource,
    ObjectId,
    ObjectId,
    ObjectId,
    ObjectId,
) {
    let mut graph = MemoryObjectGraph::new(format);
    let mut objects = BTreeMap::new();

    let mut add_obj = |kind: ObjectType,
                       payload: Vec<u8>,
                       children: Vec<ObjectId>,
                       commit_parents: Vec<ObjectId>,
                       rev: u64|
     -> ObjectId {
        let oid = git_object_id(format, kind, &payload);
        graph.insert(ReachabilityGraphNode {
            oid,
            kind,
            size_bytes: payload.len() as u64,
            children,
            commit_parents,
        });
        objects.insert(
            oid,
            CanonicalPackObject::new(oid, kind, payload, Vec::new(), rev, rev),
        );
        oid
    };

    // 16 trunk commits + 2 feature branches + 3-parent octopus merge + hidden branch.
    let mut trunk_commits = Vec::new();
    let mut prev: Option<ObjectId> = None;
    for i in 0u64..16 {
        let blob_body = format!("pub fn step_{i}() -> u64 {{ {i} }}\n").into_bytes();
        let blob = add_obj(ObjectType::Blob, blob_body, Vec::new(), Vec::new(), i);
        let mut tree_body = b"100644 lib.rs\0".to_vec();
        tree_body.extend_from_slice(blob.as_bytes());
        let tree = add_obj(ObjectType::Tree, tree_body, vec![blob], Vec::new(), i);
        let mut commit_text = format!("tree {tree}\n");
        let mut children = vec![tree];
        let mut parents = Vec::new();
        if let Some(p) = prev {
            commit_text.push_str(&format!("parent {p}\n"));
            children.push(p);
            parents.push(p);
        }
        commit_text.push_str(&format!(
            "author A1 <a1@example.invalid> {} +0000\ncommitter A1 <a1@example.invalid> {} +0000\n\ntrunk commit {i}\n",
            1_700_000_000 + i,
            1_700_000_000 + i,
        ));
        let commit = add_obj(
            ObjectType::Commit,
            commit_text.into_bytes(),
            children,
            parents,
            i,
        );
        trunk_commits.push(commit);
        prev = Some(commit);
    }

    let make_side = |add_obj: &mut dyn FnMut(
        ObjectType,
        Vec<u8>,
        Vec<ObjectId>,
        Vec<ObjectId>,
        u64,
    ) -> ObjectId,
                     name: &str,
                     base: ObjectId,
                     rev: u64|
     -> ObjectId {
        let blob = add_obj(
            ObjectType::Blob,
            format!("// side {name}\n").into_bytes(),
            Vec::new(),
            Vec::new(),
            rev,
        );
        let mut tree_body = format!("100644 {name}.rs\0").into_bytes();
        tree_body.extend_from_slice(blob.as_bytes());
        let tree = add_obj(ObjectType::Tree, tree_body, vec![blob], Vec::new(), rev);
        let commit_text = format!(
            "tree {tree}\nparent {base}\nauthor A1 <a1@example.invalid> {} +0000\ncommitter A1 <a1@example.invalid> {} +0000\n\nside {name}\n",
            1_700_001_000 + rev,
            1_700_001_000 + rev,
        );
        add_obj(
            ObjectType::Commit,
            commit_text.into_bytes(),
            vec![tree, base],
            vec![base],
            rev,
        )
    };

    let side_a = make_side(&mut add_obj, "alpha", trunk_commits[6], 20);
    let side_b = make_side(&mut add_obj, "beta", trunk_commits[10], 21);
    let hidden_tip = make_side(&mut add_obj, "secret_hidden", trunk_commits[8], 22);

    // 3-parent octopus merge joining trunk tip, side_a, and side_b
    let main_tip = *trunk_commits.last().unwrap();
    let merge_blob = add_obj(
        ObjectType::Blob,
        b"pub const MERGED: bool = true;\n".to_vec(),
        Vec::new(),
        Vec::new(),
        30,
    );
    let mut merge_tree_body = b"100644 merged.rs\0".to_vec();
    merge_tree_body.extend_from_slice(merge_blob.as_bytes());
    let merge_tree = add_obj(
        ObjectType::Tree,
        merge_tree_body,
        vec![merge_blob],
        Vec::new(),
        30,
    );
    let merge_commit_text = format!(
        "tree {merge_tree}\nparent {main_tip}\nparent {side_a}\nparent {side_b}\nauthor A1 <a1@example.invalid> 1700002000 +0000\ncommitter A1 <a1@example.invalid> 1700002000 +0000\n\noctopus merge\n"
    );
    let merge_tip = add_obj(
        ObjectType::Commit,
        merge_commit_text.into_bytes(),
        vec![merge_tree, main_tip, side_a, side_b],
        vec![main_tip, side_a, side_b],
        30,
    );

    (
        graph,
        MapSource { objects },
        merge_tip,
        trunk_commits[4],
        hidden_tip,
        side_a,
    )
}

fn append_ndjson_line(out_dir: Option<&Path>, line: &str) {
    if let Some(dir) = out_dir {
        fs::create_dir_all(dir).expect("mkdir out dir");
        let path = dir.join("metrics.ndjson");
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .expect("open metrics.ndjson");
        writeln!(f, "{line}").expect("append metrics.ndjson");
    }
}

fn percentile_sorted(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() - 1) * pct) / 100;
    sorted[idx]
}

#[test]
fn differential_10k_commits_60_patterns_and_git_pack_export_both_formats() {
    let out_dir = std::env::var_os("FGIT_REACHABILITY_E2E_OUT_DIR").map(PathBuf::from);
    if let Some(dir) = &out_dir {
        fs::create_dir_all(dir).expect("mkdir e2e out dir");
    }

    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        // 9,400 trunk + 3*200 branches + octopus + unbitmapped + hidden = 10,003 commits (>30,000 objects!).
        let corpus = build_large_corpus(format, 9_400);
        assert!(corpus.graph.len() >= 30_000);
        let auth_digest = sha256_digest(b"a1-e2e-authority-head-gen-42");

        let limits = ReachabilityBitmapLimits {
            landmark_stride: 64,
            ..ReachabilityBitmapLimits::default()
        };
        let index = ReachabilityBitmapIndexV2::build(
            &corpus.graph,
            42,
            auth_digest,
            &[
                corpus.octopus_merge,
                *corpus.branch_a.last().unwrap(),
                *corpus.branch_b.last().unwrap(),
                *corpus.branch_c.last().unwrap(),
            ],
            &[corpus.hidden_tip],
            &corpus.ref_keys,
            limits,
        )
        .expect("build 10k-commit reachability bitmap index");

        // Hidden-ref non-disclosure: secret objects MUST NOT enter bitmap table.
        assert_eq!(index.dense_for_oid(&corpus.hidden_tip), None);
        assert_eq!(index.dense_for_oid(&corpus.hidden_secret_blob), None);

        // Construct 60 distinct (wants, haves, filter) query patterns!
        let mut patterns: Vec<(Vec<ObjectId>, Vec<ObjectId>, ClosureFilter)> =
            Vec::with_capacity(60);
        // 1..15: cold & incremental fetches across trunk + octopus merge
        patterns.push((vec![corpus.octopus_merge], vec![], ClosureFilter::None));
        patterns.push((vec![corpus.unbitmapped_tip], vec![], ClosureFilter::None));
        patterns.push((vec![corpus.annotated_tag], vec![], ClosureFilter::None));
        patterns.push((
            vec![corpus.unbitmapped_tip],
            vec![corpus.octopus_merge],
            ClosureFilter::None,
        ));
        patterns.push((
            vec![corpus.octopus_merge],
            vec![corpus.octopus_merge],
            ClosureFilter::None,
        )); // no-op fetch
        for step in 0..10 {
            let have_idx = 500 + step * 800;
            patterns.push((
                vec![corpus.octopus_merge],
                vec![corpus.trunk[have_idx]],
                ClosureFilter::None,
            ));
        }
        // 16..35: disjoint branch, multi-want, and multi-have combinations
        for step in 0..20 {
            let w_idx = (step * 430 + 100) % corpus.trunk.len();
            let h_idx = (step * 390 + 50) % corpus.trunk.len();
            let wants = match step % 4 {
                0 => vec![corpus.trunk[w_idx], corpus.branch_a[step * 9]],
                1 => vec![corpus.branch_b[step * 9], corpus.branch_c[step * 9]],
                2 => vec![corpus.unbitmapped_tip, corpus.branch_a[199]],
                _ => vec![corpus.octopus_merge, corpus.trunk[w_idx]],
            };
            let haves = vec![corpus.trunk[h_idx], corpus.branch_b[(step * 7) % 180]];
            patterns.push((wants, haves, ClosureFilter::None));
        }
        // 36..50: 1-commit incremental fetches along trunk & branches
        for step in 0..15 {
            let idx = 1000 + step * 500;
            patterns.push((
                vec![corpus.trunk[idx]],
                vec![corpus.trunk[idx - 1]],
                ClosureFilter::None,
            ));
        }
        // 51..60: partial-clone (`blob:none`, `blob:limit`) and shallow (`--depth`) bypass controls
        for step in 0..4 {
            let idx = 3000 + step * 1500;
            patterns.push((
                vec![corpus.trunk[idx]],
                vec![corpus.trunk[idx - 50]],
                ClosureFilter::BlobNone,
            ));
        }
        for step in 0..3 {
            let idx = 4000 + step * 1000;
            patterns.push((
                vec![corpus.trunk[idx]],
                vec![corpus.trunk[idx - 40]],
                ClosureFilter::BlobLimit(1024),
            ));
        }
        for depth in [1u32, 3, 5] {
            patterns.push((
                vec![corpus.unbitmapped_tip],
                vec![],
                ClosureFilter::ShallowDepth(depth),
            ));
        }
        assert_eq!(patterns.len(), 60);

        let mut roaring_hits = 0usize;
        let mut filter_bypasses = 0usize;
        let mut last_golden_sha = String::new();
        for (pat_idx, (wants, haves, filter)) in patterns.iter().enumerate() {
            let query = ClosureQuery {
                wants,
                haves,
                hidden_tips: &[corpus.hidden_tip],
                current_authority_generation: 42,
                current_authority_head_digest: auth_digest,
                filter: *filter,
                closure_bitmap_enabled: true,
                max_bitmap_memory_bytes: MAX_BITMAP_MEMORY_BYTES,
            };
            let got = compute_upload_pack_closure(&corpus.graph, Some(&index), &query);
            let bfs = bfs_reference_closure(&corpus.graph, wants, haves, *filter);
            assert_eq!(
                got.oids, bfs,
                "OID divergence on {format:?} pattern #{pat_idx}"
            );
            let golden = sorted_oids_sha256_hex(&bfs);
            assert_eq!(got.sorted_oid_sha256_hex(), golden);
            assert!(!got.oids.contains(&corpus.hidden_tip));
            assert!(!got.oids.contains(&corpus.hidden_secret_blob));
            if filter.requires_bfs_bypass() {
                assert_eq!(
                    got.telemetry.closure_mode,
                    ClosureMode::BfsFallback(ClosureFallbackReason::ShallowOrFilterBypass)
                );
                filter_bypasses += 1;
            } else {
                assert_eq!(got.telemetry.closure_mode, ClosureMode::RoaringAccelerated);
                roaring_hits += 1;
            }
            last_golden_sha = golden;
        }
        assert_eq!(roaring_hits, 57);
        assert_eq!(filter_bypasses, 3);

        // Wire-valid Git pack export for external pinned git-2.54.0 fsck & rev-list parity!
        let (wire_graph, wire_source, merge_tip, _base_have, wire_hidden, _side_a) =
            build_wire_valid_pack_fixture(format);
        let wire_auth = sha256_digest(b"wire-pack-head-v1");
        let wire_idx = ReachabilityBitmapIndexV2::build(
            &wire_graph,
            1,
            wire_auth,
            &[merge_tip],
            &[wire_hidden],
            &[(b"refs/heads/main".to_vec(), merge_tip)],
            ReachabilityBitmapLimits {
                landmark_stride: 2,
                ..ReachabilityBitmapLimits::default()
            },
        )
        .expect("build wire-valid bitmap");

        let wire_q_roaring = ClosureQuery {
            wants: &[merge_tip],
            haves: &[],
            hidden_tips: &[wire_hidden],
            current_authority_generation: 1,
            current_authority_head_digest: wire_auth,
            filter: ClosureFilter::None,
            closure_bitmap_enabled: true,
            max_bitmap_memory_bytes: MAX_BITMAP_MEMORY_BYTES,
        };
        let wire_q_bfs = ClosureQuery {
            closure_bitmap_enabled: false,
            ..wire_q_roaring
        };
        let r_roaring = compute_upload_pack_closure(&wire_graph, Some(&wire_idx), &wire_q_roaring);
        let r_bfs = compute_upload_pack_closure(&wire_graph, Some(&wire_idx), &wire_q_bfs);
        assert_eq!(r_roaring.oids, r_bfs.oids);
        assert!(!r_roaring.oids.contains(&wire_hidden));

        let roaring_ids: Vec<ObjectId> = r_roaring.oids.iter().copied().collect();
        let bfs_ids: Vec<ObjectId> = r_bfs.oids.iter().copied().collect();
        let pack_limits = PackLimits::default();
        let plan_roaring =
            PackPlanner::new(format, PackWriteProfile::COMPRESSED_V6, pack_limits.clone())
                .plan_selected(&wire_source, &roaring_ids, &mut || true)
                .expect("plan roaring pack");
        let plan_bfs =
            PackPlanner::new(format, PackWriteProfile::COMPRESSED_V6, pack_limits.clone())
                .plan_selected(&wire_source, &bfs_ids, &mut || true)
                .expect("plan bfs pack");
        let writer = PackWriter::new(pack_limits);
        let (pack_roaring, _) = writer
            .write(&plan_roaring, &mut || true)
            .expect("write roaring pack");
        let (pack_bfs, _) = writer
            .write(&plan_bfs, &mut || true)
            .expect("write bfs pack");
        assert_eq!(
            pack_roaring, pack_bfs,
            "roaring and BFS packs must be byte-identical"
        );

        if let Some(dir) = &out_dir {
            let fmt = format.as_str();
            fs::write(dir.join(format!("roaring-{fmt}.pack")), &pack_roaring)
                .expect("write roaring pack");
            fs::write(dir.join(format!("bfs-{fmt}.pack")), &pack_bfs).expect("write bfs pack");
        }

        append_ndjson_line(
            out_dir.as_deref(),
            &format!(
                "{{\"kind\":\"isomorphism\",\"format\":\"{}\",\"corpus_objects\":{},\"patterns_verified\":60,\"roaring_hits\":{},\"filter_bypasses\":{},\"wire_tip\":\"{}\",\"wire_object_count\":{},\"pack_bytes\":{},\"golden_oid_sha256\":\"{}\"}}",
                format.as_str(),
                corpus.graph.len(),
                roaring_hits,
                filter_bypasses,
                merge_tip,
                r_roaring.oids.len(),
                pack_roaring.len(),
                last_golden_sha,
            ),
        );
    }
}

#[test]
fn adversarial_hidden_ref_corrupt_bitmap_stale_gen_over_budget_and_atomic_cancel() {
    let out_dir = std::env::var_os("FGIT_REACHABILITY_E2E_OUT_DIR").map(PathBuf::from);
    let tmp = std::env::temp_dir().join(format!("fg-a1-e2e-adv-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).expect("mkdir adv tmp");

    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let corpus = build_large_corpus(format, 200);
        let auth = sha256_digest(b"adv-head-v5");
        let idx = ReachabilityBitmapIndexV2::build(
            &corpus.graph,
            5,
            auth,
            &[corpus.octopus_merge],
            &[corpus.hidden_tip],
            &corpus.ref_keys,
            ReachabilityBitmapLimits {
                landmark_stride: 8,
                ..ReachabilityBitmapLimits::default()
            },
        )
        .expect("build adv bitmap");

        let rbm_path = tmp.join(format!("reach-{}.rbm", format.as_str()));
        idx.write_atomic(&rbm_path, MAX_BITMAP_MEMORY_BYTES)
            .expect("atomic publish bitmap");

        let expected = bfs_reference_closure(
            &corpus.graph,
            &[corpus.octopus_merge],
            &[corpus.trunk[50]],
            ClosureFilter::None,
        );

        // 1. Authorized twin succeeds via RoaringAccelerated without hidden OIDs.
        let q_ok = ClosureQuery {
            wants: &[corpus.octopus_merge],
            haves: &[corpus.trunk[50]],
            hidden_tips: &[corpus.hidden_tip],
            current_authority_generation: 5,
            current_authority_head_digest: auth,
            filter: ClosureFilter::None,
            closure_bitmap_enabled: true,
            max_bitmap_memory_bytes: MAX_BITMAP_MEMORY_BYTES,
        };
        let r_ok = compute_upload_pack_closure_from_file(&corpus.graph, &rbm_path, &q_ok);
        assert_eq!(r_ok.telemetry.closure_mode, ClosureMode::RoaringAccelerated);
        assert_eq!(r_ok.oids, expected);
        assert!(!r_ok.oids.contains(&corpus.hidden_tip));
        assert!(!r_ok.oids.contains(&corpus.hidden_secret_blob));

        // 2. Explicit hidden-ref want triggers HiddenRefBoundaryGuard fallback.
        let q_hidden = ClosureQuery {
            wants: &[corpus.hidden_tip],
            haves: &[],
            ..q_ok
        };
        let r_hidden = compute_upload_pack_closure_from_file(&corpus.graph, &rbm_path, &q_hidden);
        assert_eq!(
            r_hidden.telemetry.closure_mode,
            ClosureMode::BfsFallback(ClosureFallbackReason::HiddenRefBoundaryGuard)
        );

        // 3. Stale authority generation -> StaleAuthorityGeneration BFS fallback with identical OIDs.
        let q_stale = ClosureQuery {
            current_authority_generation: 6,
            ..q_ok
        };
        let r_stale = compute_upload_pack_closure_from_file(&corpus.graph, &rbm_path, &q_stale);
        assert_eq!(
            r_stale.telemetry.closure_mode,
            ClosureMode::BfsFallback(ClosureFallbackReason::StaleAuthorityGeneration)
        );
        assert_eq!(r_stale.oids, expected);

        // 4. Narrow memory budget -> build refuses cleanly & runtime falls back to BFS.
        assert!(matches!(
            ReachabilityBitmapIndexV2::build(
                &corpus.graph,
                5,
                auth,
                &[corpus.octopus_merge],
                &[corpus.hidden_tip],
                &corpus.ref_keys,
                ReachabilityBitmapLimits {
                    max_memory_bytes: 32,
                    ..ReachabilityBitmapLimits::default()
                },
            ),
            Err(ReachabilityIndexRefusal::BudgetExceeded { .. })
        ));
        let q_mem = ClosureQuery {
            max_bitmap_memory_bytes: 32,
            ..q_ok
        };
        let r_mem = compute_upload_pack_closure_from_file(&corpus.graph, &rbm_path, &q_mem);
        assert_eq!(
            r_mem.telemetry.closure_mode,
            ClosureMode::BfsFallback(ClosureFallbackReason::MemoryBudgetExceeded)
        );
        assert_eq!(r_mem.oids, expected);

        // 5. Mid-build atomic staging containment: write_atomic failure leaves zero partial files!
        let unpub_path = tmp.join(format!("never-visible-{}.rbm", format.as_str()));
        assert!(matches!(
            idx.write_atomic(&unpub_path, 32),
            Err(ReachabilityIndexRefusal::BudgetExceeded { .. })
        ));
        assert!(
            !unpub_path.exists(),
            "failed staged write must never leave visible file"
        );
        let stray_temps: Vec<_> = fs::read_dir(&tmp)
            .expect("readdir")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
            .collect();
        assert!(stray_temps.is_empty(), "zero stray temp files allowed");

        // 6. Bit-flip corruption on persisted bitmap -> ChecksumOrDecodeCorrupt BFS fallback!
        let mut raw = fs::read(&rbm_path).expect("read rbm");
        let mid = raw.len() / 2;
        raw[mid] ^= 0x5A;
        fs::write(&rbm_path, &raw).expect("write corrupt rbm");
        let r_corrupt = compute_upload_pack_closure_from_file(&corpus.graph, &rbm_path, &q_ok);
        assert_eq!(
            r_corrupt.telemetry.closure_mode,
            ClosureMode::BfsFallback(ClosureFallbackReason::ChecksumOrDecodeCorrupt)
        );
        assert_eq!(r_corrupt.oids, expected);

        append_ndjson_line(
            out_dir.as_deref(),
            &format!(
                "{{\"kind\":\"adversarial\",\"format\":\"{}\",\"hidden_fallback\":true,\"stale_fallback\":true,\"budget_fallback\":true,\"corrupt_fallback\":true,\"atomic_stray_temps\":0}}",
                format.as_str(),
            ),
        );
    }
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn interleaved_aa_and_ab_closure_latency_benchmark_both_formats() {
    let out_dir = std::env::var_os("FGIT_REACHABILITY_E2E_OUT_DIR").map(PathBuf::from);
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        // 4,000-commit / 12,000+ object graph so BFS vs Roaring difference is clean and unmistakable.
        let corpus = build_large_corpus(format, 3_400);
        let auth = sha256_digest(b"bench-head-v1");
        let idx = ReachabilityBitmapIndexV2::build(
            &corpus.graph,
            1,
            auth,
            &[corpus.octopus_merge],
            &[corpus.hidden_tip],
            &corpus.ref_keys,
            ReachabilityBitmapLimits {
                landmark_stride: 32,
                ..ReachabilityBitmapLimits::default()
            },
        )
        .expect("build bench bitmap");

        let q_base = ClosureQuery {
            wants: &[corpus.octopus_merge],
            haves: &[corpus.trunk[1200]],
            hidden_tips: &[corpus.hidden_tip],
            current_authority_generation: 1,
            current_authority_head_digest: auth,
            filter: ClosureFilter::None,
            closure_bitmap_enabled: false,
            max_bitmap_memory_bytes: MAX_BITMAP_MEMORY_BYTES,
        };
        let q_cand = ClosureQuery {
            closure_bitmap_enabled: true,
            ..q_base
        };

        let expected_sha =
            compute_upload_pack_closure(&corpus.graph, Some(&idx), &q_base).sorted_oid_sha256_hex();

        let samples = 7usize;
        let mut a1_us = Vec::with_capacity(samples);
        let mut a2_us = Vec::with_capacity(samples);
        let mut cand_us = Vec::with_capacity(samples);

        for _ in 0..samples {
            let t0 = Instant::now();
            let r_a1 = compute_upload_pack_closure(&corpus.graph, Some(&idx), &q_base);
            a1_us.push(t0.elapsed().as_micros() as u64);
            assert_eq!(r_a1.sorted_oid_sha256_hex(), expected_sha);

            let t1 = Instant::now();
            let r_c = compute_upload_pack_closure(&corpus.graph, Some(&idx), &q_cand);
            cand_us.push(t1.elapsed().as_micros() as u64);
            assert_eq!(r_c.sorted_oid_sha256_hex(), expected_sha);
            assert_eq!(r_c.telemetry.closure_mode, ClosureMode::RoaringAccelerated);

            let t2 = Instant::now();
            let r_a2 = compute_upload_pack_closure(&corpus.graph, Some(&idx), &q_base);
            a2_us.push(t2.elapsed().as_micros() as u64);
            assert_eq!(r_a2.sorted_oid_sha256_hex(), expected_sha);
        }

        a1_us.sort_unstable();
        a2_us.sort_unstable();
        cand_us.sort_unstable();

        let a1_p50 = percentile_sorted(&a1_us, 50);
        let a1_p95 = percentile_sorted(&a1_us, 95);
        let a2_p50 = percentile_sorted(&a2_us, 50);
        let cand_p50 = percentile_sorted(&cand_us, 50);
        let cand_p95 = percentile_sorted(&cand_us, 95);
        let cand_p99 = percentile_sorted(&cand_us, 99);

        assert!(
            cand_p50 < a1_p50,
            "{format:?}: roaring p50 ({cand_p50} us) should beat BFS baseline p50 ({a1_p50} us)"
        );

        append_ndjson_line(
            out_dir.as_deref(),
            &format!(
                "{{\"kind\":\"benchmark\",\"format\":\"{}\",\"samples\":{},\"aa_baseline1_p50_us\":{},\"aa_baseline1_p95_us\":{},\"aa_baseline2_p50_us\":{},\"candidate_p50_us\":{},\"candidate_p95_us\":{},\"candidate_p99_us\":{},\"golden_oid_sha256\":\"{}\"}}",
                format.as_str(),
                samples,
                a1_p50,
                a1_p95,
                a2_p50,
                cand_p50,
                cand_p95,
                cand_p99,
                expected_sha,
            ),
        );
    }
}
