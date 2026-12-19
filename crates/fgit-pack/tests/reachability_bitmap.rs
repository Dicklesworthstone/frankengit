#![forbid(unsafe_code)]
//! Comprehensive isomorphism, partial/shallow filter, hidden-ref non-disclosure,
//! corruption-fallback, and atomic persistence tests for `A1` (`frankengit-yjtl`):
//! pure-Rust Roaring-Bitmap Commit-Graph Reachability Index & FST ref/path table.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use fgit_crypto::sha256_digest;
use fgit_git_object::ObjectType;
use fgit_pack::{
    ClosureFallbackReason, ClosureFilter, ClosureMode, ClosureQuery, MAX_BITMAP_MEMORY_BYTES,
    MemoryObjectGraph, ObjectFormat, ObjectId, ReachabilityBitmapIndexV2,
    ReachabilityBitmapLimits, ReachabilityGraphNode, ReachabilityIndexRefusal,
    bfs_reference_closure, compute_upload_pack_closure, compute_upload_pack_closure_from_file,
    sorted_oids_sha256_hex,
};
use fgit_types::native::{GitOidSha1, GitOidSha256};

fn make_oid(format: ObjectFormat, tag: &str) -> ObjectId {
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

struct DiamondFixture {
    graph: MemoryObjectGraph,
    commits: Vec<ObjectId>,
    branch_tip: ObjectId,
    merge_tip: ObjectId,
    hidden_tip: ObjectId,
    hidden_only_blob: ObjectId,
    ref_keys: Vec<(Vec<u8>, ObjectId)>,
}

/// Constructs a multi-branch + diamond-merge + hidden-ref object graph with varied
/// blob sizes (for `--filter=blob:none`, `--filter=blob:limit=N`, and `--depth N`).
fn build_diamond_fixture(format: ObjectFormat, chain_len: usize) -> DiamondFixture {
    let mut graph = MemoryObjectGraph::new(format);
    let mut commits = Vec::with_capacity(chain_len);
    let mut ref_keys = Vec::new();

    let mut prev_commit: Option<ObjectId> = None;
    for i in 0..chain_len {
        let small_blob = make_oid(format, &format!("blob-small-{i}"));
        let large_blob = make_oid(format, &format!("blob-large-{i}"));
        let tree = make_oid(format, &format!("tree-{i}"));
        let commit = make_oid(format, &format!("commit-{i}"));

        graph.insert(ReachabilityGraphNode {
            oid: small_blob,
            kind: ObjectType::Blob,
            size_bytes: 128,
            children: Vec::new(),
            commit_parents: Vec::new(),
        });
        graph.insert(ReachabilityGraphNode {
            oid: large_blob,
            kind: ObjectType::Blob,
            size_bytes: 65_536,
            children: Vec::new(),
            commit_parents: Vec::new(),
        });
        graph.insert(ReachabilityGraphNode {
            oid: tree,
            kind: ObjectType::Tree,
            size_bytes: 256,
            children: vec![small_blob, large_blob],
            commit_parents: Vec::new(),
        });
        let mut children = vec![tree];
        let mut parents = Vec::new();
        if let Some(p) = prev_commit {
            children.push(p);
            parents.push(p);
        }
        graph.insert(ReachabilityGraphNode {
            oid: commit,
            kind: ObjectType::Commit,
            size_bytes: 300,
            children,
            commit_parents: parents,
        });
        ref_keys.push((format!("src/module_{i:04}/lib.rs").into_bytes(), small_blob));
        commits.push(commit);
        prev_commit = Some(commit);
    }

    // Side feature branch off mid-chain
    let mid = commits[chain_len / 2];
    let feat_blob = make_oid(format, "blob-feature-secret-free");
    let feat_tree = make_oid(format, "tree-feature");
    let branch_tip = make_oid(format, "commit-feature-tip");
    graph.insert(ReachabilityGraphNode {
        oid: feat_blob,
        kind: ObjectType::Blob,
        size_bytes: 512,
        children: Vec::new(),
        commit_parents: Vec::new(),
    });
    graph.insert(ReachabilityGraphNode {
        oid: feat_tree,
        kind: ObjectType::Tree,
        size_bytes: 128,
        children: vec![feat_blob],
        commit_parents: Vec::new(),
    });
    graph.insert(ReachabilityGraphNode {
        oid: branch_tip,
        kind: ObjectType::Commit,
        size_bytes: 320,
        children: vec![feat_tree, mid],
        commit_parents: vec![mid],
    });

    // Diamond merge joining main tip and feature tip
    let main_tip = *commits.last().expect("non-empty chain");
    let merge_tree = make_oid(format, "tree-merge");
    let merge_tip = make_oid(format, "commit-merge-tip");
    graph.insert(ReachabilityGraphNode {
        oid: merge_tree,
        kind: ObjectType::Tree,
        size_bytes: 200,
        children: vec![feat_blob],
        commit_parents: Vec::new(),
    });
    graph.insert(ReachabilityGraphNode {
        oid: merge_tip,
        kind: ObjectType::Commit,
        size_bytes: 380,
        children: vec![merge_tree, main_tip, branch_tip],
        commit_parents: vec![main_tip, branch_tip],
    });

    // Hidden ref branch carrying a confidential blob unreachable from visible refs!
    let hidden_only_blob = make_oid(format, "blob-hidden-confidential");
    let hidden_tree = make_oid(format, "tree-hidden");
    let hidden_tip = make_oid(format, "commit-hidden-tip");
    graph.insert(ReachabilityGraphNode {
        oid: hidden_only_blob,
        kind: ObjectType::Blob,
        size_bytes: 999,
        children: Vec::new(),
        commit_parents: Vec::new(),
    });
    graph.insert(ReachabilityGraphNode {
        oid: hidden_tree,
        kind: ObjectType::Tree,
        size_bytes: 100,
        children: vec![hidden_only_blob],
        commit_parents: Vec::new(),
    });
    graph.insert(ReachabilityGraphNode {
        oid: hidden_tip,
        kind: ObjectType::Commit,
        size_bytes: 300,
        children: vec![hidden_tree, mid],
        commit_parents: vec![mid],
    });

    ref_keys.push((b"refs/heads/main".to_vec(), merge_tip));
    ref_keys.push((b"refs/heads/feature".to_vec(), branch_tip));

    DiamondFixture {
        graph,
        commits,
        branch_tip,
        merge_tip,
        hidden_tip,
        hidden_only_blob,
        ref_keys,
    }
}

#[test]
fn roaring_closure_isomorphic_to_bfs_across_sha1_and_sha256_with_filters_and_frontier() {
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let fx = build_diamond_fixture(format, 48);
        let auth_digest = sha256_digest(b"authority-head-gen-7");
        let limits = ReachabilityBitmapLimits {
            landmark_stride: 4, // exercises BOTH precomputed bitmaps AND unbitmapped frontier walks!
            ..ReachabilityBitmapLimits::default()
        };
        let index = ReachabilityBitmapIndexV2::build(
            &fx.graph,
            7,
            auth_digest,
            &[fx.merge_tip, fx.branch_tip],
            &[fx.hidden_tip],
            &fx.ref_keys,
            limits,
        )
        .expect("build reachability bitmap index");

        // Hidden objects MUST NEVER enter the shared bitmap object table!
        assert_eq!(index.dense_for_oid(&fx.hidden_tip), None);
        assert_eq!(index.dense_for_oid(&fx.hidden_only_blob), None);
        assert!(index.path_fst().get(b"refs/heads/main").is_some());
        assert!(index.path_fst().prefix_scan(b"src/module_", 100).len() == 48);

        let scenarios: [(&[ObjectId], &[ObjectId], ClosureFilter); 6] = [
            (&[fx.merge_tip], &[], ClosureFilter::None),
            (&[fx.merge_tip], &[fx.commits[20]], ClosureFilter::None),
            (
                &[fx.merge_tip],
                &[fx.commits[40], fx.branch_tip],
                ClosureFilter::None,
            ),
            (
                &[fx.merge_tip],
                &[fx.commits[10]],
                ClosureFilter::BlobNone,
            ),
            (
                &[fx.merge_tip],
                &[fx.commits[10]],
                ClosureFilter::BlobLimit(1024),
            ),
            (
                &[fx.merge_tip],
                &[],
                ClosureFilter::ShallowDepth(3),
            ),
        ];

        for (wants, haves, filter) in scenarios {
            let query = ClosureQuery {
                wants,
                haves,
                hidden_tips: &[fx.hidden_tip],
                current_authority_generation: 7,
                current_authority_head_digest: auth_digest,
                filter,
                closure_bitmap_enabled: true,
                max_bitmap_memory_bytes: MAX_BITMAP_MEMORY_BYTES,
            };
            let res = compute_upload_pack_closure(&fx.graph, Some(&index), &query);
            let bfs = bfs_reference_closure(&fx.graph, wants, haves, filter);

            // Exact mathematical OID-set isomorphism + SHA-256 golden checksum match!
            assert_eq!(res.oids, bfs, "OID mismatch for {format:?} {filter:?}");
            assert_eq!(
                res.sorted_oid_sha256_hex(),
                sorted_oids_sha256_hex(&bfs),
                "golden digest mismatch for {format:?} {filter:?}"
            );
            // Hidden-ref non-disclosure invariant
            assert!(!res.oids.contains(&fx.hidden_tip));
            assert!(!res.oids.contains(&fx.hidden_only_blob));

            if filter.requires_bfs_bypass() {
                assert_eq!(
                    res.telemetry.closure_mode,
                    ClosureMode::BfsFallback(ClosureFallbackReason::ShallowOrFilterBypass)
                );
                assert!(res.telemetry.filter_bypass);
            } else {
                assert_eq!(res.telemetry.closure_mode, ClosureMode::RoaringAccelerated);
                assert!(!res.telemetry.filter_bypass);
            }
            let ndjson = res.telemetry.to_ndjson_line();
            assert!(ndjson.contains("\"type\":\"upload_pack_closure\""));
            assert!(ndjson.contains(&format!("\"closure_oids\":{}", bfs.len())));
        }
    }
}

#[test]
fn stale_corrupt_cross_hash_disabled_hidden_and_over_budget_fall_back_to_bfs() {
    let fx_sha1 = build_diamond_fixture(ObjectFormat::Sha1, 20);
    let fx_sha256 = build_diamond_fixture(ObjectFormat::Sha256, 12);
    let auth_digest = sha256_digest(b"head-v9");

    let index_sha1 = ReachabilityBitmapIndexV2::build(
        &fx_sha1.graph,
        9,
        auth_digest,
        &[fx_sha1.merge_tip],
        &[fx_sha1.hidden_tip],
        &fx_sha1.ref_keys,
        ReachabilityBitmapLimits::default(),
    )
    .expect("build sha1 index");

    let expected_bfs: BTreeSet<ObjectId> = bfs_reference_closure(
        &fx_sha1.graph,
        &[fx_sha1.merge_tip],
        &[fx_sha1.commits[5]],
        ClosureFilter::None,
    );

    // 1. One-flag rollback (`closure_bitmap_enabled = false`)
    let q_disabled = ClosureQuery {
        wants: &[fx_sha1.merge_tip],
        haves: &[fx_sha1.commits[5]],
        hidden_tips: &[fx_sha1.hidden_tip],
        current_authority_generation: 9,
        current_authority_head_digest: auth_digest,
        filter: ClosureFilter::None,
        closure_bitmap_enabled: false,
        max_bitmap_memory_bytes: MAX_BITMAP_MEMORY_BYTES,
    };
    let r_disabled = compute_upload_pack_closure(&fx_sha1.graph, Some(&index_sha1), &q_disabled);
    assert_eq!(
        r_disabled.telemetry.closure_mode,
        ClosureMode::BfsFallback(ClosureFallbackReason::DisabledByConfig)
    );
    assert_eq!(r_disabled.oids, expected_bfs);

    // 2. Stale authority generation
    let q_stale = ClosureQuery {
        current_authority_generation: 10,
        closure_bitmap_enabled: true,
        ..q_disabled
    };
    let r_stale = compute_upload_pack_closure(&fx_sha1.graph, Some(&index_sha1), &q_stale);
    assert_eq!(
        r_stale.telemetry.closure_mode,
        ClosureMode::BfsFallback(ClosureFallbackReason::StaleAuthorityGeneration)
    );
    assert_eq!(r_stale.oids, expected_bfs);

    // 3. Cross-hash mismatch (SHA-1 index supplied for SHA-256 repository)
    let q_xhash = ClosureQuery {
        wants: &[fx_sha256.merge_tip],
        haves: &[],
        hidden_tips: &[fx_sha256.hidden_tip],
        current_authority_generation: 9,
        current_authority_head_digest: auth_digest,
        filter: ClosureFilter::None,
        closure_bitmap_enabled: true,
        max_bitmap_memory_bytes: MAX_BITMAP_MEMORY_BYTES,
    };
    let r_xhash = compute_upload_pack_closure(&fx_sha256.graph, Some(&index_sha1), &q_xhash);
    assert_eq!(
        r_xhash.telemetry.closure_mode,
        ClosureMode::BfsFallback(ClosureFallbackReason::HashDomainMismatch)
    );
    assert_eq!(
        r_xhash.oids,
        bfs_reference_closure(&fx_sha256.graph, &[fx_sha256.merge_tip], &[], ClosureFilter::None)
    );

    // 4. Tight memory budget forces BFS fallback
    let q_mem = ClosureQuery {
        max_bitmap_memory_bytes: 16,
        closure_bitmap_enabled: true,
        ..q_disabled
    };
    let r_mem = compute_upload_pack_closure(&fx_sha1.graph, Some(&index_sha1), &q_mem);
    assert_eq!(
        r_mem.telemetry.closure_mode,
        ClosureMode::BfsFallback(ClosureFallbackReason::MemoryBudgetExceeded)
    );
    assert_eq!(r_mem.oids, expected_bfs);

    // 5. Hidden-ref query triggers HiddenRefBoundaryGuard fallback
    let q_hidden = ClosureQuery {
        wants: &[fx_sha1.hidden_tip],
        haves: &[],
        hidden_tips: &[fx_sha1.hidden_tip],
        closure_bitmap_enabled: true,
        ..q_disabled
    };
    let r_hidden = compute_upload_pack_closure(&fx_sha1.graph, Some(&index_sha1), &q_hidden);
    assert_eq!(
        r_hidden.telemetry.closure_mode,
        ClosureMode::BfsFallback(ClosureFallbackReason::HiddenRefBoundaryGuard)
    );

    // 6. Atomic on-disk write + read_and_verify + 1-byte tamper corrupt fallback!
    let tmp_dir: PathBuf = std::env::temp_dir().join(format!(
        "fgit-pack-reachability-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).expect("mkdir tmp");
    let rbm_path = tmp_dir.join("reachability.rbm");

    let written = index_sha1
        .write_atomic(&rbm_path, MAX_BITMAP_MEMORY_BYTES)
        .expect("atomic write");
    assert!(written > 64);
    let entries: Vec<_> = fs::read_dir(&tmp_dir)
        .expect("readdir")
        .map(|e| e.expect("entry").file_name())
        .collect();
    assert_eq!(entries.len(), 1, "no leftover temp file after atomic rename");

    let q_live = ClosureQuery {
        closure_bitmap_enabled: true,
        ..q_disabled
    };
    let r_loaded = compute_upload_pack_closure_from_file(&fx_sha1.graph, &rbm_path, &q_live);
    assert_eq!(r_loaded.telemetry.closure_mode, ClosureMode::RoaringAccelerated);
    assert_eq!(r_loaded.oids, expected_bfs);

    // Flip 1 byte in persisted file -> MUST refuse decode and fall back cleanly to BFS!
    let mut raw = fs::read(&rbm_path).expect("read rbm");
    raw[20] ^= 0xFF;
    fs::write(&rbm_path, &raw).expect("write tampered");
    assert_eq!(
        ReachabilityBitmapIndexV2::read_and_verify(&rbm_path, MAX_BITMAP_MEMORY_BYTES),
        Err(ReachabilityIndexRefusal::ChecksumMismatch)
    );
    let r_corrupt = compute_upload_pack_closure_from_file(&fx_sha1.graph, &rbm_path, &q_live);
    assert_eq!(
        r_corrupt.telemetry.closure_mode,
        ClosureMode::BfsFallback(ClosureFallbackReason::ChecksumOrDecodeCorrupt)
    );
    assert_eq!(r_corrupt.oids, expected_bfs);

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn build_refuses_preallocation_commit_and_memory_ceilings() {
    let fx = build_diamond_fixture(ObjectFormat::Sha256, 30);
    let auth_digest = sha256_digest(b"budget-test");

    let too_few_commits = ReachabilityBitmapLimits {
        max_commit_select_count: 2,
        landmark_stride: 1,
        ..ReachabilityBitmapLimits::default()
    };
    assert!(matches!(
        ReachabilityBitmapIndexV2::build(
            &fx.graph,
            1,
            auth_digest,
            &[fx.merge_tip],
            &[],
            &fx.ref_keys,
            too_few_commits,
        ),
        Err(ReachabilityIndexRefusal::BudgetExceeded {
            field: "max_commit_select_count",
            ..
        })
    ));

    let tiny_mem = ReachabilityBitmapLimits {
        max_memory_bytes: 32,
        ..ReachabilityBitmapLimits::default()
    };
    assert!(matches!(
        ReachabilityBitmapIndexV2::build(
            &fx.graph,
            1,
            auth_digest,
            &[fx.merge_tip],
            &[],
            &fx.ref_keys,
            tiny_mem,
        ),
        Err(ReachabilityIndexRefusal::BudgetExceeded {
            field: "max_memory_bytes",
            ..
        })
    ));
}
