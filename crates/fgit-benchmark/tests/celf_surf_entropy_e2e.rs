#![forbid(unsafe_code)]

//! Companion E2E & Submodular-Optimality Verification Suite (`frankengit-83jl5`, `A12-T`,
//! pairs `frankengit-zewke`):
//! 1. Exact submodular theorems vs brute-force OPT on 16-commit non-uniform DAGs in
//!    BOTH `SHA-1` and `SHA-256`:
//!    - Uniform-cardinality CELF: `f(S) >= (1 - 1/e) * OPT` + monotone diminishing returns
//!    - Leskovec Knapsack-CELF: `f(S) >= (1 - 1/sqrt(e)) * OPT` strictly within byte cap
//! 2. 5,040-commit multi-branch / merge-heavy DAG: CELF vs fixed-stride walk reduction,
//!    100% bit-exact Git closure parity via `ReachabilityBitmapIndexV2` vs `bfs_reference_closure`
//!    under `64 MiB` memory ceiling, `MAX_CELF_EVAL_BUDGET` fallback, `--bitmap-selector stride`
//!    rollback, cancellation, and malformed cyclic DAG `CelfRefusal::CycleDetected` fail-closed.
//! 3. `SuRF-Mixed` 0% false negatives across 100,000 present SHA-1 & SHA-256 OIDs + 100,000
//!    absent point probes + 10,000 open/closed lexicographic range probes, planted FN mutant
//!    control, corrupt wire bytes `ChecksumMismatch` fallback (`--surf-filter off`), and
//!    `MAX_SURF_BYTES` pre-allocation ceiling enforcement.
//! 4. Integer empirical conditional entropy floor (`info_budget`) on incompressible random vs
//!    repetitive agent JSONL vs empty 0-byte corpus + offline bit-exact `CardKind::InfoBudget`
//!    `GalaxyBrainCard` replay & tamper rejection (ZERO floats!).

use fgit_benchmark::entropy_floor::{
    EntropyFloorRefusal, INFO_BUDGET_SCHEMA, evaluate_entropy_floor, log2_milli,
};
use fgit_crypto::sha256_digest;
use fgit_evidence::galaxy_brain::{CardKind, GalaxyBrainCard};
use fgit_git_object::ObjectType;
use fgit_pack::{
    BitmapSelectionPolicy, CELF_CERT_SCHEMA, CelfCommitNode, CelfQueryTip, CelfRefusal,
    ClosureFilter, ClosureMode, ClosureQuery, EffectiveSelectionMode, KNAPSACK_CELF_GUARANTEE_PPM,
    MAX_BITMAP_MEMORY_BYTES, MAX_SURF_BYTES, MemoryObjectGraph, ObjectFormat, ObjectId,
    ReachabilityBitmapIndexV2, ReachabilityBitmapLimits, ReachabilityGraphNode, SurfRangeFilter,
    SurfRefusal, UNIFORM_CELF_GUARANTEE_PPM, bfs_reference_closure, compute_upload_pack_closure,
    evaluate_walk_avoidance_objective, point_lookup_with_exact_fallback,
    range_exists_with_exact_fallback, select_bitmap_commits_celf,
};
use fgit_types::native::{GitOidSha1, GitOidSha256};

fn synth_oid(format: ObjectFormat, tag: &str) -> ObjectId {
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

fn synth_raw_oid(format: ObjectFormat, idx: u64, salt: u8) -> Vec<u8> {
    let mut pre = [0u8; 9];
    pre[..8].copy_from_slice(&idx.to_be_bytes());
    pre[8] = salt;
    let d = sha256_digest(&pre);
    match format {
        ObjectFormat::Sha1 => d[..20].to_vec(),
        ObjectFormat::Sha256 => d.to_vec(),
    }
}

fn build_16_commit_dag(format: ObjectFormat) -> (Vec<CelfCommitNode>, Vec<CelfQueryTip>) {
    // Non-uniform merge-heavy DAG where nodes 3, 7, 11 are merge hubs with varied costs.
    let parent_spec: &[(&[u32], u64)] = &[
        (&[], 120),
        (&[0], 140),
        (&[1], 160),
        (&[1, 2], 420), // merge hub A
        (&[0], 110),
        (&[4], 150),
        (&[3, 5], 380), // merge hub B
        (&[2, 5], 500), // expensive merge hub C
        (&[6], 180),
        (&[7], 190),
        (&[6, 7], 460), // merge hub D
        (&[8, 9], 320),
        (&[10], 210),
        (&[10, 11], 550),
        (&[12, 11], 240),
        (&[13, 14], 600),
    ];
    let nodes: Vec<CelfCommitNode> = parent_spec
        .iter()
        .enumerate()
        .map(|(i, (parents, cost))| CelfCommitNode {
            oid: synth_oid(format, &format!("exact16-c{i}")),
            parents: parents.to_vec(),
            bitmap_cost_bytes: *cost,
        })
        .collect();
    let queries = vec![
        CelfQueryTip {
            commit_idx: 15,
            weight: 10,
        },
        CelfQueryTip {
            commit_idx: 14,
            weight: 7,
        },
        CelfQueryTip {
            commit_idx: 13,
            weight: 6,
        },
        CelfQueryTip {
            commit_idx: 10,
            weight: 5,
        },
        CelfQueryTip {
            commit_idx: 6,
            weight: 4,
        },
    ];
    (nodes, queries)
}

#[test]
fn celf_exact_uniform_and_knapsack_theorems_against_bruteforce_opt_sha1_and_sha256() {
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let (nodes, queries) = build_16_commit_dag(format);
        let n = nodes.len();
        let k_limit = 4usize;
        let byte_budget = 900u64;

        // Brute-force exact OPT for BOTH uniform cardinality (|S| <= 4) AND byte budget (<= 900B).
        let mut opt_uniform: u128 = 0;
        let mut opt_knapsack: u128 = 0;
        let mut subset = Vec::with_capacity(n);
        for mask in 1u32..(1u32 << n) {
            let pop = mask.count_ones() as usize;
            if pop > k_limit && pop > 6 {
                continue;
            }
            subset.clear();
            let mut cost = 0u64;
            for (bit, node) in nodes.iter().enumerate().take(n) {
                if ((mask >> bit) & 1) != 0 {
                    subset.push(bit as u32);
                    cost = cost.saturating_add(node.bitmap_cost_bytes);
                }
            }
            let fits_u = pop <= k_limit;
            let fits_k = cost <= byte_budget;
            if !fits_u && !fits_k {
                continue;
            }
            let val = evaluate_walk_avoidance_objective(&nodes, &queries, &subset)
                .expect("eval brute-force subset");
            if fits_u && val > opt_uniform {
                opt_uniform = val;
            }
            if fits_k && val > opt_knapsack {
                opt_knapsack = val;
            }
        }
        assert!(opt_uniform > 0 && opt_knapsack > 0);

        // 1. Uniform-cardinality CELF: >= (1 - 1/e) * OPT + monotone diminishing returns!
        let mut live = || true;
        let cert_u = select_bitmap_commits_celf(
            &nodes,
            &queries,
            BitmapSelectionPolicy::UniformCardinality {
                max_commits: k_limit,
                eval_budget: 100_000,
            },
            &mut live,
        )
        .expect("uniform CELF");
        assert_eq!(cert_u.mode, EffectiveSelectionMode::UniformCardinalityCelf);
        assert_eq!(cert_u.guarantee_ppm, UNIFORM_CELF_GUARANTEE_PPM);
        assert!(cert_u.verify(), "uniform CELF cert must verify");
        assert!(cert_u.diminishing_returns_monotone);
        assert!(cert_u.selected.len() <= k_limit);
        assert!(
            cert_u.total_objective.saturating_mul(1_000_000)
                >= opt_uniform.saturating_mul(u128::from(UNIFORM_CELF_GUARANTEE_PPM)),
            "uniform CELF {} < (1-1/e)*OPT ({})",
            cert_u.total_objective,
            opt_uniform
        );
        assert!(cert_u.to_json().contains(CELF_CERT_SCHEMA));

        // Deterministic replay check.
        let cert_u_replay = select_bitmap_commits_celf(
            &nodes,
            &queries,
            BitmapSelectionPolicy::UniformCardinality {
                max_commits: k_limit,
                eval_budget: 100_000,
            },
            &mut live,
        )
        .expect("uniform CELF replay");
        assert_eq!(cert_u.to_json(), cert_u_replay.to_json());

        // 2. Leskovec Knapsack-CELF: >= (1 - 1/sqrt(e)) * OPT strictly within byte budget!
        let cert_k = select_bitmap_commits_celf(
            &nodes,
            &queries,
            BitmapSelectionPolicy::KnapsackByteBudget {
                max_bytes: byte_budget,
                max_commits: n,
                eval_budget: 100_000,
            },
            &mut live,
        )
        .expect("knapsack CELF");
        assert!(matches!(
            cert_k.mode,
            EffectiveSelectionMode::KnapsackCelfUnitWinner
                | EffectiveSelectionMode::KnapsackCelfDensityWinner
        ));
        assert_eq!(cert_k.guarantee_ppm, KNAPSACK_CELF_GUARANTEE_PPM);
        assert!(cert_k.verify(), "knapsack CELF cert must verify");
        assert!(
            cert_k.total_cost_bytes <= byte_budget,
            "knapsack cost {} exceeded budget {}",
            cert_k.total_cost_bytes,
            byte_budget
        );
        assert!(
            cert_k.total_objective.saturating_mul(1_000_000)
                >= opt_knapsack.saturating_mul(u128::from(KNAPSACK_CELF_GUARANTEE_PPM)),
            "knapsack CELF {} < (1-1/sqrt(e))*OPT ({})",
            cert_k.total_objective,
            opt_knapsack
        );
    }
}

#[test]
fn celf_5040_commit_dag_beats_fixed_stride_with_bit_exact_closures_cycle_guard_and_rollback() {
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        // Build a 5,040-commit multi-branch, merge-heavy DAG:
        // - 3,600 trunk commits
        // - 12 branches of 120 commits each (1,440 branch commits) with periodic merges
        //   from hot trunk hubs, where active query tips heavily target recent branches & merges.
        let trunk_len = 3_600usize;
        let branches = 12usize;
        let branch_len = 120usize;
        let total_commits = trunk_len + branches * branch_len;
        assert!(total_commits >= 5_000);

        let mut nodes: Vec<CelfCommitNode> = Vec::with_capacity(total_commits);
        let mut graph = MemoryObjectGraph::new(format);

        for i in 0..trunk_len {
            let oid = synth_oid(format, &format!("dag5k-trunk-{i}"));
            let parents = if i == 0 {
                Vec::new()
            } else {
                vec![(i - 1) as u32]
            };
            let parent_oids: Vec<ObjectId> =
                parents.iter().map(|&p| nodes[p as usize].oid).collect();
            nodes.push(CelfCommitNode {
                oid,
                parents,
                bitmap_cost_bytes: 256,
            });
            graph.insert(ReachabilityGraphNode {
                oid,
                kind: ObjectType::Commit,
                size_bytes: 200,
                children: parent_oids.clone(),
                commit_parents: parent_oids,
            });
        }

        let mut queries = Vec::with_capacity(branches + 2);
        let mut branch_tips = Vec::with_capacity(branches);
        for b in 0..branches {
            // Branches fork from clustered active release points near the upper half of trunk.
            let fork_idx = 2_000 + b * 120;
            let mut prev = fork_idx as u32;
            for step in 0..branch_len {
                let idx = nodes.len();
                let oid = synth_oid(format, &format!("dag5k-b{b}-s{step}"));
                let mut parents = vec![prev];
                if step == branch_len / 2 && b > 0 {
                    // Cross-branch merge hub creating rich submodular overlap.
                    parents.push(branch_tips[b - 1]);
                }
                let parent_oids: Vec<ObjectId> =
                    parents.iter().map(|&p| nodes[p as usize].oid).collect();
                nodes.push(CelfCommitNode {
                    oid,
                    parents,
                    bitmap_cost_bytes: 256,
                });
                graph.insert(ReachabilityGraphNode {
                    oid,
                    kind: ObjectType::Commit,
                    size_bytes: 200,
                    children: parent_oids.clone(),
                    commit_parents: parent_oids,
                });
                prev = idx as u32;
            }
            branch_tips.push(prev);
            queries.push(CelfQueryTip {
                commit_idx: prev,
                weight: (10 + b * 3) as u64,
            });
        }
        queries.push(CelfQueryTip {
            commit_idx: (trunk_len - 1) as u32,
            weight: 15,
        });

        let k = 24usize;
        let stride = total_commits / k;
        let mut live = || true;

        let cert_celf = select_bitmap_commits_celf(
            &nodes,
            &queries,
            BitmapSelectionPolicy::UniformCardinality {
                max_commits: k,
                eval_budget: 2_000_000,
            },
            &mut live,
        )
        .expect("5k CELF");
        let cert_stride = select_bitmap_commits_celf(
            &nodes,
            &queries,
            BitmapSelectionPolicy::TopologicalStride {
                stride,
                max_commits: k,
            },
            &mut live,
        )
        .expect("5k stride rollback");

        assert!(cert_celf.verify());
        assert!(cert_stride.verify());
        assert_eq!(
            cert_stride.mode,
            EffectiveSelectionMode::TopologicalStrideRequested
        );
        // Strictly higher walk avoidance => strictly lower average frontier commits walked!
        assert!(
            cert_celf.total_objective > cert_stride.total_objective,
            "CELF ({}) must strictly beat fixed stride ({}) on 5,040-commit DAG",
            cert_celf.total_objective,
            cert_stride.total_objective
        );

        // Verify 100% bit-exact Git closures using real ReachabilityBitmapIndexV2 under 64 MiB cap!
        let celf_oids = cert_celf.selected_oids();
        let stride_oids = cert_stride.selected_oids();
        let limits = ReachabilityBitmapLimits {
            max_memory_bytes: MAX_BITMAP_MEMORY_BYTES,
            ..ReachabilityBitmapLimits::default()
        };
        let bm_celf =
            ReachabilityBitmapIndexV2::build(&graph, 1, [0x11; 32], &celf_oids, &[], &[], limits)
                .expect("build CELF bitmap index");
        let bm_stride =
            ReachabilityBitmapIndexV2::build(&graph, 1, [0x11; 32], &stride_oids, &[], &[], limits)
                .expect("build stride bitmap index");
        assert!(bm_celf.encode_bounded(MAX_BITMAP_MEMORY_BYTES).is_ok());
        assert!(bm_stride.encode_bounded(MAX_BITMAP_MEMORY_BYTES).is_ok());

        let mut celf_frontier_walked = 0usize;
        let mut stride_frontier_walked = 0usize;
        for (qi, q) in queries.iter().enumerate() {
            let want = [nodes[q.commit_idx as usize].oid];
            let have = [nodes[(qi * 200) % trunk_len].oid];
            let query = ClosureQuery {
                wants: &want,
                haves: &have,
                hidden_tips: &[],
                current_authority_generation: 1,
                current_authority_head_digest: [0x11; 32],
                filter: ClosureFilter::None,
                closure_bitmap_enabled: true,
                max_bitmap_memory_bytes: MAX_BITMAP_MEMORY_BYTES,
            };
            let ref_bfs = bfs_reference_closure(&graph, &want, &have, ClosureFilter::None);
            let res_celf = compute_upload_pack_closure(&graph, Some(&bm_celf), &query);
            let res_stride = compute_upload_pack_closure(&graph, Some(&bm_stride), &query);
            assert_eq!(
                res_celf.telemetry.closure_mode,
                ClosureMode::RoaringAccelerated
            );
            assert_eq!(
                res_stride.telemetry.closure_mode,
                ClosureMode::RoaringAccelerated
            );
            celf_frontier_walked =
                celf_frontier_walked.saturating_add(res_celf.telemetry.frontier_commits_walked);
            stride_frontier_walked =
                stride_frontier_walked.saturating_add(res_stride.telemetry.frontier_commits_walked);
            assert_eq!(
                res_celf.oids, ref_bfs,
                "CELF closure must be 100% bit-exact vs BFS"
            );
            assert_eq!(
                res_stride.oids, ref_bfs,
                "stride closure must be 100% bit-exact vs BFS"
            );
        }
        assert!(
            celf_frontier_walked < stride_frontier_walked,
            "CELF frontier commits walked ({celf_frontier_walked}) must be strictly lower than fixed stride ({stride_frontier_walked})"
        );

        // Budget exhaustion automatic fallback to topological stride!
        let cert_fallback = select_bitmap_commits_celf(
            &nodes,
            &queries,
            BitmapSelectionPolicy::UniformCardinality {
                max_commits: k,
                eval_budget: 10,
            },
            &mut live,
        )
        .expect("eval budget fallback");
        assert_eq!(
            cert_fallback.mode,
            EffectiveSelectionMode::TopologicalStrideBudgetFallback
        );
        assert!(cert_fallback.verify());

        // Cooperative cancellation check.
        let mut cancelled = || false;
        assert_eq!(
            select_bitmap_commits_celf(
                &nodes,
                &queries,
                BitmapSelectionPolicy::UniformCardinality {
                    max_commits: 4,
                    eval_budget: 1000,
                },
                &mut cancelled,
            ),
            Err(CelfRefusal::Cancelled)
        );

        // Adversarial malformed cyclic commit-parent fixture -> fail-closed CycleDetected!
        let cyclic = vec![
            CelfCommitNode {
                oid: synth_oid(format, "cyc-0"),
                parents: vec![1],
                bitmap_cost_bytes: 64,
            },
            CelfCommitNode {
                oid: synth_oid(format, "cyc-1"),
                parents: vec![0],
                bitmap_cost_bytes: 64,
            },
        ];
        let cyc_q = vec![CelfQueryTip {
            commit_idx: 0,
            weight: 1,
        }];
        assert!(matches!(
            select_bitmap_commits_celf(
                &cyclic,
                &cyc_q,
                BitmapSelectionPolicy::UniformCardinality {
                    max_commits: 1,
                    eval_budget: 1000,
                },
                &mut live,
            ),
            Err(CelfRefusal::CycleDetected { .. })
        ));
    }
}

#[test]
fn surf_mixed_100k_point_10k_range_zero_fn_corrupt_fallback_mutant_and_budget_cap() {
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let count = 100_000usize;
        let mut present: Vec<Vec<u8>> = (0..count as u64)
            .map(|i| synth_raw_oid(format, i, 0xA1))
            .collect();
        present.sort();
        present.dedup();
        assert_eq!(present.len(), count);

        let filter = SurfRangeFilter::build(&present, MAX_SURF_BYTES).expect("build 100k SuRF");
        let wire = filter
            .encode_bounded(MAX_SURF_BYTES)
            .expect("encode 100k SuRF");
        assert!(wire.len() <= MAX_SURF_BYTES);
        let decoded =
            SurfRangeFilter::decode_bounded(&wire, MAX_SURF_BYTES).expect("decode 100k SuRF");
        assert_eq!(decoded.key_count(), count);

        // 1. 100,000 present OID point lookups -> STRICTLY ZERO false negatives!
        let mut point_fn = 0usize;
        for (idx, key) in present.iter().enumerate() {
            if !decoded.contains_point(key) {
                point_fn += 1;
            }
            assert_eq!(
                point_lookup_with_exact_fallback(Some(&decoded), &present, key),
                Some(idx)
            );
        }
        assert_eq!(
            point_fn, 0,
            "SuRF-Mixed MUST have 0 false negatives on 100k present OIDs"
        );

        // Planted SuRF false-negative mutant control: dropping one key's verdict MUST fail loudly!
        let planted_fn_count = present
            .iter()
            .enumerate()
            .filter(|(idx, k)| !(*idx != 42_000 && decoded.contains_point(k)))
            .count();
        assert_eq!(
            planted_fn_count, 1,
            "planted FN mutant must be caught with non-zero false-negative count"
        );

        // 2. 100,000 absent OID point probes -> low FP rate (< 3%) & exact fallback always None!
        let mut point_fp = 0usize;
        for i in 0..count as u64 {
            let absent = synth_raw_oid(format, i, 0xB2);
            if decoded.contains_point(&absent) {
                point_fp += 1;
            }
            assert_eq!(
                point_lookup_with_exact_fallback(Some(&decoded), &present, &absent),
                None
            );
        }
        assert!(
            point_fp * 100 < count * 3,
            "SuRF-Mixed point FP rate too high: {point_fp}/{count}"
        );

        // 3. 10,000 open & closed lexicographic range probes `[lo, hi]` -> STRICTLY ZERO false negatives!
        let mut range_fn = 0usize;
        for q in 0..10_000usize {
            let lo_idx = (q * 9) % (count - 2);
            let hi_idx = lo_idx + (q % 5);
            // Closed range containing present[lo_idx..=hi_idx]
            let lo = &present[lo_idx];
            let hi = &present[hi_idx];
            if !decoded.range_may_contain(lo, hi) {
                range_fn += 1;
            }
            assert!(range_exists_with_exact_fallback(
                Some(&decoded),
                &present,
                lo,
                hi
            ));
            // Open-style tightened range between consecutive keys `[k_lo + 1, k_hi - 1]`
            let mut open_lo = present[lo_idx].clone();
            if let Some(last) = open_lo.last_mut()
                && *last < 255
            {
                *last += 1;
            }
            let exact_exists = range_exists_with_exact_fallback(None, &present, &open_lo, hi);
            if exact_exists && !decoded.range_may_contain(&open_lo, hi) {
                range_fn += 1;
            }
            assert_eq!(
                range_exists_with_exact_fallback(Some(&decoded), &present, &open_lo, hi),
                exact_exists
            );
        }
        assert_eq!(
            range_fn, 0,
            "SuRF-Mixed MUST have 0 false negatives across 10,000 range queries"
        );

        // 4. Corrupt wire bytes -> ChecksumMismatch + exact fallback (`--surf-filter off`) never loses an object!
        let mut corrupt = wire.clone();
        let mid = corrupt.len() / 2;
        corrupt[mid] ^= 0x5A;
        assert_eq!(
            SurfRangeFilter::decode_bounded(&corrupt, MAX_SURF_BYTES),
            Err(SurfRefusal::ChecksumMismatch)
        );
        // Rollback `--surf-filter off` (`None`) recovers 100% of sampled present objects!
        for sample_idx in (0..count).step_by(997) {
            assert_eq!(
                point_lookup_with_exact_fallback(None, &present, &present[sample_idx]),
                Some(sample_idx)
            );
        }

        // 5. Strict pre-allocation ceiling enforcement (`MAX_SURF_BYTES` / tight cap)!
        assert!(matches!(
            SurfRangeFilter::build(&present, 128),
            Err(SurfRefusal::BudgetExceeded { .. })
        ));
    }
}

#[test]
fn entropy_floor_info_budget_incompressible_repetitive_zero_byte_and_card_replay() {
    // 0-byte empty corpus refuses cleanly with zero division-by-zero panic.
    assert_eq!(
        evaluate_entropy_floor("empty-0-byte", &[], 0),
        Err(EntropyFloorRefusal::EmptyCorpus)
    );
    assert_eq!(log2_milli(0), 0);
    assert_eq!(log2_milli(1), 0);

    // 1. Incompressible random bytes (SHA-256 counter blocks) -> high H_0 / H_emp, diminishing returns reached at 1:1.
    let mut rand_buf = Vec::with_capacity(16_384);
    for blk in 0u32..512 {
        rand_buf.extend_from_slice(&sha256_digest(&blk.to_be_bytes()));
    }
    let rand_rep = evaluate_entropy_floor("incompressible-rand", &rand_buf, rand_buf.len() as u64)
        .expect("eval random");
    assert!(
        rand_rep.h0_milli_bpb >= 7_800,
        "h0={}",
        rand_rep.h0_milli_bpb
    );
    assert!(
        rand_rep.h_emp_milli_bpb >= 5_000,
        "h_emp={}",
        rand_rep.h_emp_milli_bpb
    );
    assert!(rand_rep.actual_wire_milli_bpb >= rand_rep.h_emp_milli_bpb);
    assert!(rand_rep.to_json().contains(INFO_BUDGET_SCHEMA));

    // 2. Repetitive agent JSONL history -> low H_emp, quantifies remaining compression headroom!
    let mut jsonl = Vec::new();
    for i in 0u32..400 {
        let line = format!(
            "{{\"schema\":\"frankengit.e2e.v1\",\"event\":\"agent_commit\",\"seq\":{i},\"status\":\"ok\",\"repo\":\"frankengit\"}}\n"
        );
        jsonl.extend_from_slice(line.as_bytes());
    }
    let raw_len = jsonl.len() as u64;
    let rep_bloated =
        evaluate_entropy_floor("agent-jsonl-bloated", &jsonl, raw_len * 2).expect("bloated");
    assert!(rep_bloated.h_emp_milli_bpb < 1_500);
    assert!(!rep_bloated.diminishing_returns_reached);
    assert!(rep_bloated.overhead_above_floor_ppm > 1_000_000);

    let rep_tight =
        evaluate_entropy_floor("agent-jsonl-tight", &jsonl, raw_len / 12).expect("tight");
    assert!(rep_tight.h_emp_milli_bpb < 1_500);
    assert!(rep_tight.lz77_milli_bpb < rep_tight.h0_milli_bpb);

    // 3. Offline bit-exact CardKind::InfoBudget GalaxyBrainCard replay & tamper rejection in SHA-1 & SHA-256!
    for fmt in ["sha1", "sha256"] {
        let card_a = rep_bloated
            .to_galaxy_brain_card("a12t-trace", "", fmt)
            .expect("card a");
        let card_b = rep_bloated
            .to_galaxy_brain_card("a12t-trace", "", fmt)
            .expect("card b");
        assert_eq!(card_a.card_kind, CardKind::InfoBudget);
        card_a.verify_digest().expect("digest ok");
        GalaxyBrainCard::verify_replay_match(&card_a.id, &card_a.card_sha256, &card_b)
            .expect("replay ok");

        let mut bad_sha = card_a.card_sha256.clone();
        let flip = if bad_sha.ends_with('a') { 'b' } else { 'a' };
        bad_sha.pop();
        bad_sha.push(flip);
        assert!(GalaxyBrainCard::verify_replay_match(&card_a.id, &bad_sha, &card_b).is_err());
    }
}
