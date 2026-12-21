#![forbid(unsafe_code)]
//! Exactness, depth-boundedness (`<= 50`), resource-fallback, adversarial-refusal,
//! and dual-hash (SHA-1 & SHA-256) pack roundtrip proofs for Depth-Bounded
//! Chu-Liu/Edmonds Optimal Delta-Base Selection (`frankengit-szl7`).

use std::collections::BTreeMap;

use fgit_crypto::{GitObjectKind, git_object_id, sha256_digest};
use fgit_git_object::ObjectType;
use fgit_pack::{
    ArborescenceClusterPlan, ArborescenceConfig, ArborescenceFallbackReason, ArborescenceRefusal,
    CanonicalObjectSource, CanonicalPackObject, DeltaBaseMode, DeterministicPackEncoder,
    DirectedGraphEdge, MAX_ARBORESCENCE_DELTA_DEPTH, NativeChecksumVerifier, ObjectFormat,
    ObjectId, PackArtifactSink, PackLimits, PackOrderKey, PackPlanner, PackWriteError,
    PackWriteProfile, PackWriter, ScalarResolver, chu_liu_edmonds_arborescence,
    enforce_max_delta_depth, plan_cluster_delta_arborescence, read_verified_pack,
    validate_arborescence_plan,
};

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

fn tie_key_for(seed: u64) -> [u8; 32] {
    let mut out = [0_u8; 32];
    let bytes = seed.to_be_bytes();
    out[..8].copy_from_slice(&bytes);
    out
}

/// Exact exhaustive brute-force minimum spanning arborescence over small graphs
/// (`n <= 7`) to independently certify Chu-Liu/Edmonds (including nested cycles!).
fn brute_force_min_arborescence(
    num_nodes: usize,
    root: usize,
    edges: &[DirectedGraphEdge],
) -> Option<u64> {
    // Group cheapest edge per `(src, dst)` pair.
    let mut best_by_dst: Vec<Vec<(usize, u64)>> = vec![Vec::new(); num_nodes];
    for &e in edges {
        if e.dst == root {
            continue;
        }
        if let Some(existing) = best_by_dst[e.dst].iter_mut().find(|(s, _)| *s == e.src) {
            if e.weight < existing.1 {
                existing.1 = e.weight;
            }
        } else {
            best_by_dst[e.dst].push((e.src, e.weight));
        }
    }
    let non_root: Vec<usize> = (0..num_nodes).filter(|&v| v != root).collect();
    for &v in &non_root {
        if best_by_dst[v].is_empty() {
            return None;
        }
    }
    let mut chosen_parent = vec![root; num_nodes];
    let mut best_total: Option<u64> = None;

    fn dfs(
        pos: usize,
        non_root: &[usize],
        root: usize,
        best_by_dst: &[Vec<(usize, u64)>],
        chosen_parent: &mut [usize],
        acc_weight: u64,
        best_total: &mut Option<u64>,
    ) {
        if let Some(b) = *best_total
            && acc_weight >= b
        {
            return;
        }
        if pos == non_root.len() {
            // Verify zero cycles (every node reaches `root`).
            let n = chosen_parent.len();
            for &v in non_root {
                let mut cur = v;
                let mut steps = 0_usize;
                while cur != root {
                    cur = chosen_parent[cur];
                    steps += 1;
                    if steps > n {
                        return;
                    }
                }
            }
            *best_total = Some(best_total.map_or(acc_weight, |b| b.min(acc_weight)));
            return;
        }
        let v = non_root[pos];
        for &(src, w) in &best_by_dst[v] {
            chosen_parent[v] = src;
            dfs(
                pos + 1,
                non_root,
                root,
                best_by_dst,
                chosen_parent,
                acc_weight + w,
                best_total,
            );
        }
    }

    dfs(
        0,
        &non_root,
        root,
        &best_by_dst,
        &mut chosen_parent,
        0,
        &mut best_total,
    );
    best_total
}

fn verify_spanning_arborescence_valid(
    num_nodes: usize,
    root: usize,
    incoming: &[Option<DirectedGraphEdge>],
) {
    assert_eq!(incoming.len(), num_nodes);
    assert!(incoming[root].is_none());
    for v in 0..num_nodes {
        if v == root {
            continue;
        }
        let mut cur = v;
        let mut steps = 0_usize;
        while cur != root {
            let e = incoming[cur].expect("non-root must have incoming edge");
            assert_eq!(e.dst, cur);
            cur = e.src;
            steps += 1;
            assert!(steps <= num_nodes, "cycle detected at vertex {v}");
        }
    }
}

#[test]
fn chu_liu_edmonds_matches_brute_force_on_cyclic_graphs_and_scales_to_40_nodes() {
    let mut rng = SplitMix64(0x5217_CAFE_BABE_0001);
    let mut always = || true;

    // 1. Exact brute-force equivalence across 60 random directed cyclic graphs (n = 5..=7)
    //    specifically seeded with low-weight directed cycles & nested cycles!
    for trial in 0..60_usize {
        let n = 5 + (trial % 3); // 5, 6, 7 nodes (root = n - 1)
        let root = n - 1;
        let mut edges = Vec::new();
        let mut eid = 0_usize;
        // Root edges (large weights so cycles among interior vertices are strongly attractive!)
        for v in 0..root {
            edges.push(DirectedGraphEdge {
                id: eid,
                src: root,
                dst: v,
                weight: 40 + (rng.next_u64() % 60),
                tie_key: tie_key_for(eid as u64),
            });
            eid += 1;
        }
        // Dense interior directed edges with low weights to provoke multi-level cycle contraction!
        for u in 0..root {
            for v in 0..root {
                if u == v {
                    continue;
                }
                if (rng.next_u64() % 100) < 75 {
                    edges.push(DirectedGraphEdge {
                        id: eid,
                        src: u,
                        dst: v,
                        weight: 1 + (rng.next_u64() % 25),
                        tie_key: tie_key_for((u as u64) * 97 + (v as u64)),
                    });
                    eid += 1;
                }
            }
        }

        let sol = chu_liu_edmonds_arborescence(n, root, &edges, &mut always)
            .expect("Chu-Liu/Edmonds solves connected directed graph");
        verify_spanning_arborescence_valid(n, root, &sol.incoming);
        let brute = brute_force_min_arborescence(n, root, &edges)
            .expect("brute-force finds minimum arborescence");
        assert_eq!(
            sol.total_weight, brute,
            "trial {trial}: Chu-Liu/Edmonds weight {} != brute-force OPT {}",
            sol.total_weight, brute
        );
    }

    // Dense graphs check order invariance. Sparse graphs below admit exhaustive comparison.
    for n in [10_usize, 18, 27, 40] {
        let root = n - 1;
        let mut edges = Vec::new();
        let mut eid = 0_usize;
        for v in 0..root {
            edges.push(DirectedGraphEdge {
                id: eid,
                src: root,
                dst: v,
                weight: 500 + (rng.next_u64() % 500),
                tie_key: tie_key_for(eid as u64),
            });
            eid += 1;
        }
        // Plant explicit nested 2-cycles & 3-cycles plus random cross edges.
        for u in 0..root {
            for _ in 0..6 {
                let v = (rng.next_u64() as usize) % root;
                if u != v {
                    edges.push(DirectedGraphEdge {
                        id: eid,
                        src: u,
                        dst: v,
                        weight: 1 + (rng.next_u64() % 200),
                        tie_key: tie_key_for((u as u64) * 131 + (v as u64)),
                    });
                    eid += 1;
                }
            }
        }
        let sol_a = chu_liu_edmonds_arborescence(n, root, &edges, &mut always).unwrap();
        let mut rev_edges = edges.clone();
        rev_edges.reverse();
        let sol_b = chu_liu_edmonds_arborescence(n, root, &rev_edges, &mut always).unwrap();
        verify_spanning_arborescence_valid(n, root, &sol_a.incoming);
        assert_eq!(
            sol_a, sol_b,
            "Chu-Liu/Edmonds must be 100% invariant to input edge ordering (n={n})"
        );
    }
}

#[test]
fn sparse_graphs_through_forty_nodes_match_exhaustive_optimum() {
    let mut rng = SplitMix64(0x78c9_ae83_3aac_2d10);
    for n in 10_usize..=40 {
        let root = n / 2;
        let mut edges = Vec::new();
        // A spanning chain plus ten shortcuts keeps enumeration below 2^10
        // parent choices while allowing cycles spanning the entire chain.
        for i in 1..n {
            edges.push(DirectedGraphEdge {
                id: edges.len(),
                src: (root + i - 1) % n,
                dst: (root + i) % n,
                weight: 5 + rng.next_u64() % 8,
                tie_key: tie_key_for(i as u64),
            });
        }
        for _ in 0..10 {
            let dst = (root + 1 + rng.next_u64() as usize % (n - 1)) % n;
            let src = (dst + 1 + rng.next_u64() as usize % (n - 1)) % n;
            edges.push(DirectedGraphEdge {
                id: edges.len(),
                src,
                dst,
                weight: rng.next_u64() % 8,
                tie_key: tie_key_for(src as u64),
            });
        }
        let solution = chu_liu_edmonds_arborescence(n, root, &edges, &mut || true).unwrap();
        verify_spanning_arborescence_valid(n, root, &solution.incoming);
        assert_eq!(
            Some(solution.total_weight),
            brute_force_min_arborescence(n, root, &edges)
        );
    }
}

#[test]
fn solver_rejects_unrepresentable_totals_and_misplaced_incoming_edges() {
    let edge = |src, dst, weight| DirectedGraphEdge {
        id: dst,
        src,
        dst,
        weight,
        tie_key: [0; 32],
    };
    let mut edges = [edge(2, 0, u64::MAX - 1), edge(2, 1, 1)];
    let mut sol = chu_liu_edmonds_arborescence(3, 2, &edges, &mut || true).unwrap();
    assert_eq!(sol.total_weight, u64::MAX);
    let weights = [u64::MAX - 1, 1];
    let keys = [[0; 32], [1; 32]];
    let repair = |s: &fgit_pack::ArborescenceSolution| {
        enforce_max_delta_depth(2, s, &weights, &keys, 1, &mut || true)
    };
    assert_eq!(repair(&sol).unwrap().total_weight, u64::MAX);
    assert!(matches!(
        enforce_max_delta_depth(usize::MAX, &sol, &weights, &keys, 1, &mut || true),
        Err(ArborescenceRefusal::InvalidRootNode { .. })
    ));
    sol.incoming[2] = Some(edges[0]);
    assert!(matches!(
        repair(&sol),
        Err(ArborescenceRefusal::InvalidRootNode { .. })
    ));
    sol.incoming[2] = None;
    sol.incoming.swap(0, 1);
    assert_eq!(
        repair(&sol),
        Err(ArborescenceRefusal::MisplacedIncomingEdge {
            node: 0,
            destination: 1
        })
    );
    edges[1].weight = 2;
    assert_eq!(
        chu_liu_edmonds_arborescence(3, 2, &edges, &mut || true),
        Err(ArborescenceRefusal::WeightOverflow)
    );
    // The optimum fits but either promotion needed for depth one overflows.
    let chain = [edge(3, 0, u64::MAX - 2), edge(0, 1, 1), edge(1, 2, 1)];
    let sol = chu_liu_edmonds_arborescence(4, 3, &chain, &mut || true).unwrap();
    let weights = [u64::MAX - 2, 2, 2];
    let keys = [[0; 32]; 3];
    assert_eq!(
        enforce_max_delta_depth(3, &sol, &weights, &keys, 2, &mut || true)
            .unwrap()
            .total_weight,
        u64::MAX
    );
    assert_eq!(
        enforce_max_delta_depth(3, &sol, &weights, &keys, 1, &mut || true),
        Err(ArborescenceRefusal::WeightOverflow)
    );
}

#[test]
fn nested_cycles_expand_the_original_edges_and_cancel_during_contraction() {
    // Each contraction adds one more vertex to the cycle containing vertex 0.
    let root = 512;
    let mut edges = vec![DirectedGraphEdge {
        id: 0,
        src: root,
        dst: 0,
        weight: root as u64,
        tie_key: [0; 32],
    }];
    for i in 1..root {
        edges.push(DirectedGraphEdge {
            id: 2 * i - 1,
            src: i - 1,
            dst: i,
            weight: 0,
            tie_key: [0; 32],
        });
        edges.push(DirectedGraphEdge {
            id: 2 * i,
            src: i,
            dst: 0,
            weight: i as u64,
            tie_key: [0; 32],
        });
    }
    let mut polls = 0;
    let cancelled = chu_liu_edmonds_arborescence(root + 1, root, &edges, &mut || {
        polls += 1;
        polls < 100
    });
    assert_eq!(cancelled, Err(ArborescenceRefusal::Cancelled));
    let solution = chu_liu_edmonds_arborescence(root + 1, root, &edges, &mut || true).unwrap();
    assert_eq!(solution.total_weight, root as u64);
    assert_eq!(solution.incoming[0], Some(edges[0]));
    for i in 1..root {
        assert_eq!(solution.incoming[i], Some(edges[2 * i - 1]));
    }
    assert_eq!(solution.incoming[root], None);
    assert!(matches!(
        chu_liu_edmonds_arborescence(1, 0, &edges[..1], &mut || true),
        Err(ArborescenceRefusal::VertexOutOfRange { .. })
    ));
    assert_eq!(
        chu_liu_edmonds_arborescence(usize::MAX, 0, &edges[1..2], &mut || true),
        Err(ArborescenceRefusal::UnreachableNode { node: 2 })
    );
}

#[test]
fn depth_splitting_caps_adversarial_200_node_chain_at_50_with_minimal_promotions_and_refusals_fail_closed()
 {
    let n = 200_usize;
    let root = n;
    let mut edges = Vec::new();
    let mut root_weights = Vec::with_capacity(n);
    let mut tie_keys = Vec::with_capacity(n);
    let mut eid = 0_usize;

    // Build an adversarial 200-node chain 0 -> 1 -> 2 -> ... -> 199 where
    // every chain edge costs 10 bytes and root cost is 1000 bytes (except node 45
    // has a cheap root cost of 120 bytes so pivot selection should prefer node 45!).
    for v in 0..n {
        let rw = if v == 45 { 120 } else { 1_000 };
        root_weights.push(rw);
        tie_keys.push(tie_key_for(v as u64));
        edges.push(DirectedGraphEdge {
            id: eid,
            src: root,
            dst: v,
            weight: rw,
            tie_key: tie_keys[v],
        });
        eid += 1;
        if v > 0 {
            edges.push(DirectedGraphEdge {
                id: eid,
                src: v - 1,
                dst: v,
                weight: 10,
                tie_key: tie_keys[v - 1],
            });
            eid += 1;
        }
    }

    let mut always = || true;
    let sol = chu_liu_edmonds_arborescence(n + 1, root, &edges, &mut always).unwrap();
    let bounded = enforce_max_delta_depth(
        n,
        &sol,
        &root_weights,
        &tie_keys,
        MAX_ARBORESCENCE_DELTA_DEPTH,
        &mut always,
    )
    .expect("depth splitting succeeds");

    assert!(bounded.max_depth_observed <= MAX_ARBORESCENCE_DELTA_DEPTH);
    assert!(bounded.depths.iter().all(|&d| d <= 50));
    // Cheap pivot node 45 MUST have been promoted instead of a 1000-byte node!
    assert_eq!(bounded.parents[45], None);
    assert!(bounded.nodes_promoted <= 4);

    // Explicit adversarial refusal controls (`frankengit-szl7`):
    // 1. Unknown --delta-base-mode value fails closed.
    assert!(matches!(
        DeltaBaseMode::parse("random-greedy"),
        Err(ArborescenceRefusal::UnknownDeltaBaseMode(_))
    ));
    assert_eq!(
        DeltaBaseMode::parse("linear").unwrap(),
        DeltaBaseMode::Linear
    );
    assert_eq!(
        DeltaBaseMode::parse("arborescence").unwrap(),
        DeltaBaseMode::Arborescence
    );

    // 2. Depth limit > 50 fails closed!
    let ok_parents = vec![None, Some(0)];
    let ok_dlens = vec![None, Some(10)];
    let ok_tlens = vec![100, 100];
    assert_eq!(
        validate_arborescence_plan(&ok_parents, &ok_dlens, &ok_tlens, 51),
        Err(ArborescenceRefusal::DepthLimitExceeded {
            observed: 51,
            limit: 50,
        })
    );
    // Permitted twin at depth limit 50 succeeds:
    assert_eq!(
        validate_arborescence_plan(&ok_parents, &ok_dlens, &ok_tlens, 50).unwrap(),
        vec![0, 1]
    );

    // 3. Cyclic delta chain fails closed!
    let cyclic_parents = vec![Some(1), Some(0)];
    let cyclic_dlens = vec![Some(10), Some(10)];
    assert!(matches!(
        validate_arborescence_plan(&cyclic_parents, &cyclic_dlens, &ok_tlens, 50),
        Err(ArborescenceRefusal::CycleDetected { .. })
    ));

    // 4. Chain exceeding max_delta_depth = 50 fails closed!
    let mut chain52_parents = vec![None];
    let mut chain52_dlens = vec![None];
    let mut chain52_tlens = vec![100];
    for i in 1..=51 {
        chain52_parents.push(Some(i - 1));
        chain52_dlens.push(Some(10));
        chain52_tlens.push(100);
    }
    assert_eq!(
        validate_arborescence_plan(&chain52_parents, &chain52_dlens, &chain52_tlens, 50),
        Err(ArborescenceRefusal::DepthLimitExceeded {
            observed: 51,
            limit: 50,
        })
    );

    // 5. Corrupted candidate delta length (0 or >= target_len) fails closed!
    assert!(matches!(
        validate_arborescence_plan(&[None, Some(0)], &[None, Some(100)], &[100, 100], 50),
        Err(ArborescenceRefusal::CorruptedCandidateLength { node: 1, .. })
    ));
    assert!(matches!(
        validate_arborescence_plan(&[None, Some(0)], &[None, Some(0)], &[100, 100], 50),
        Err(ArborescenceRefusal::CorruptedCandidateLength { node: 1, .. })
    ));
    assert!(matches!(
        validate_arborescence_plan(&[None], &[Some(1)], &[100], 50),
        Err(ArborescenceRefusal::CorruptedCandidateLength { node: 0, .. })
    ));
}

#[derive(Default)]
struct MemorySource {
    objects: BTreeMap<ObjectId, CanonicalPackObject>,
}

impl CanonicalObjectSource for MemorySource {
    fn load(&self, id: &ObjectId) -> Result<CanonicalPackObject, PackWriteError> {
        self.objects
            .get(id)
            .cloned()
            .ok_or(PackWriteError::MissingCanonicalObject(*id))
    }
}

#[derive(Default)]
struct MemorySink {
    promoted: Option<Vec<u8>>,
    aborted: usize,
}

impl PackArtifactSink for MemorySink {
    type Temporary = Vec<u8>;

    fn create_temporary(&mut self) -> Result<Self::Temporary, PackWriteError> {
        Ok(Vec::new())
    }

    fn write_temporary(
        &mut self,
        temporary: &mut Self::Temporary,
        bytes: &[u8],
    ) -> Result<(), PackWriteError> {
        temporary.extend_from_slice(bytes);
        Ok(())
    }

    fn promote_temporary(&mut self, temporary: &mut Self::Temporary) -> Result<(), PackWriteError> {
        self.promoted = Some(std::mem::take(temporary));
        Ok(())
    }

    fn abort_temporary(&mut self, _temporary: Self::Temporary) {
        self.aborted += 1;
    }
}

fn make_blob(
    format: ObjectFormat,
    body: Vec<u8>,
    recency: u64,
    path_hash: u64,
) -> CanonicalPackObject {
    let id = git_object_id(format, GitObjectKind::Blob, &body);
    CanonicalPackObject::new(id, ObjectType::Blob, body, Vec::new(), recency, path_hash)
}

fn order_key_for(obj: &CanonicalPackObject) -> PackOrderKey {
    PackOrderKey {
        id: obj.id(),
        object_type: obj.object_type(),
        recency: obj.recency(),
        path_hash: obj.path_hash(),
    }
}

#[test]
fn cluster_workspace_and_fanout_limits_survive_both_writer_paths() {
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let objects: Vec<_> = (0..6_u8)
            .map(|i| {
                let mut body = vec![b'a'; 8192];
                body[100 + usize::from(i)] = i;
                if i == 1 {
                    body.push(b'b');
                }
                make_blob(format, body, u64::from(6 - i), 0)
            })
            .collect();
        let source = MemorySource {
            objects: objects.iter().map(|o| (o.id(), o.clone())).collect(),
        };
        let keys: Vec<_> = objects.iter().map(order_key_for).collect();
        let ids: Vec<_> = objects.iter().map(CanonicalPackObject::id).collect();
        // A tiny index limit widens the winnowing ring. The sketches alone
        // fit, but the planner must roll back before allocating that ring.
        let wide_ring = plan_cluster_delta_arborescence(
            &objects,
            ArborescenceConfig {
                max_workspace_bytes: 32 * 1024,
                ..Default::default()
            },
            &PackLimits {
                max_index_entries: 1,
                ..Default::default()
            },
            &mut || true,
        )
        .unwrap();
        assert!(
            matches!(wide_ring, ArborescenceClusterPlan::FallbackLinear {
            reason: ArborescenceFallbackReason::MemoryBudgetExceeded,
            workspace_bytes,
        } if workspace_bytes > 32 * 1024)
        );
        for (fanout, budget, barrier) in [
            (0, 1 << 20, false),
            (1, 1 << 20, false),
            (1, 1024, false),
            (1, 1 << 20, true),
        ] {
            let mut profile = PackWriteProfile::ADAPTIVE_ARBORESCENCE_V1;
            if barrier {
                profile.stream_blob_threshold = Some(8192);
            }
            let limits = PackLimits {
                max_delta_fanout: fanout,
                ..PackLimits::default()
            };
            let config = ArborescenceConfig {
                max_delta_depth: 1,
                max_workspace_bytes: budget,
                ..ArborescenceConfig::default()
            };
            let result =
                plan_cluster_delta_arborescence(&objects, config, &limits, &mut || true).unwrap();
            match result {
                ArborescenceClusterPlan::Arborescence { stats, items } => {
                    assert!(budget > 1024 && stats.workspace_bytes <= budget);
                    assert_eq!(stats.delta_entries == 0, fanout == 0);
                    for delta in items.iter().filter_map(|item| item.delta.as_ref()) {
                        // Short emitted deltas must not pin an entire target-sized scan buffer.
                        assert_eq!(delta.program.capacity(), delta.program.len());
                    }
                }
                ArborescenceClusterPlan::FallbackLinear {
                    reason,
                    workspace_bytes,
                } => {
                    assert_eq!(budget, 1024);
                    assert_eq!(reason, ArborescenceFallbackReason::MemoryBudgetExceeded);
                    assert!(workspace_bytes > budget);
                }
            }
            let planner = PackPlanner::new(format, profile, limits.clone())
                .with_delta_base_mode(DeltaBaseMode::Arborescence)
                .with_arborescence_config(config);
            let writer = PackWriter::new(limits.clone());
            let plan = planner.plan_selected(&source, &ids, &mut || true).unwrap();
            if barrier {
                assert_eq!(
                    plan.entries()
                        .iter()
                        .map(|e| e.object().id())
                        .collect::<Vec<_>>(),
                    ids
                );
                assert!(plan.entries()[..3].iter().all(|e| e.delta().is_none()));
                assert_eq!(plan.entries()[3].delta().unwrap().base_index(), Some(2));
            }
            let mut counts = vec![0; objects.len()];
            for delta in plan.entries().iter().filter_map(|e| e.delta()) {
                assert_eq!(delta.depth(), 1);
                counts[delta.base_index().unwrap()] += 1;
            }
            assert!(counts.iter().all(|&n| n <= fanout));
            let mut planned = MemorySink::default();
            writer
                .write_into(
                    &plan,
                    &mut || true,
                    &mut DeterministicPackEncoder::for_profile(profile),
                    &mut planned,
                )
                .unwrap();
            let mut streamed = MemorySink::default();
            let receipt = planner
                .stream_selected_thin(
                    &source,
                    &keys,
                    &[],
                    &writer,
                    &mut DeterministicPackEncoder::for_profile(profile),
                    &mut streamed,
                    &mut || true,
                )
                .unwrap();
            assert_eq!(receipt.delta_count == 0, fanout == 0);
            let bytes = streamed.promoted.unwrap();
            assert_eq!(planned.promoted.unwrap(), bytes);
            verify_all_pack_objects_match_source(format, &bytes, &source, &limits);
        }
    }
}

fn verify_all_pack_objects_match_source(
    format: ObjectFormat,
    pack_bytes: &[u8],
    source: &MemorySource,
    limits: &PackLimits,
) {
    let mut always = || true;
    let verified = read_verified_pack(
        pack_bytes,
        format,
        limits,
        &mut always,
        &NativeChecksumVerifier,
    )
    .expect("read_verified_pack");
    assert_eq!(verified.entries().len(), source.objects.len());
    let offsets: Vec<u64> = verified.entries().iter().map(|e| e.offset).collect();
    let objects = verified
        .into_scalar_objects(|_| None)
        .expect("into_scalar_objects");
    let resolver = ScalarResolver::new(&objects, &(), limits, &mut always).expect("resolver");
    let mut seen = std::collections::BTreeSet::new();
    for offset in offsets {
        let (object_type, body) = resolver
            .resolve_offset_typed(offset, &mut always)
            .expect("ScalarResolver reconstructs every OFS_DELTA cleanly");
        let kind = match object_type {
            ObjectType::Commit => GitObjectKind::Commit,
            ObjectType::Tree => GitObjectKind::Tree,
            ObjectType::Blob => GitObjectKind::Blob,
            ObjectType::Tag => GitObjectKind::Tag,
        };
        let oid = git_object_id(format, kind, &body);
        let expected = source
            .objects
            .get(&oid)
            .expect("reconstructed object must exist in canonical source");
        assert_eq!(expected.object_type(), object_type);
        assert_eq!(body.as_slice(), expected.body());
        assert!(seen.insert(oid), "duplicate object emitted in pack");
    }
    assert_eq!(seen.len(), source.objects.len());
}

#[test]
fn arborescence_pack_beats_linear_window_on_interleaved_branches_is_deterministic_across_sha1_and_sha256_and_handles_fallback_and_cancel()
 {
    let limits = PackLimits::default();

    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        // Construct a multi-branch corpus with 6 distinct 16 KiB families interleaved
        // with 40 unrelated noise blobs between sibling branch revisions so a
        // 32-entry linear sliding window misses the cross-branch base!
        let mut source = MemorySource::default();
        let mut keys = Vec::new();
        let mut recency = 1_000_u64;

        // 6 base families at older recency + 6 slightly edited cross-branch siblings
        // separated by 38 distinct noise blobs (outside delta_window = 32!).
        let mut family_bases = Vec::new();
        for fam in 0..6_u8 {
            let mut body = Vec::with_capacity(16 * 1024);
            for line in 0..256_u32 {
                body.extend_from_slice(
                    format!("family-{fam:02}-record-{line:04}-payload-content-abcdefghijkl\n")
                        .as_bytes(),
                );
            }
            family_bases.push(body.clone());
            // Put the edited version at HIGHER recency (emitted earlier in linear order),
            // separated from its base by 38 noise blobs!
            let mut edited = format!("branch-prepend-{fam:02}\n").into_bytes();
            edited.extend_from_slice(&body);
            edited.extend_from_slice(format!("branch-tail-{fam:02}\n").as_bytes());
            let obj = make_blob(format, edited, recency, u64::from(fam) + 100);
            keys.push(order_key_for(&obj));
            source.objects.insert(obj.id(), obj);
            recency -= 1;
        }
        // 38 incompressible pseudo-random filler blobs separating the two branch cohorts.
        let mut rng = SplitMix64(0xDEAD_BEEF_0000_0001 ^ (format as u64));
        for noise in 0..38_u64 {
            let mut body = vec![0_u8; 4096];
            for chunk in body.chunks_exact_mut(8) {
                chunk.copy_from_slice(&rng.next_u64().to_le_bytes());
            }
            let obj = make_blob(format, body, recency, 500 + noise);
            keys.push(order_key_for(&obj));
            source.objects.insert(obj.id(), obj);
            recency -= 1;
        }
        for (fam, base_body) in family_bases.into_iter().enumerate() {
            let obj = make_blob(format, base_body, recency, (fam as u64) + 900);
            keys.push(order_key_for(&obj));
            source.objects.insert(obj.id(), obj);
            recency -= 1;
        }

        let mut always = || true;

        // 1. Linear baseline (ADAPTIVE_WINNOWED_V1, DeltaBaseMode::Linear)
        let linear_planner = PackPlanner::new(
            format,
            PackWriteProfile::ADAPTIVE_WINNOWED_V1,
            limits.clone(),
        )
        .with_delta_base_mode(DeltaBaseMode::Linear);
        let mut linear_sink = MemorySink::default();
        let mut linear_enc =
            DeterministicPackEncoder::for_profile(PackWriteProfile::ADAPTIVE_WINNOWED_V1);
        let linear_receipt = linear_planner
            .stream_selected_thin(
                &source,
                &keys,
                &[],
                &PackWriter::new(limits.clone()),
                &mut linear_enc,
                &mut linear_sink,
                &mut always,
            )
            .expect("linear stream pack succeeds");
        let linear_pack = linear_sink.promoted.unwrap();

        // 2. Arborescence candidate (ADAPTIVE_ARBORESCENCE_V1, DeltaBaseMode::Arborescence)
        let arb_planner = PackPlanner::new(
            format,
            PackWriteProfile::ADAPTIVE_ARBORESCENCE_V1,
            limits.clone(),
        )
        .with_delta_base_mode(DeltaBaseMode::Arborescence);
        let mut arb_sink_1 = MemorySink::default();
        let mut arb_enc_1 =
            DeterministicPackEncoder::for_profile(PackWriteProfile::ADAPTIVE_ARBORESCENCE_V1);
        let arb_receipt_1 = arb_planner
            .stream_selected_thin(
                &source,
                &keys,
                &[],
                &PackWriter::new(limits.clone()),
                &mut arb_enc_1,
                &mut arb_sink_1,
                &mut always,
            )
            .expect("arborescence stream pack 1 succeeds");
        let arb_pack_1 = arb_sink_1.promoted.unwrap();

        // Repeated run with reversed input key order MUST be bit-identical!
        let mut rev_keys = keys.clone();
        rev_keys.reverse();
        let mut arb_sink_2 = MemorySink::default();
        let mut arb_enc_2 =
            DeterministicPackEncoder::for_profile(PackWriteProfile::ADAPTIVE_ARBORESCENCE_V1);
        let _arb_receipt_2 = arb_planner
            .stream_selected_thin(
                &source,
                &rev_keys,
                &[],
                &PackWriter::new(limits.clone()),
                &mut arb_enc_2,
                &mut arb_sink_2,
                &mut always,
            )
            .expect("arborescence stream pack 2 succeeds");
        let arb_pack_2 = arb_sink_2.promoted.unwrap();
        assert_eq!(
            sha256_digest(&arb_pack_1),
            sha256_digest(&arb_pack_2),
            "arborescence pack must be bit-identical across input orderings ({format:?})"
        );

        // Arborescence MUST find all 6 cross-window deltas and shrink the pack!
        assert!(
            arb_receipt_1.delta_count >= 6,
            "expected >= 6 cross-branch arborescence deltas, got {}",
            arb_receipt_1.delta_count
        );
        assert!(
            arb_pack_1.len() < linear_pack.len(),
            "arborescence pack ({} B) must beat linear window ({} B) on cross-branch corpus",
            arb_pack_1.len(),
            linear_pack.len()
        );
        assert_eq!(linear_receipt.object_count, arb_receipt_1.object_count);

        // Verify byte-identical pack reconstruction via fgit-pack's strict verifier & ScalarResolver!
        verify_all_pack_objects_match_source(format, &linear_pack, &source, &limits);
        verify_all_pack_objects_match_source(format, &arb_pack_1, &source, &limits);

        // 3. Hard workspace cap triggers clean FallbackLinear without failing!
        let all_objects: Vec<CanonicalPackObject> = source.objects.values().cloned().collect();
        let tiny_budget = ArborescenceConfig {
            out_degree: 8,
            max_delta_depth: 50,
            max_workspace_bytes: 1024, // intentionally below cluster scratch
        };
        let fallback =
            plan_cluster_delta_arborescence(&all_objects, tiny_budget, &limits, &mut always)
                .expect("workspace cap returns clean FallbackLinear");
        assert!(matches!(
            fallback,
            ArborescenceClusterPlan::FallbackLinear {
                reason: ArborescenceFallbackReason::MemoryBudgetExceeded,
                ..
            }
        ));

        // 4a. Early cancellation before staging leaves zero temporary artifact.
        let mut early_sink = MemorySink::default();
        let mut early_enc =
            DeterministicPackEncoder::for_profile(PackWriteProfile::ADAPTIVE_ARBORESCENCE_V1);
        let mut ticks = 0_usize;
        let early_res = arb_planner.stream_selected_thin(
            &source,
            &keys,
            &[],
            &PackWriter::new(limits.clone()),
            &mut early_enc,
            &mut early_sink,
            &mut || {
                ticks += 1;
                ticks <= 25
            },
        );
        assert!(early_res.unwrap_err().is_cancelled());
        assert!(early_sink.promoted.is_none());
        assert_eq!(early_sink.aborted, 0);

        // 4b. Mid-arborescence cancellation after staging aborts temporary sink cleanly!
        let mut cancel_sink = MemorySink::default();
        let mut cancel_enc =
            DeterministicPackEncoder::for_profile(PackWriteProfile::ADAPTIVE_ARBORESCENCE_V1);
        let mut ticks = 0_usize;
        let cancel_res = arb_planner.stream_selected_thin(
            &source,
            &keys,
            &[],
            &PackWriter::new(limits.clone()),
            &mut cancel_enc,
            &mut cancel_sink,
            &mut || {
                ticks += 1;
                ticks <= 90
            },
        );
        assert!(cancel_res.unwrap_err().is_cancelled());
        assert!(cancel_sink.promoted.is_none());
        assert_eq!(cancel_sink.aborted, 1);

        // 5. Verify `PackPlanner::plan_selected` (`finish_plan`) ALSO matches stream_selected_thin!
        let selected_ids: Vec<ObjectId> = keys.iter().map(|k| k.id).collect();
        let plan = arb_planner
            .plan_selected(&source, &selected_ids, &mut always)
            .expect("plan_selected in arborescence mode");
        let mut planned_sink = MemorySink::default();
        let mut planned_enc =
            DeterministicPackEncoder::for_profile(PackWriteProfile::ADAPTIVE_ARBORESCENCE_V1);
        let _planned_receipt = PackWriter::new(limits.clone())
            .write_into(&plan, &mut always, &mut planned_enc, &mut planned_sink)
            .expect("write_into planned arborescence pack");
        let planned_pack = planned_sink.promoted.unwrap();
        assert_eq!(
            sha256_digest(&planned_pack),
            sha256_digest(&arb_pack_1),
            "plan_selected and stream_selected_thin must emit byte-identical arborescence packs"
        );
    }
}

#[test]
fn multi_type_fallback_linear_and_large_winning_delta_pass2_are_exact() {
    let limits = PackLimits::default();
    let mut always = || true;

    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let mut source = MemorySource::default();
        let mut keys = Vec::new();

        // Emit 3 valid commits + 3 valid trees BEFORE the blob cluster so
        // `offsets.len() == 6` when the blob cluster starts!
        let mut blob_ids = Vec::new();
        let mut base_blob = Vec::new();
        for i in 0_u32..400 {
            let line = format!(
                "{{\"seq\":{i:04},\"v\":\"{:016x}{:016x}\"}}\n",
                i.wrapping_mul(0x9e37_79b9),
                i.wrapping_mul(0x85eb_ca6b)
            );
            base_blob.extend_from_slice(line.as_bytes());
        }
        // Variant A: small 60-byte prepend (Pass-1 cached delta <= 4 KiB)
        let mut small_delta_blob = b"{\"head\":\"prepend-shift\"}\n".to_vec();
        small_delta_blob.extend_from_slice(&base_blob);

        // Variant B: large ~6 KiB deterministic prepend (Pass-2 uncached winning delta > 4 KiB!)
        let mut large_delta_blob = Vec::new();
        for i in 0_u32..140 {
            let line = format!(
                "{{\"extra\":{i:04},\"salt\":\"{:016x}\"}}\n",
                i.wrapping_mul(0x27d4_eb2d)
            );
            large_delta_blob.extend_from_slice(line.as_bytes());
        }
        large_delta_blob.extend_from_slice(&base_blob);

        for (idx, body) in [base_blob, small_delta_blob, large_delta_blob]
            .into_iter()
            .enumerate()
        {
            let obj = make_blob(format, body, (idx + 1) as u64, 700 + idx as u64);
            blob_ids.push(obj.id());
            keys.push(PackOrderKey {
                id: obj.id(),
                object_type: obj.object_type(),
                recency: obj.recency(),
                path_hash: obj.path_hash(),
            });
            source.objects.insert(obj.id(), obj);
        }

        // Build 3 distinct trees and 3 distinct commits referencing the blobs!
        let mut prev_commit: Option<ObjectId> = None;
        for step in 0..3 {
            let mut tree_body = Vec::new();
            let name = format!("f{step}.jsonl");
            tree_body.extend_from_slice(b"100644 ");
            tree_body.extend_from_slice(name.as_bytes());
            tree_body.push(0);
            tree_body.extend_from_slice(blob_ids[step].as_bytes());
            let tree_id = git_object_id(format, GitObjectKind::Tree, &tree_body);
            let tree_obj = CanonicalPackObject::new(
                tree_id,
                ObjectType::Tree,
                tree_body,
                vec![blob_ids[step]],
                10 + step as u64,
                100 + step as u64,
            );
            keys.push(PackOrderKey {
                id: tree_obj.id(),
                object_type: tree_obj.object_type(),
                recency: tree_obj.recency(),
                path_hash: tree_obj.path_hash(),
            });
            source.objects.insert(tree_obj.id(), tree_obj);

            let mut commit_body = format!("tree {tree_id}\n");
            let mut refs = vec![tree_id];
            if let Some(p) = prev_commit {
                commit_body.push_str(&format!("parent {p}\n"));
                refs.push(p);
            }
            commit_body.push_str(&format!(
                "author Test <t@example> {} +0000\ncommitter Test <t@example> {} +0000\n\nstep {step}\n",
                1_700_000_000 + step,
                1_700_000_000 + step
            ));
            let commit_bytes = commit_body.into_bytes();
            let commit_id = git_object_id(format, GitObjectKind::Commit, &commit_bytes);
            let commit_obj = CanonicalPackObject::new(
                commit_id,
                ObjectType::Commit,
                commit_bytes,
                refs,
                20 + step as u64,
                10 + step as u64,
            );
            prev_commit = Some(commit_id);
            keys.push(PackOrderKey {
                id: commit_obj.id(),
                object_type: commit_obj.object_type(),
                recency: commit_obj.recency(),
                path_hash: commit_obj.path_hash(),
            });
            source.objects.insert(commit_obj.id(), commit_obj);
        }

        let selected_ids: Vec<ObjectId> = keys.iter().map(|k| k.id).collect();

        // Case 1: Normal arborescence budget -> exercises BOTH Pass-1 cached delta
        // and Pass-2 rematerialized >4 KiB winning delta after 6 commit+tree entries!
        let normal_planner = PackPlanner::new(
            format,
            PackWriteProfile::ADAPTIVE_ARBORESCENCE_V1,
            limits.clone(),
        )
        .with_delta_base_mode(DeltaBaseMode::Arborescence);

        let mut stream_sink = MemorySink::default();
        let mut stream_enc =
            DeterministicPackEncoder::for_profile(PackWriteProfile::ADAPTIVE_ARBORESCENCE_V1);
        let stream_receipt = normal_planner
            .stream_selected_thin(
                &source,
                &keys,
                &[],
                &PackWriter::new(limits.clone()),
                &mut stream_enc,
                &mut stream_sink,
                &mut always,
            )
            .expect("normal arborescence stream succeeds");
        let stream_pack = stream_sink.promoted.unwrap();
        assert!(stream_receipt.delta_count >= 2);
        verify_all_pack_objects_match_source(format, &stream_pack, &source, &limits);

        let plan = normal_planner
            .plan_selected(&source, &selected_ids, &mut always)
            .expect("normal arborescence plan succeeds");
        let mut plan_sink = MemorySink::default();
        let mut plan_enc =
            DeterministicPackEncoder::for_profile(PackWriteProfile::ADAPTIVE_ARBORESCENCE_V1);
        PackWriter::new(limits.clone())
            .write_into(&plan, &mut always, &mut plan_enc, &mut plan_sink)
            .expect("normal arborescence write_into succeeds");
        assert_eq!(
            sha256_digest(&stream_pack),
            sha256_digest(&plan_sink.promoted.unwrap()),
            "multi-type arborescence stream and plan must be bit-identical ({format:?})"
        );

        // Case 2: Tiny arborescence workspace budget (1024 B) -> forces FallbackLinear
        // on the blob cluster AFTER 6 commit+tree entries were already emitted!
        // Regression guard for `DeltaSelector::new_at_offset(..., offsets.len())`.
        let fallback_planner = PackPlanner::new(
            format,
            PackWriteProfile::ADAPTIVE_ARBORESCENCE_V1,
            limits.clone(),
        )
        .with_delta_base_mode(DeltaBaseMode::Arborescence)
        .with_arborescence_config(ArborescenceConfig {
            out_degree: 8,
            max_delta_depth: 50,
            max_workspace_bytes: 1024,
        });

        let mut fb_stream_sink = MemorySink::default();
        let mut fb_stream_enc =
            DeterministicPackEncoder::for_profile(PackWriteProfile::ADAPTIVE_ARBORESCENCE_V1);
        let fb_receipt = fallback_planner
            .stream_selected_thin(
                &source,
                &keys,
                &[],
                &PackWriter::new(limits.clone()),
                &mut fb_stream_enc,
                &mut fb_stream_sink,
                &mut always,
            )
            .expect("FallbackLinear stream after prior clusters must succeed");
        let fb_stream_pack = fb_stream_sink.promoted.unwrap();
        assert!(fb_receipt.delta_count >= 1);
        verify_all_pack_objects_match_source(format, &fb_stream_pack, &source, &limits);

        let fb_plan = fallback_planner
            .plan_selected(&source, &selected_ids, &mut always)
            .expect("FallbackLinear plan after prior clusters must succeed");
        let mut fb_plan_sink = MemorySink::default();
        let mut fb_plan_enc =
            DeterministicPackEncoder::for_profile(PackWriteProfile::ADAPTIVE_ARBORESCENCE_V1);
        PackWriter::new(limits.clone())
            .write_into(&fb_plan, &mut always, &mut fb_plan_enc, &mut fb_plan_sink)
            .expect("FallbackLinear write_into succeeds");
        assert_eq!(
            sha256_digest(&fb_stream_pack),
            sha256_digest(&fb_plan_sink.promoted.unwrap()),
            "multi-type FallbackLinear stream and plan must be bit-identical ({format:?})"
        );
    }
}
