#![forbid(unsafe_code)]
//! Live refinement wiring, permutation invariance, Knapsack-CELF submodular
//! optimality, and authorization non-interference proofs (`frankengit-6f16`).

use std::collections::BTreeMap;

use fgit_crypto::{IdentityDomain, internal_object_id, sha256_digest};
use fgit_graph::refinement::celf_context::select_celf_context_packet_with_checkpoint;
use fgit_graph::refinement::{
    AllowAllAuthorizer, CandidateAuthorizer, CelfContextCandidate, CelfContextConfig,
    CelfFallbackReason, CelfSelectionMode, CelfSelectionRefusal, InitialCandidate,
    KNAPSACK_CELF_THEORY_FLOOR_PPM, PureRustSemanticReranker, REFINEMENT_ARITHMETIC_PROFILE,
    RefinementBudget, RefinementIdentity, RefinementOptions, RefinementPipeline,
    RefinementProfileId, RefinementRequest, RefinementTerminal, SearchGenerationVector,
    SemanticModelPolicy, SemanticRerankerSpec, TenantAuthorizationScope,
    UNIFORM_CELF_THEORY_FLOOR_PPM, build_local_candidate_graph_input, build_local_sparse_reranker,
    build_local_statistical_evidence, concave_log_ppm, evaluate_coverage_objective,
    extract_celf_unit_relevances, extract_local_ngram_features, select_celf_context_packet,
};
use fgit_graph::{GraphGenerationId, GraphNodeId};
use fgit_statistics::fallback::{PolicyGate, PolicySelection};
use fgit_types::{
    AsciiSlug, CANONICAL_CODEC_VERSION, Digest, DigestAlgorithmId, DigestBytes, GitHashAlgorithm,
    GitOid, PrincipalId, RepositoryCommitId, RepositoryId, SchemaFamily, SchemaId, TenantId,
};

const TEST_SCHEMA: SchemaId =
    SchemaId::new(SchemaFamily::from_static("live-refinement-test"), 1, 0);

fn sha256_of(label: &[u8]) -> Digest {
    let raw = sha256_digest(label);
    Digest::new(
        DigestAlgorithmId::try_new(2).unwrap(),
        DigestBytes::try_new(&raw).unwrap(),
    )
}

fn rcr_of(label: &[u8]) -> RepositoryCommitId {
    RepositoryCommitId::from_internal_object_id(internal_object_id(
        IdentityDomain::RepositoryCommitRecord,
        TEST_SCHEMA,
        CANONICAL_CODEC_VERSION,
        label,
    ))
    .unwrap()
}

fn gen_of(label: &[u8]) -> GraphGenerationId {
    GraphGenerationId::from_internal_object_id(internal_object_id(
        IdentityDomain::Generation,
        TEST_SCHEMA,
        CANONICAL_CODEC_VERSION,
        label,
    ))
    .unwrap()
}

fn oid_for(format: GitHashAlgorithm, byte: u8) -> GitOid {
    match format {
        GitHashAlgorithm::Sha1 => {
            let hex = format!("{byte:02x}").repeat(20);
            GitOid::from_hex(GitHashAlgorithm::Sha1, &hex).unwrap()
        }
        GitHashAlgorithm::Sha256 => {
            let hex = format!("{byte:02x}").repeat(32);
            GitOid::from_hex(GitHashAlgorithm::Sha256, &hex).unwrap()
        }
    }
}

#[test]
fn concave_log_ppm_is_strictly_monotone_and_exact_diminishing_returns() {
    let mut prev = concave_log_ppm(0);
    assert_eq!(prev, 0);
    let mut prev_delta = u128::MAX;
    for step in [
        1_u64, 10, 500, 1_000, 1_500, 2_000, 3_500, 4_000, 8_000, 16_000, 32_000, 64_000, 128_000,
        256_000, 600_000,
    ] {
        let now = concave_log_ppm(step);
        assert!(now > prev, "concave_log_ppm must be strictly increasing");
        let unit_delta = concave_log_ppm(step + 1) - now;
        assert!(
            unit_delta <= prev_delta,
            "marginal increments must never increase: {unit_delta} > {prev_delta} at {step}"
        );
        prev = now;
        prev_delta = unit_delta;
    }
}

fn distinct_unit(id: u8, cost: u64, relevance: u64) -> CelfContextCandidate {
    CelfContextCandidate {
        candidate_id: vec![id],
        token_cost: cost,
        base_rank_score_q16: 1,
        unit_relevances: BTreeMap::from([(u32::from(id), relevance)]),
    }
}

#[test]
fn context_selection_stops_at_each_checkpoint_without_delivering_a_partial_packet() {
    #[derive(Debug, Eq, PartialEq)]
    enum Stop {
        Cancelled,
        Refused(CelfSelectionRefusal),
    }
    impl From<CelfSelectionRefusal> for Stop {
        fn from(reason: CelfSelectionRefusal) -> Self {
            Self::Refused(reason)
        }
    }

    let inputs: Vec<_> = (1..=8).map(|id| distinct_unit(id, 1, 10)).collect();
    for budget_ms in [0, 50] {
        let cfg = CelfContextConfig {
            max_items: 4,
            min_celf_candidates: 2,
            budget_ms,
            ..CelfContextConfig::default()
        };
        let expected = select_celf_context_packet(&inputs, &cfg).expect("uninterrupted packet");
        let mut polls = 0;
        let run = |polls: &mut usize, cancel_at: usize| {
            select_celf_context_packet_with_checkpoint(&inputs, &cfg, || {
                *polls += 1;
                if *polls == cancel_at {
                    return Err(Stop::Cancelled);
                }
                Ok(())
            })
        };
        assert_eq!(run(&mut polls, 0).unwrap(), expected);
        assert!(polls > inputs.len(), "must poll beyond admission");
        for cancel_at in 1..=polls {
            let mut calls = 0;
            assert_eq!(run(&mut calls, cancel_at), Err(Stop::Cancelled));
            assert_eq!(calls, cancel_at, "first cancellation must stop all work");
        }
        let mut retry_polls = 0;
        assert_eq!(run(&mut retry_polls, 0).unwrap(), expected);
        assert_eq!(retry_polls, polls);
    }
}

#[test]
fn celf_never_spends_past_the_largest_budget_and_refuses_ambiguous_ids() {
    let first = distinct_unit(1, u64::MAX, 1);
    let second = distinct_unit(2, 1, 1);
    for budget_ms in [0, 50] {
        let cfg = CelfContextConfig {
            token_budget: u64::MAX,
            min_celf_candidates: 1,
            budget_ms,
            ..CelfContextConfig::default()
        };
        let packet = select_celf_context_packet(&[first.clone(), second.clone()], &cfg).unwrap();
        assert_eq!(packet.selected_ids.len(), 1);
        assert_eq!(
            packet.total_tokens,
            if budget_ms == 0 { u64::MAX } else { 1 }
        );
        let repeated = select_celf_context_packet(&[first.clone(), first.clone()], &cfg).unwrap();
        assert_eq!(repeated.candidate_count, 1);
        for conflicting in [distinct_unit(1, 1, 1), distinct_unit(1, u64::MAX, 2)] {
            let mut pair = [first.clone(), conflicting];
            let refusal = select_celf_context_packet(&pair, &cfg).unwrap_err();
            assert!(matches!(
                refusal,
                CelfSelectionRefusal::InvalidCandidate { .. }
            ));
            pair.reverse();
            assert_eq!(select_celf_context_packet(&pair, &cfg), Err(refusal));
        }
    }
}

#[test]
fn rounded_density_ties_cannot_understate_the_optimum() {
    // All displayed densities round down to zero. The two cheaper items
    // together cover four units of relevance, versus three for item 1.
    let scale = 4_000_000_000_u64;
    let mut candidates = [
        distinct_unit(1, 2 * scale, 3),
        distinct_unit(2, scale, 2),
        distinct_unit(3, scale, 2),
    ];
    for budget_ms in [0, 50] {
        for max_items in 1..=3 {
            for token_budget in [scale, 2 * scale - 1, 2 * scale, 3 * scale, 4 * scale] {
                let cfg = CelfContextConfig {
                    token_budget,
                    max_items,
                    min_celf_candidates: 1,
                    budget_ms,
                    ..CelfContextConfig::default()
                };
                let mut optimum = 0;
                for mask in 0..8_u8 {
                    let mut cost = 0;
                    let mut value = 0;
                    for (index, candidate) in candidates.iter().enumerate() {
                        if mask & (1 << index) != 0 {
                            cost += candidate.token_cost;
                            value += evaluate_coverage_objective(
                                &candidate.unit_relevances,
                                &cfg.unit_weights,
                            );
                        }
                    }
                    if cost <= token_budget && mask.count_ones() as usize <= max_items {
                        optimum = optimum.max(value);
                    }
                }
                let packet = select_celf_context_packet(&candidates, &cfg).unwrap();
                assert!(packet.achieved_ppm <= optimum && optimum <= packet.upper_bound_ppm);
                if budget_ms > 0 && max_items >= 2 && token_budget == 2 * scale {
                    assert_eq!(packet.selected_ids, [vec![2], vec![3]]);
                    assert_eq!(packet.achieved_ppm, optimum);
                }
                candidates.reverse();
                assert_eq!(
                    select_celf_context_packet(&candidates, &cfg).unwrap(),
                    packet
                );
            }
        }
    }
}

#[test]
fn celf_fractional_bound_and_receipt_survive_wide_intermediate_products() {
    let cost = 1_u64 << 63;
    let weight = 1_u64 << 62;
    let relevance = 1_u64 << 60;
    let items = [
        distinct_unit(1, cost, relevance),
        distinct_unit(2, cost, relevance),
    ];
    let cfg = CelfContextConfig {
        token_budget: u64::MAX,
        min_celf_candidates: 1,
        unit_weights: BTreeMap::from([(1, weight), (2, weight)]),
        ..CelfContextConfig::default()
    };
    let packet = select_celf_context_packet(&items, &cfg).unwrap();
    let gain = concave_log_ppm(relevance) * u128::from(weight);
    assert_eq!(packet.total_tokens, cost);
    assert_eq!(packet.achieved_ppm, gain);
    // The fractional relaxation can take all but 1/cost of the second item.
    assert_eq!(packet.upper_bound_ppm, 2 * gain - gain / u128::from(cost));
    assert_eq!(packet.guarantee_ratio_ppm, 500_000);
    assert_eq!(
        packet.trace[0].gain_per_token_ppm,
        concave_log_ppm(relevance) * 500_000
    );
}

#[test]
fn celf_refuses_unrepresentable_objectives_and_trace_densities() {
    let cfg = CelfContextConfig {
        token_budget: 1,
        min_celf_candidates: 1,
        unit_weights: BTreeMap::from([(1, u64::MAX)]),
        ..CelfContextConfig::default()
    };
    for relevance in [u64::MAX, 1_u64 << 60] {
        let item = distinct_unit(1, 1, relevance);
        assert!(matches!(
            select_celf_context_packet(&[item], &cfg),
            Err(CelfSelectionRefusal::InvalidCandidate { .. })
        ));
    }
    let mut overlap = distinct_unit(2, 1, 1);
    overlap.unit_relevances = BTreeMap::from([(1, 1)]);
    assert!(matches!(
        select_celf_context_packet(
            &[distinct_unit(1, 1, u64::MAX), overlap],
            &CelfContextConfig::default(),
        ),
        Err(CelfSelectionRefusal::InvalidCandidate { .. })
    ));
}

#[test]
fn knapsack_celf_beats_theory_floors_against_exact_opt_and_is_permutation_invariant() {
    // 1. Uniform-cost cardinality check against brute-force OPT on 12 items (choose <= 4).
    let mut uniform_items = Vec::new();
    for i in 0..12_u32 {
        let mut units = BTreeMap::new();
        units.insert(i % 5, 1_200 + u64::from(i % 3) * 400);
        units.insert((i + 2) % 7, 900);
        units.insert(10 + (i / 2), 1_500);
        uniform_items.push(CelfContextCandidate {
            candidate_id: format!("src/pkg_{i:02}/mod.rs").into_bytes(),
            token_cost: 100,
            base_rank_score_q16: 10_000 - u64::from(i) * 100,
            unit_relevances: units,
        });
    }
    let cfg_uniform = CelfContextConfig {
        token_budget: 400,
        max_items: 4,
        min_celf_candidates: 4,
        budget_ms: 50,
        unit_weights: BTreeMap::new(),
    };
    let res_u = select_celf_context_packet(&uniform_items, &cfg_uniform).unwrap();
    assert_eq!(res_u.submodularity_violations, 0);
    assert!(!res_u.submodularity_checks.is_empty());
    assert!(res_u.total_tokens <= cfg_uniform.token_budget);
    // Trace must have non-increasing gain_per_token_ppm.
    for w in res_u.trace.windows(2) {
        assert!(
            w[0].gain_per_token_ppm >= w[1].gain_per_token_ppm,
            "CELF greedy density must be non-increasing: {:?} vs {:?}",
            w[0],
            w[1]
        );
    }
    // Brute-force exact OPT over all subsets of size <= 4 (sum_{k=0..=4} C(12,k) = 794).
    let mut opt_u: u128 = 0;
    for mask in 1_u32..(1_u32 << 12) {
        if mask.count_ones() > 4 {
            continue;
        }
        let mut cov = BTreeMap::new();
        for (bit, item) in uniform_items.iter().enumerate() {
            if (mask & (1_u32 << bit)) != 0 {
                for (&u, &r) in &item.unit_relevances {
                    *cov.entry(u).or_insert(0_u64) += r;
                }
            }
        }
        opt_u = opt_u.max(evaluate_coverage_objective(&cov, &cfg_uniform.unit_weights));
    }
    let ratio_vs_opt = (res_u.achieved_ppm * 1_000_000) / opt_u;
    assert!(
        ratio_vs_opt >= u128::from(UNIFORM_CELF_THEORY_FLOOR_PPM),
        "uniform CELF ratio {ratio_vs_opt} ppm < (1 - 1/e) floor {UNIFORM_CELF_THEORY_FLOOR_PPM}"
    );
    assert!(
        res_u.upper_bound_ppm >= opt_u,
        "online upper bound {} must never underestimate exact OPT {}",
        res_u.upper_bound_ppm,
        opt_u
    );

    // 2. Variable token-cost knapsack check (including adversarial best-singleton trap where
    //    density greedy picks small items while one big item dominates -> max(S_g, {e*}) wins!).
    let mut knap_items = Vec::new();
    // High-density small item (cost 1, covers unit 0 -> density 693B >> big_singleton density 89.5B,
    // leaving 99 tokens so big_singleton (cost 100) no longer fits -> max(S_g, {e*}) must rescue!).
    let mut u_small = BTreeMap::new();
    u_small.insert(0, 1_000);
    knap_items.push(CelfContextCandidate {
        candidate_id: b"src/small_trap.rs".to_vec(),
        token_cost: 1,
        base_rank_score_q16: 50_000,
        unit_relevances: u_small,
    });
    // Heavy high-value singleton (cost 100, covers 10 distinct units).
    let mut u_big = BTreeMap::new();
    for u in 1..=10_u32 {
        u_big.insert(u, 1_500);
    }
    knap_items.push(CelfContextCandidate {
        candidate_id: b"src/big_singleton.rs".to_vec(),
        token_cost: 100,
        base_rank_score_q16: 10_000,
        unit_relevances: u_big,
    });
    for i in 0..8_u32 {
        let mut units = BTreeMap::new();
        units.insert(20 + i, 500);
        knap_items.push(CelfContextCandidate {
            candidate_id: format!("src/extra_{i}.rs").into_bytes(),
            token_cost: 45 + u64::from(i) * 5,
            base_rank_score_q16: 5_000,
            unit_relevances: units,
        });
    }
    let cfg_knap = CelfContextConfig {
        token_budget: 100,
        max_items: 5,
        min_celf_candidates: 4,
        budget_ms: 50,
        unit_weights: BTreeMap::new(),
    };
    let res_k = select_celf_context_packet(&knap_items, &cfg_knap).unwrap();
    assert_eq!(res_k.mode, CelfSelectionMode::KnapsackCelfBestSingleton);
    assert_eq!(res_k.selected_ids, vec![b"src/big_singleton.rs".to_vec()]);
    assert_eq!(res_k.submodularity_violations, 0);

    // Exact OPT brute force on knapsack instance.
    let mut opt_k: u128 = 0;
    for mask in 1_u32..(1_u32 << knap_items.len()) {
        let cost: u64 = knap_items
            .iter()
            .enumerate()
            .filter(|(b, _)| (mask & (1_u32 << b)) != 0)
            .map(|(_, it)| it.token_cost)
            .sum();
        if cost > cfg_knap.token_budget || mask.count_ones() as usize > cfg_knap.max_items {
            continue;
        }
        let mut cov = BTreeMap::new();
        for (bit, item) in knap_items.iter().enumerate() {
            if (mask & (1_u32 << bit)) != 0 {
                for (&u, &r) in &item.unit_relevances {
                    *cov.entry(u).or_insert(0_u64) += r;
                }
            }
        }
        opt_k = opt_k.max(evaluate_coverage_objective(&cov, &cfg_knap.unit_weights));
    }
    let knap_ratio = (res_k.achieved_ppm * 1_000_000) / opt_k;
    assert!(
        knap_ratio >= u128::from(KNAPSACK_CELF_THEORY_FLOOR_PPM),
        "knapsack CELF ratio {knap_ratio} ppm < (1 - 1/sqrt(e)) floor {KNAPSACK_CELF_THEORY_FLOOR_PPM}"
    );

    // 3. Permutation invariance: reversing and rotating candidate order produces
    //    bit-identical selection, trace, and certificate digest.
    let mut reversed = uniform_items.clone();
    reversed.reverse();
    let res_rev = select_celf_context_packet(&reversed, &cfg_uniform).unwrap();
    assert_eq!(res_u, res_rev);

    // 4. Deterministic fallback when `budget_ms == 0` or `|V| < 32`.
    let fb_zero = select_celf_context_packet(
        &uniform_items,
        &CelfContextConfig {
            budget_ms: 0,
            ..cfg_uniform.clone()
        },
    )
    .unwrap();
    assert_eq!(
        fb_zero.mode,
        CelfSelectionMode::DeterministicTopKFallback {
            reason: CelfFallbackReason::ZeroTimeBudget
        }
    );
    let fb_small = select_celf_context_packet(
        &uniform_items,
        &CelfContextConfig {
            min_celf_candidates: 32,
            ..cfg_uniform
        },
    )
    .unwrap();
    assert_eq!(
        fb_small.mode,
        CelfSelectionMode::DeterministicTopKFallback {
            reason: CelfFallbackReason::BelowCandidateThreshold {
                candidate_count: 12,
                min_candidates: 32,
            }
        }
    );
}

#[test]
fn local_hybrid_pipeline_is_permutation_invariant_across_sha1_and_sha256() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let rcr = rcr_of(format!("rcr-{format:?}").as_bytes());
        let forge_root = sha256_of(format!("forge-{format:?}").as_bytes());
        let lex_gen = gen_of(format!("lex-{format:?}").as_bytes());
        let target = AsciiSlug::from_static("linux-x86-64");

        let reranker =
            build_local_sparse_reranker(rcr, forge_root.clone(), target.clone()).unwrap();
        let query_feat = extract_local_ngram_features(b"consensus authority commit head");

        let docs: Vec<(&[u8], &[u8], u8, u64)> = vec![
            (
                b"crates/auth/src/consensus_head.rs",
                b"pub fn commit_authority_head_consensus() {}",
                0x11,
                10_000,
            ),
            (
                b"crates/auth/src/witness.rs",
                b"pub fn verify_authority_commit_witness() {}",
                0x22,
                12_000,
            ),
            (
                b"crates/ui/src/readme.rs",
                b"pub fn render_banner_title() {}",
                0x33,
                14_000,
            ),
        ];

        let run_with_order = |order: &[usize]| {
            let feats: Vec<(Vec<u8>, _)> = order
                .iter()
                .map(|&i| {
                    let (p, body, _, _) = docs[i];
                    let mut combined = p.to_vec();
                    combined.push(b' ');
                    combined.extend_from_slice(body);
                    (p.to_vec(), extract_local_ngram_features(&combined))
                })
                .collect();
            let refs: Vec<(&[u8], _)> = feats.iter().map(|(p, f)| (p.as_slice(), f)).collect();
            let (graph_input, path_to_node, neighbors) =
                build_local_candidate_graph_input(rcr, forge_root.clone(), &refs).unwrap();
            let graph_gen = graph_input.generation.generation_id().unwrap();

            let initial_candidates: Vec<InitialCandidate> = order
                .iter()
                .enumerate()
                .map(|(ord_pos, &i)| {
                    let (p, _, oid_b, score) = docs[i];
                    let feat = feats[ord_pos].1.clone();
                    InitialCandidate {
                        candidate_id: p.to_vec(),
                        blob_id: oid_for(format, oid_b),
                        initial_rank: u32::try_from(i + 1).unwrap(),
                        initial_score_q16: score,
                        graph_node: path_to_node.get(p).copied(),
                        semantic_features: Some(feat),
                    }
                })
                .collect();

            let stats_ev = build_local_statistical_evidence(
                "local_hybrid_test",
                "hybrid_rerank",
                initial_candidates.len(),
                PolicySelection::Candidate,
            )
            .unwrap();
            let identity = RefinementIdentity {
                query_digest: sha256_of(b"consensus authority commit head"),
                generation_vector: SearchGenerationVector {
                    source_rcr_id: rcr,
                    source_forge_position_root: forge_root.clone(),
                    lexical_generation: lex_gen,
                    symbol_generation: None,
                    graph_generation: Some(graph_gen),
                    semantic_generation: Some(reranker.manifest().semantic_generation),
                },
                capability_scope: TenantAuthorizationScope {
                    tenant_id: TenantId::from_bytes([0x11; 16]),
                    repository_id: RepositoryId::from_bytes([0x22; 16]),
                    principal_id: PrincipalId::from_bytes([0x33; 16]),
                    scope_digest: sha256_of(b"scope"),
                },
                budget: RefinementBudget::default(),
                profile: RefinementProfileId {
                    profile: AsciiSlug::from_static("fg032c-test-v1"),
                    target: target.clone(),
                    arithmetic_fingerprint: sha256_of(REFINEMENT_ARITHMETIC_PROFILE.as_bytes()),
                },
            };

            let exec = RefinementPipeline::execute(
                RefinementRequest {
                    identity,
                    initial_candidates: &initial_candidates,
                    graph_input: Some(&graph_input),
                    semantic_policy: SemanticModelPolicy::OfflinePureRust(SemanticRerankerSpec {
                        reranker: &reranker,
                        query_features: query_feat.clone(),
                        policy_gate: PolicyGate::all_clear(),
                        regime_config: None,
                        statistical_evidence: stats_ev,
                    }),
                    authorizer: &AllowAllAuthorizer,
                    options: RefinementOptions::default(),
                },
                None,
                &mut |_| false,
            )
            .unwrap();

            let refined = match exec.stream.terminal() {
                Some(RefinementTerminal::Refined(frame)) => frame.clone(),
                other => panic!("expected Refined terminal, got {other:?}"),
            };

            // Also confirm CELF unit extraction + digest invariance.
            let celf_cands: Vec<CelfContextCandidate> = refined
                .candidates
                .iter()
                .map(|c| {
                    let feat = feats
                        .iter()
                        .find(|(p, _)| p == &c.candidate_id)
                        .map(|(_, f)| f)
                        .unwrap();
                    let nbrs = neighbors
                        .get(&c.candidate_id)
                        .map_or(&[][..], Vec::as_slice);
                    CelfContextCandidate {
                        candidate_id: c.candidate_id.clone(),
                        token_cost: 64,
                        base_rank_score_q16: c.explanation.final_score_q16,
                        unit_relevances: extract_celf_unit_relevances(&c.candidate_id, feat, nbrs),
                    }
                })
                .collect();
            let celf = select_celf_context_packet(
                &celf_cands,
                &CelfContextConfig {
                    min_celf_candidates: 2,
                    token_budget: 256,
                    ..CelfContextConfig::default()
                },
            )
            .unwrap();
            (refined, celf)
        };

        let (r_fwd, c_fwd) = run_with_order(&[0, 1, 2]);
        let (r_rev, c_rev) = run_with_order(&[2, 1, 0]);
        let (r_rot, c_rot) = run_with_order(&[1, 2, 0]);

        // Semantic boost should promote `consensus_head.rs` over `readme.rs`!
        assert_eq!(
            r_fwd.candidates[0].candidate_id,
            b"crates/auth/src/consensus_head.rs"
        );
        assert!(r_fwd.candidates[0].explanation.semantic_boost_q16 > 0);
        // Bit-identical across every permutation!
        assert_eq!(r_fwd.initial_frame_digest, r_rev.initial_frame_digest);
        assert_eq!(r_fwd.initial_frame_digest, r_rot.initial_frame_digest);
        assert_eq!(r_fwd.candidates, r_rev.candidates);
        assert_eq!(r_fwd.candidates, r_rot.candidates);
        assert_eq!(r_fwd.receipt, r_rev.receipt);
        assert_eq!(r_fwd.receipt, r_rot.receipt);
        assert_eq!(c_fwd.certificate_digest, c_rev.certificate_digest);
        assert_eq!(c_fwd.certificate_digest, c_rot.certificate_digest);
    }
}

struct ExcludePrivatePrefix;
impl CandidateAuthorizer for ExcludePrivatePrefix {
    fn authorizes_candidate(
        &self,
        _scope: &TenantAuthorizationScope,
        candidate_id: &[u8],
        _blob_id: GitOid,
    ) -> bool {
        !candidate_id.starts_with(b"private/")
    }

    fn authorizes_graph_node(&self, _scope: &TenantAuthorizationScope, _node: GraphNodeId) -> bool {
        true
    }
}

#[test]
fn unauthorized_private_files_produce_bit_identical_output_for_principal_b() {
    let rcr = rcr_of(b"rcr-auth-noninterference");
    let forge_root = sha256_of(b"forge-auth-noninterference");
    let lex_gen = gen_of(b"lex-auth-noninterference");
    let target = AsciiSlug::from_static("linux-x86-64");
    let reranker = build_local_sparse_reranker(rcr, forge_root.clone(), target.clone()).unwrap();
    let query_feat = extract_local_ngram_features(b"secret consensus token");

    let run = |include_private: bool| {
        let mut raw_docs: Vec<(Vec<u8>, Vec<u8>, u8, u64)> = vec![
            (
                b"public/consensus.rs".to_vec(),
                b"pub fn consensus_step() {}".to_vec(),
                0x41,
                10_000,
            ),
            (
                b"public/token.rs".to_vec(),
                b"pub fn token_check() {}".to_vec(),
                0x42,
                9_000,
            ),
        ];
        if include_private {
            raw_docs.push((
                b"private/secret_consensus_token.rs".to_vec(),
                b"pub fn secret_consensus_token_master_key() {}".to_vec(),
                0x99,
                99_000,
            ));
        }

        let scope = TenantAuthorizationScope {
            tenant_id: TenantId::from_bytes([0x55; 16]),
            repository_id: RepositoryId::from_bytes([0x66; 16]),
            principal_id: PrincipalId::from_bytes([0x77; 16]),
            scope_digest: sha256_of(b"principal-b"),
        };
        // Authorization strictly precedes feature extraction & graph construction!
        let auth = ExcludePrivatePrefix;
        let authorized_docs: Vec<_> = raw_docs
            .iter()
            .filter(|(p, _, b, _)| {
                auth.authorizes_candidate(&scope, p, oid_for(GitHashAlgorithm::Sha1, *b))
            })
            .collect();
        let feats: Vec<(Vec<u8>, _)> = authorized_docs
            .iter()
            .map(|(p, body, _, _)| {
                let mut combined = p.clone();
                combined.push(b' ');
                combined.extend_from_slice(body);
                (p.clone(), extract_local_ngram_features(&combined))
            })
            .collect();
        let refs: Vec<(&[u8], _)> = feats.iter().map(|(p, f)| (p.as_slice(), f)).collect();
        let (graph_input, path_to_node, _) =
            build_local_candidate_graph_input(rcr, forge_root.clone(), &refs).unwrap();
        let graph_gen = graph_input.generation.generation_id().unwrap();

        let initial_candidates: Vec<InitialCandidate> = raw_docs
            .iter()
            .enumerate()
            .map(|(i, (p, _, b, score))| InitialCandidate {
                candidate_id: p.clone(),
                blob_id: oid_for(GitHashAlgorithm::Sha1, *b),
                initial_rank: u32::try_from(i + 1).unwrap(),
                initial_score_q16: *score,
                graph_node: path_to_node.get(p).copied(),
                semantic_features: feats.iter().find(|(fp, _)| fp == p).map(|(_, f)| f.clone()),
            })
            .collect();

        let stats_ev = build_local_statistical_evidence(
            "noninterference",
            "principal_b",
            authorized_docs.len(),
            PolicySelection::Candidate,
        )
        .unwrap();
        let identity = RefinementIdentity {
            query_digest: sha256_of(b"secret consensus token"),
            generation_vector: SearchGenerationVector {
                source_rcr_id: rcr,
                source_forge_position_root: forge_root.clone(),
                lexical_generation: lex_gen,
                symbol_generation: None,
                graph_generation: Some(graph_gen),
                semantic_generation: Some(reranker.manifest().semantic_generation),
            },
            capability_scope: scope,
            budget: RefinementBudget::default(),
            profile: RefinementProfileId {
                profile: AsciiSlug::from_static("fg032c-noninterference-v1"),
                target: target.clone(),
                arithmetic_fingerprint: sha256_of(REFINEMENT_ARITHMETIC_PROFILE.as_bytes()),
            },
        };

        let exec = RefinementPipeline::execute(
            RefinementRequest {
                identity,
                initial_candidates: &initial_candidates,
                graph_input: Some(&graph_input),
                semantic_policy: SemanticModelPolicy::OfflinePureRust(SemanticRerankerSpec {
                    reranker: &reranker,
                    query_features: query_feat.clone(),
                    policy_gate: PolicyGate::all_clear(),
                    regime_config: None,
                    statistical_evidence: stats_ev,
                }),
                authorizer: &auth,
                options: RefinementOptions::default(),
            },
            None,
            &mut |_| false,
        )
        .unwrap();

        match exec.stream.terminal() {
            Some(RefinementTerminal::Refined(frame)) => frame.clone(),
            other => panic!("expected Refined, got {other:?}"),
        }
    };

    let without_private = run(false);
    let with_private = run(true);
    assert_eq!(without_private.candidates, with_private.candidates);
    assert_eq!(
        without_private.initial_frame_digest,
        with_private.initial_frame_digest
    );
    assert_eq!(
        without_private.receipt.work_units_consumed,
        with_private.receipt.work_units_consumed
    );
}
