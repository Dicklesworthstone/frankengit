use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};

use fgit_crypto::{
    GitObjectKind, IdentityDomain, git_object_id, internal_algorithm_id, internal_digest_value,
};
use fgit_statistics::authority::{
    AdmissibleShape, DecisionRefusal, EffectClass, ForbiddenTarget, ProposedTarget,
};
use fgit_statistics::evidence::{
    AssumptionSet, RegimeBinding, SequenceWindow, StatisticalEvidenceBody,
};
use fgit_statistics::fallback::{FallbackTrigger, PolicyGate, PolicySelection};
use fgit_statistics::regime::{Cusum, CusumConfig, Shift};
use fgit_types::{
    AsciiSlug, Digest, GitHashAlgorithm, GitOid, PrincipalId, RepositoryCommitId, RepositoryId,
    SchemaFamily, SchemaId, TenantId,
};

use crate::algorithms::{GraphEdge, GraphNodeId, PageRankConfig};
use crate::generation::{
    BuilderProfileId, GraphAuthorityClass, GraphGenerationBody, GraphGenerationId, GraphSchemaId,
    GraphSourceStamp, GraphViewId,
};

use super::*;

const TEST_SCHEMA: SchemaId = SchemaId::new(SchemaFamily::from_static("fg032c-test"), 1, 0);

fn test_digest(label: &[u8]) -> Digest {
    let bytes = internal_digest_value(IdentityDomain::MerkleLeaf, TEST_SCHEMA, label);
    Digest::new(internal_algorithm_id(IdentityDomain::MerkleLeaf), bytes)
}

fn test_oid(format: GitHashAlgorithm, label: &[u8]) -> GitOid {
    git_object_id(format, GitObjectKind::Blob, label)
}

fn test_rcr(seed: u8) -> RepositoryCommitId {
    RepositoryCommitId::from_internal_object_id(fgit_crypto::internal_object_id(
        IdentityDomain::RepositoryCommitRecord,
        TEST_SCHEMA,
        fgit_types::CANONICAL_CODEC_VERSION,
        &[seed; 16],
    ))
    .expect("valid RCR id")
}

fn test_gen_id(seed: u8) -> GraphGenerationId {
    GraphGenerationId::from_internal_object_id(fgit_crypto::internal_object_id(
        IdentityDomain::Generation,
        TEST_SCHEMA,
        fgit_types::CANONICAL_CODEC_VERSION,
        &[seed; 16],
    ))
    .expect("valid generation id")
}

fn slug(name: &str) -> AsciiSlug {
    AsciiSlug::try_new("test_slug", name.as_bytes()).expect("valid slug")
}

fn scope(tenant: u8, repo: u8, principal: u8, tag: &[u8]) -> TenantAuthorizationScope {
    TenantAuthorizationScope {
        tenant_id: TenantId::from_bytes([tenant; 16]),
        repository_id: RepositoryId::from_bytes([repo; 16]),
        principal_id: PrincipalId::from_bytes([principal; 16]),
        scope_digest: test_digest(tag),
    }
}

fn profile(target: &str) -> RefinementProfileId {
    RefinementProfileId {
        profile: slug("fg032c-progressive-v1"),
        target: slug(target),
        arithmetic_fingerprint: test_digest(REFINEMENT_ARITHMETIC_PROFILE.as_bytes()),
    }
}

fn graph_body(
    rcr: RepositoryCommitId,
    forge_root: Digest,
    view: &str,
    directed: bool,
    nodes: &[GraphNodeId],
    edges: &[GraphEdge],
) -> GraphGenerationBody {
    let vertices_root = canonical_vertices_root(nodes).expect("canonical vertices root");
    let edges_root = canonical_edges_root(directed, edges).expect("canonical edges root");
    GraphGenerationBody::new(
        GraphViewId::try_new(view.as_bytes()).expect("view id"),
        GraphSchemaId::new(SchemaFamily::from_static("code-graph"), 1, 0),
        GraphAuthorityClass::DeterministicDerived,
        GraphSourceStamp {
            source_rcr_id: rcr,
            source_forge_position_root: forge_root,
            builder_profile: BuilderProfileId::try_new(b"fg031-ppr-v1").expect("builder profile"),
            parser_model_root: test_digest(b"deterministic-no-model"),
        },
        vertices_root,
        edges_root,
        test_digest(b"manifest-root"),
        test_digest(b"evidence-root"),
        None,
    )
}

fn healthy_evidence(policy: PolicySelection) -> StatisticalEvidenceBody {
    let detector = Cusum::new(CusumConfig {
        target: 1_000,
        slack: 100,
        threshold: 500,
        max_deviation: 2_000,
        max_observations: 100,
    })
    .expect("valid cusum config");
    StatisticalEvidenceBody {
        population: slug("search-refinement-eval"),
        selection: slug("stratified-nav-v1"),
        window: SequenceWindow::try_new(1, 64).expect("valid window"),
        regime: RegimeBinding::from_detector(1, &detector),
        policy,
        assumptions: AssumptionSet::try_new(vec![slug("bounded-drift"), slug("offline-pinned")])
            .expect("valid assumptions"),
        fingerprint: test_digest(REFINEMENT_ARITHMETIC_PROFILE.as_bytes()),
    }
}

fn build_reranker(
    sem_gen: GraphGenerationId,
    rcr: RepositoryCommitId,
    forge_root: Digest,
    target: &str,
    source_uri: Option<String>,
    corrupt_digest: bool,
) -> SparseIntegerReranker {
    let mut weights = BTreeMap::new();
    weights.insert(0_u16, 65_536); // 1.0 in Q16
    weights.insert(1_u16, 131_072); // 2.0 in Q16
    let feature_dim = 4_u16;
    let max_boost = 262_144_u64;
    let digest = if corrupt_digest {
        test_digest(b"wrong-artifact-digest")
    } else {
        SparseIntegerReranker::canonical_artifact_digest(feature_dim, max_boost, &weights)
            .expect("canonical digest")
    };
    let mut targets = BTreeSet::new();
    targets.insert(slug(target));
    let manifest = SemanticArtifactManifest {
        artifact_id: slug("sparse-q16-reranker-v1"),
        semantic_generation: sem_gen,
        source_rcr_id: rcr,
        source_forge_position_root: forge_root,
        artifact_digest: digest,
        license: slug("mit-local-offline"),
        supported_targets: targets,
        source_uri,
        feature_dim,
        max_tokens: 1_024,
    };
    SparseIntegerReranker::new(manifest, weights, max_boost)
}

struct ScopedAuthorizer {
    denied_paths: BTreeSet<Vec<u8>>,
    denied_nodes: BTreeSet<GraphNodeId>,
}

impl CandidateAuthorizer for ScopedAuthorizer {
    fn authorizes_candidate(
        &self,
        _scope: &TenantAuthorizationScope,
        candidate_id: &[u8],
        _blob_id: GitOid,
    ) -> bool {
        !self.denied_paths.contains(candidate_id)
    }

    fn authorizes_graph_node(&self, _scope: &TenantAuthorizationScope, node: GraphNodeId) -> bool {
        !self.denied_nodes.contains(&node)
    }
}

fn fixture_candidates(format: GitHashAlgorithm) -> Vec<InitialCandidate> {
    vec![
        InitialCandidate {
            candidate_id: b"src/alpha.rs".to_vec(),
            blob_id: test_oid(format, b"alpha"),
            initial_rank: 1,
            initial_score_q16: 65_536, // 1.0
            graph_node: Some(GraphNodeId::new(1)),
            semantic_features: Some(SemanticFeatureVector::new([(0, 32_768)], 12)),
        },
        InitialCandidate {
            candidate_id: b"src/beta.rs".to_vec(),
            blob_id: test_oid(format, b"beta"),
            initial_rank: 2,
            initial_score_q16: 60_000, // slightly below alpha in Initial
            graph_node: Some(GraphNodeId::new(2)),
            semantic_features: Some(SemanticFeatureVector::new([(0, 65_536), (1, 65_536)], 16)),
        },
        InitialCandidate {
            candidate_id: b"src/gamma.rs".to_vec(),
            blob_id: test_oid(format, b"gamma"),
            initial_rank: 3,
            initial_score_q16: 50_000,
            graph_node: Some(GraphNodeId::new(3)),
            semantic_features: Some(SemanticFeatureVector::new([(0, 16_384)], 10)),
        },
    ]
}

fn fixture_identity(
    rcr: RepositoryCommitId,
    forge_root: Digest,
    graph_gen: Option<GraphGenerationId>,
    sem_gen: Option<GraphGenerationId>,
) -> RefinementIdentity {
    RefinementIdentity {
        query_digest: test_digest(b"query:alpha-beta"),
        generation_vector: SearchGenerationVector {
            source_rcr_id: rcr,
            source_forge_position_root: forge_root,
            lexical_generation: test_gen_id(1),
            symbol_generation: Some(test_gen_id(2)),
            graph_generation: graph_gen,
            semantic_generation: sem_gen,
        },
        capability_scope: scope(1, 2, 3, b"read-scope-a"),
        budget: RefinementBudget::default(),
        profile: profile("linux-x86-64"),
    }
}

#[test]
fn phase_ordering_automaton_permits_valid_flows_and_refuses_out_of_order_and_mismatched_frames() {
    let rcr = test_rcr(1);
    let forge = test_digest(b"forge-1");
    let id = fixture_identity(rcr, forge, None, None);
    let candidates = fixture_candidates(GitHashAlgorithm::Sha256);
    let initial = InitialFrame::build(id.clone(), candidates).expect("initial builds");

    // 1. Refused: emitting Refined or RefinementFailed before Initial.
    let mut empty = ProgressiveRefinementStream::new();
    assert_eq!(empty.phase(), StreamPhase::Idle);
    let dummy_failed = RefinementFailedFrame {
        identity: id,
        initial_frame_digest: initial.frame_digest,
        initial_preserved: true,
        drained: true,
        reason: RefinementFailureReason::SemanticUnavailable {
            reason: SemanticFallbackReason::ModelAbsent,
        },
        statistical_evidence: None,
        work_units_consumed: 0,
    };
    assert_eq!(
        empty.emit_refinement_failed(dummy_failed.clone()),
        Err(RefinementProtocolError::InitialRequiredFirst)
    );
    assert_eq!(empty.phase(), StreamPhase::Idle);

    // 2. Permitted: Idle -> InitialEmitted -> RefinementFailed preserves Initial.
    empty.emit_initial(initial.clone()).expect("emit initial");
    assert_eq!(empty.phase(), StreamPhase::InitialEmitted);
    assert_eq!(
        empty.emit_initial(initial.clone()),
        Err(RefinementProtocolError::InitialAlreadyEmitted)
    );
    // Mismatched Initial digest is refused.
    let mut wrong_failed = dummy_failed.clone();
    wrong_failed.initial_frame_digest = test_digest(b"tampered-initial-digest");
    assert_eq!(
        empty.emit_refinement_failed(wrong_failed),
        Err(RefinementProtocolError::InitialBindingMismatch)
    );
    // Retracted initial_preserved=false is refused.
    let mut retract_failed = dummy_failed.clone();
    retract_failed.initial_preserved = false;
    assert_eq!(
        empty.emit_refinement_failed(retract_failed),
        Err(RefinementProtocolError::InitialBindingMismatch)
    );
    // Matching RefinementFailed closes cleanly and keeps Initial intact.
    empty
        .emit_refinement_failed(dummy_failed.clone())
        .expect("emit failed");
    assert_eq!(empty.phase(), StreamPhase::RefinementFailed);
    assert_eq!(empty.initial(), Some(&initial));
    assert_eq!(
        empty.emit_refinement_failed(dummy_failed),
        Err(RefinementProtocolError::StreamAlreadyClosed {
            terminal: StreamPhase::RefinementFailed,
        })
    );
}

#[test]
fn deterministic_graph_and_semantic_refinement_explains_every_rank_change_and_is_permutation_invariant()
 {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let rcr = test_rcr(10);
        let forge = test_digest(b"forge-10");
        let nodes = vec![
            GraphNodeId::new(1),
            GraphNodeId::new(2),
            GraphNodeId::new(3),
        ];
        let edges = vec![
            GraphEdge::new(GraphNodeId::new(1), GraphNodeId::new(2), 1),
            GraphEdge::new(GraphNodeId::new(3), GraphNodeId::new(2), 1),
        ];
        let gbody = graph_body(rcr, forge, "code-deps", true, &nodes, &edges);
        let graph_gen = gbody.generation_id().expect("graph gen");
        let sem_gen = test_gen_id(9);
        let id = fixture_identity(rcr, forge, Some(graph_gen), Some(sem_gen));

        // Node 2 (beta) receives edges from both 1 and 3, so PPR + semantic
        // weights both promote beta above alpha.
        let graph = GraphRefinementInput {
            generation: gbody,
            directed: true,
            nodes,
            edges,
            pagerank: PageRankConfig::new(16, 850_000),
            resource_receipt_root: test_digest(b"resource-receipt"),
            weight: GraphRefinementWeight { multiplier: 2 },
        };

        let reranker = build_reranker(
            sem_gen,
            rcr,
            forge,
            "linux-x86-64",
            Some("local://artifacts/sparse-q16-v1.bin".into()),
            false,
        );
        let query_vec = SemanticFeatureVector::new([(0, 65_536), (1, 65_536)], 8);

        let base_candidates = fixture_candidates(format);
        let mut reversed_candidates = base_candidates.clone();
        reversed_candidates.reverse();

        let run = |cands: &[InitialCandidate]| {
            let mut cache = TenantScopedRefinementCache::new(8, 64 * 1024);
            let exec = RefinementPipeline::execute(
                RefinementRequest {
                    identity: id.clone(),
                    initial_candidates: cands,
                    graph_input: Some(&graph),
                    semantic_policy: SemanticModelPolicy::OfflinePureRust(SemanticRerankerSpec {
                        reranker: &reranker,
                        query_features: query_vec.clone(),
                        policy_gate: PolicyGate::all_clear(),
                        regime_config: None,
                        statistical_evidence: healthy_evidence(PolicySelection::Candidate),
                    }),
                    authorizer: &AllowAllAuthorizer,
                    options: RefinementOptions::default(),
                },
                Some(&mut cache),
                &mut |_| false,
            )
            .expect("pipeline executes");
            (exec, cache)
        };

        let (exec_forward, mut cache) = run(&base_candidates);
        let (exec_reversed, _) = run(&reversed_candidates);

        // Permutation invariance: reversed input produces identical Initial & Refined frames!
        assert_eq!(
            exec_forward.stream.initial(),
            exec_reversed.stream.initial()
        );
        assert_eq!(
            exec_forward.stream.terminal(),
            exec_reversed.stream.terminal()
        );

        // A repeat must not affect either frame. A lower-ranked occurrence
        // cannot replace the winning annotation, even when it arrives first.
        for lower_rank in [false, true] {
            let mut duplicate = base_candidates[0].clone();
            if lower_rank {
                duplicate.initial_rank += 1;
                duplicate.graph_node = None;
                duplicate.semantic_features = None;
            }
            let mut repeated = base_candidates.clone();
            repeated.insert(0, duplicate);
            let (exec, _) = run(&repeated);
            assert_eq!(exec.stream.initial(), exec_forward.stream.initial());
            assert_eq!(exec.stream.terminal(), exec_forward.stream.terminal());
        }

        // Neither order supplies a unique refinement for this lexical hit.
        // Keep its exact score, rank, blob and any unambiguous annotation.
        for graph_conflict in [true, false] {
            let mut duplicate = base_candidates[0].clone();
            let mut expected = base_candidates.clone();
            if graph_conflict {
                duplicate.graph_node = base_candidates[1].graph_node;
                expected[0].graph_node = None;
            } else {
                duplicate.semantic_features = base_candidates[1].semantic_features.clone();
                expected[0].semantic_features = None;
            }
            let mut tied = base_candidates.clone();
            tied.push(duplicate);
            let (forward, first_cache) = run(&tied);
            tied.reverse();
            let (reverse, second_cache) = run(&tied);
            assert_eq!(forward.stream.initial(), reverse.stream.initial());
            assert_eq!(forward.stream.terminal(), reverse.stream.terminal());
            let initial = forward.stream.initial().unwrap();
            assert_eq!(initial.candidates, expected);
            assert_eq!(
                initial.frame_digest,
                exec_forward.stream.initial().unwrap().frame_digest
            );
            assert!(matches!(
                forward.stream.terminal(),
                Some(RefinementTerminal::RefinementFailed(f))
                    if f.initial_preserved && f.drained && f.initial_frame_digest == initial.frame_digest
                        && matches!(f.reason, RefinementFailureReason::MixedGeneration { channel: "initial", .. })
            ));
            for unused in [first_cache, second_cache] {
                assert_eq!(unused.stats(), CacheStats::default());
            }
        }

        let Some(RefinementTerminal::Refined(refined)) = exec_forward.stream.terminal() else {
            panic!(
                "expected Refined terminal, got {:?}",
                exec_forward.stream.terminal()
            );
        };
        assert_eq!(refined.candidates.len(), 3);
        // Beta was rank 2 in Initial and promoted to rank 1 (+1 delta).
        assert_eq!(refined.candidates[0].candidate_id, b"src/beta.rs");
        assert_eq!(refined.candidates[0].explanation.initial_rank, 2);
        assert_eq!(refined.candidates[0].explanation.refined_rank, 1);
        assert_eq!(refined.candidates[0].explanation.rank_delta, 1);
        assert!(refined.candidates[0].explanation.graph_boost_q16 > 0);
        assert!(refined.candidates[0].explanation.semantic_boost_q16 > 0);
        assert_eq!(
            refined.candidates[0].explanation.final_score_q16,
            refined.candidates[0].explanation.initial_score_q16
                + refined.candidates[0].explanation.graph_boost_q16
                + refined.candidates[0].explanation.semantic_boost_q16
        );
        assert_eq!(
            refined.candidates[0].explanation.channels_applied,
            vec![
                RefinementChannel::InitialExact,
                RefinementChannel::GraphPpr,
                RefinementChannel::SemanticOffline,
            ]
        );
        assert!(refined.graph_witness.is_some());
        assert!(refined.statistical_evidence.is_some());
        assert!(refined.semantic_fallback.is_none());
        assert_eq!(
            refined.receipt.effect_class,
            EffectClass::AnswerAffectingExecution
        );
        assert!(!refined.receipt.served_from_cache);

        // A warm response must cross the same delivery checkpoint as a cold one.
        let cached_request = || RefinementRequest {
            identity: id.clone(),
            initial_candidates: &base_candidates,
            graph_input: Some(&graph),
            semantic_policy: SemanticModelPolicy::OfflinePureRust(SemanticRerankerSpec {
                reranker: &reranker,
                query_features: query_vec.clone(),
                policy_gate: PolicyGate::all_clear(),
                regime_config: None,
                statistical_evidence: healthy_evidence(PolicySelection::Candidate),
            }),
            authorizer: &AllowAllAuthorizer,
            options: RefinementOptions::default(),
        };
        let before = cache.stats();
        let stopped =
            RefinementPipeline::execute(cached_request(), Some(&mut cache), &mut |point| {
                point == CancellationPoint::BeforeFinalize
            })
            .expect("cancellation terminates the warm stream");
        assert_eq!(stopped.stream.initial(), exec_forward.stream.initial());
        assert!(matches!(
            stopped.stream.terminal(),
            Some(RefinementTerminal::RefinementFailed(f))
                if f.initial_preserved && f.drained
                    && f.initial_frame_digest == refined.initial_frame_digest
                    && f.statistical_evidence.is_none()
                    && f.reason == RefinementFailureReason::Cancelled {
                        at: CancellationPoint::BeforeFinalize,
                    }
        ));
        assert_eq!(cache.stats(), before);

        let cached_exec =
            RefinementPipeline::execute(cached_request(), Some(&mut cache), &mut |_| false)
                .expect("cached run");
        let Some(RefinementTerminal::Refined(cached_frame)) = cached_exec.stream.terminal() else {
            panic!("expected cached Refined");
        };
        assert!(cached_frame.receipt.served_from_cache);
        assert_eq!(cached_frame.candidates, refined.candidates);
        assert_eq!(cache.stats().hits, 1);
    }
}

#[test]
fn d10_lexical_first_no_model_and_disabled_policies_preserve_initial_and_emit_typed_fallback() {
    let rcr = test_rcr(20);
    let forge = test_digest(b"forge-20");
    let nodes = vec![
        GraphNodeId::new(1),
        GraphNodeId::new(2),
        GraphNodeId::new(3),
    ];
    let edges = vec![GraphEdge::new(GraphNodeId::new(1), GraphNodeId::new(2), 1)];
    let gbody = graph_body(rcr, forge, "code-deps", true, &nodes, &edges);
    let graph_gen = gbody.generation_id().expect("graph gen");
    let cands = fixture_candidates(GitHashAlgorithm::Sha256);

    // 1. No graph + default ADR-0006 LexicalFirstNoModel -> RefinementFailed(ModelAbsent), Initial intact.
    let id_no_graph = fixture_identity(rcr, forge, None, None);
    let exec = RefinementPipeline::execute(
        RefinementRequest {
            identity: id_no_graph,
            initial_candidates: &cands,
            graph_input: None,
            semantic_policy: SemanticModelPolicy::LexicalFirstNoModel,
            authorizer: &AllowAllAuthorizer,
            options: RefinementOptions::default(),
        },
        None,
        &mut |_| false,
    )
    .expect("executes");
    assert_eq!(exec.stream.initial().unwrap().candidates.len(), 3);
    assert!(matches!(
        exec.stream.terminal(),
        Some(RefinementTerminal::RefinementFailed(f))
            if f.initial_preserved
                && f.drained
                && f.reason == RefinementFailureReason::SemanticUnavailable {
                    reason: SemanticFallbackReason::ModelAbsent
                }
    ));

    // 2. With graph + default LexicalFirstNoModel -> Refined using graph PPR,
    //    carrying explicit semantic_fallback = Some(ModelAbsent).
    let graph = GraphRefinementInput {
        generation: gbody,
        directed: true,
        nodes,
        edges,
        pagerank: PageRankConfig::new(8, 850_000),
        resource_receipt_root: test_digest(b"rr"),
        weight: GraphRefinementWeight::default(),
    };
    let id_graph = fixture_identity(rcr, forge, Some(graph_gen), None);
    let exec_graph = RefinementPipeline::execute(
        RefinementRequest {
            identity: id_graph,
            initial_candidates: &cands,
            graph_input: Some(&graph),
            semantic_policy: SemanticModelPolicy::LexicalFirstNoModel,
            authorizer: &AllowAllAuthorizer,
            options: RefinementOptions::default(),
        },
        None,
        &mut |_| false,
    )
    .expect("graph-only refinement executes");
    let Some(RefinementTerminal::Refined(refined)) = exec_graph.stream.terminal() else {
        panic!("expected Refined with graph + semantic fallback");
    };
    assert_eq!(
        refined.semantic_fallback,
        Some(SemanticFallbackReason::ModelAbsent)
    );
    assert!(refined.graph_witness.is_some());

    // 3. Disabled policy without graph emits typed DisabledByPolicy while keeping Initial.
    let id_disabled = fixture_identity(rcr, forge, None, None);
    let exec_disabled = RefinementPipeline::execute(
        RefinementRequest {
            identity: id_disabled,
            initial_candidates: &cands,
            graph_input: None,
            semantic_policy: SemanticModelPolicy::Disabled,
            authorizer: &AllowAllAuthorizer,
            options: RefinementOptions::default(),
        },
        None,
        &mut |_| false,
    )
    .expect("disabled executes");
    assert!(matches!(
        exec_disabled.stream.terminal(),
        Some(RefinementTerminal::RefinementFailed(f))
            if f.initial_preserved
                && f.reason == RefinementFailureReason::SemanticUnavailable {
                    reason: SemanticFallbackReason::DisabledByPolicy
                }
    ));
}

#[test]
fn d10_offline_manifest_refuses_network_uris_unsupported_targets_corrupt_digests_and_malformed_weights()
 {
    let rcr = test_rcr(30);
    let forge = test_digest(b"forge-30");
    let sem_gen = test_gen_id(31);
    let id = fixture_identity(rcr, forge, None, Some(sem_gen));
    let cands = fixture_candidates(GitHashAlgorithm::Sha256);
    let q = SemanticFeatureVector::new([(0, 65_536)], 8);

    // 1. Network URI download forbidden (`ADR-0006` offline-only).
    let net_reranker = build_reranker(
        sem_gen,
        rcr,
        forge,
        "linux-x86-64",
        Some("https://example.invalid/model.bin".into()),
        false,
    );
    let exec = RefinementPipeline::execute(
        RefinementRequest {
            identity: id.clone(),
            initial_candidates: &cands,
            graph_input: None,
            semantic_policy: SemanticModelPolicy::OfflinePureRust(SemanticRerankerSpec {
                reranker: &net_reranker,
                query_features: q.clone(),
                policy_gate: PolicyGate::all_clear(),
                regime_config: None,
                statistical_evidence: healthy_evidence(PolicySelection::Candidate),
            }),
            authorizer: &AllowAllAuthorizer,
            options: RefinementOptions::default(),
        },
        None,
        &mut |_| false,
    )
    .expect("exec");
    assert!(matches!(
        exec.stream.terminal(),
        Some(RefinementTerminal::RefinementFailed(f))
            if f.initial_preserved
                && matches!(
                    f.reason,
                    RefinementFailureReason::SemanticUnavailable {
                        reason: SemanticFallbackReason::NetworkDownloadForbidden { .. }
                    }
                )
    ));

    // 2. Unsupported target (artifact only supports wasm32-unknown, profile is linux-x86-64).
    let wrong_target = build_reranker(sem_gen, rcr, forge, "wasm32-unknown", None, false);
    let exec_target = RefinementPipeline::execute(
        RefinementRequest {
            identity: id.clone(),
            initial_candidates: &cands,
            graph_input: None,
            semantic_policy: SemanticModelPolicy::OfflinePureRust(SemanticRerankerSpec {
                reranker: &wrong_target,
                query_features: q.clone(),
                policy_gate: PolicyGate::all_clear(),
                regime_config: None,
                statistical_evidence: healthy_evidence(PolicySelection::Candidate),
            }),
            authorizer: &AllowAllAuthorizer,
            options: RefinementOptions::default(),
        },
        None,
        &mut |_| false,
    )
    .expect("exec");
    assert!(matches!(
        exec_target.stream.terminal(),
        Some(RefinementTerminal::RefinementFailed(f))
            if f.initial_preserved
                && matches!(
                    f.reason,
                    RefinementFailureReason::SemanticUnavailable {
                        reason: SemanticFallbackReason::UnsupportedTarget { .. }
                    }
                )
    ));

    // 3. Corrupt artifact digest mismatch.
    let corrupt = build_reranker(sem_gen, rcr, forge, "linux-x86-64", None, true);
    let exec_corrupt = RefinementPipeline::execute(
        RefinementRequest {
            identity: id.clone(),
            initial_candidates: &cands,
            graph_input: None,
            semantic_policy: SemanticModelPolicy::OfflinePureRust(SemanticRerankerSpec {
                reranker: &corrupt,
                query_features: q.clone(),
                policy_gate: PolicyGate::all_clear(),
                regime_config: None,
                statistical_evidence: healthy_evidence(PolicySelection::Candidate),
            }),
            authorizer: &AllowAllAuthorizer,
            options: RefinementOptions::default(),
        },
        None,
        &mut |_| false,
    )
    .expect("exec");
    assert!(matches!(
        exec_corrupt.stream.terminal(),
        Some(RefinementTerminal::RefinementFailed(f))
            if f.initial_preserved
                && f.reason
                    == RefinementFailureReason::SemanticUnavailable {
                        reason: SemanticFallbackReason::ArtifactDigestMismatch
                    }
    ));

    // 4. Malformed artifact (empty weights / out-of-range dimension).
    let mut bad_manifest = corrupt.manifest().clone();
    bad_manifest.feature_dim = 2;
    let mut bad_weights = BTreeMap::new();
    bad_weights.insert(9_u16, 100);
    bad_manifest.artifact_digest =
        SparseIntegerReranker::canonical_artifact_digest(2, 1000, &bad_weights).unwrap();
    let malformed = SparseIntegerReranker::new(bad_manifest, bad_weights, 1000);
    let exec_malformed = RefinementPipeline::execute(
        RefinementRequest {
            identity: id,
            initial_candidates: &cands,
            graph_input: None,
            semantic_policy: SemanticModelPolicy::OfflinePureRust(SemanticRerankerSpec {
                reranker: &malformed,
                query_features: q,
                policy_gate: PolicyGate::all_clear(),
                regime_config: None,
                statistical_evidence: healthy_evidence(PolicySelection::Candidate),
            }),
            authorizer: &AllowAllAuthorizer,
            options: RefinementOptions::default(),
        },
        None,
        &mut |_| false,
    )
    .expect("exec");
    assert!(matches!(
        exec_malformed.stream.terminal(),
        Some(RefinementTerminal::RefinementFailed(f))
            if f.initial_preserved
                && matches!(
                    f.reason,
                    RefinementFailureReason::SemanticUnavailable {
                        reason: SemanticFallbackReason::MalformedArtifact { .. }
                    }
                )
    ));
}

#[test]
fn statistical_regime_drift_and_every_fallback_trigger_selects_deterministic_fallback() {
    let rcr = test_rcr(40);
    let forge = test_digest(b"forge-40");
    let sem_gen = test_gen_id(41);
    let id = fixture_identity(rcr, forge, None, Some(sem_gen));
    let cands = fixture_candidates(GitHashAlgorithm::Sha256);
    let reranker = build_reranker(sem_gen, rcr, forge, "linux-x86-64", None, false);
    let q = SemanticFeatureVector::new([(0, 65_536)], 8);

    // Trigger a genuine CUSUM upward shift alarm via fgit-statistics.
    let mut detector = Cusum::new(CusumConfig {
        target: 1_000,
        slack: 100,
        threshold: 500,
        max_deviation: 2_000,
        max_observations: 100,
    })
    .expect("valid cusum");
    let mut shift = None;
    for _ in 0..4 {
        shift = detector.observe(1_400);
    }
    assert_eq!(shift, Some(Shift::Upward));

    // Verify all 5 FallbackTriggers fail closed to deterministic fallback,
    // preserving Initial and attaching StatisticalEvidenceBody with the exact trigger.
    for trigger in FallbackTrigger::ALL {
        let mut gate = PolicyGate::all_clear();
        gate.set(trigger);
        let mut evidence = healthy_evidence(PolicySelection::Candidate);
        evidence.regime = RegimeBinding::from_detector(2, &detector);
        let exec = RefinementPipeline::execute(
            RefinementRequest {
                identity: id.clone(),
                initial_candidates: &cands,
                graph_input: None,
                semantic_policy: SemanticModelPolicy::OfflinePureRust(SemanticRerankerSpec {
                    reranker: &reranker,
                    query_features: q.clone(),
                    policy_gate: gate,
                    regime_config: None,
                    statistical_evidence: evidence,
                }),
                authorizer: &AllowAllAuthorizer,
                options: RefinementOptions::default(),
            },
            None,
            &mut |_| false,
        )
        .expect("fallback executes");
        assert_eq!(exec.stream.initial().unwrap().candidates.len(), 3);
        let Some(RefinementTerminal::RefinementFailed(failed)) = exec.stream.terminal() else {
            panic!("expected RefinementFailed for {trigger:?}");
        };
        assert!(failed.initial_preserved);
        assert_eq!(
            failed.reason,
            RefinementFailureReason::RegimeDrift { trigger }
        );
        assert_eq!(
            failed.statistical_evidence.as_ref().map(|e| e.policy),
            Some(PolicySelection::Fallback(trigger))
        );
    }
}

#[test]
fn cancellation_at_every_channel_and_merge_step_drains_cleanly_skips_cache_and_preserves_initial() {
    struct CountingAuthorizer {
        candidate_calls: AtomicUsize,
        node_calls: AtomicUsize,
    }
    impl CandidateAuthorizer for CountingAuthorizer {
        fn authorizes_candidate(
            &self,
            _scope: &TenantAuthorizationScope,
            _candidate_id: &[u8],
            _blob_id: GitOid,
        ) -> bool {
            self.candidate_calls.fetch_add(1, Ordering::Relaxed);
            true
        }
        fn authorizes_graph_node(
            &self,
            _scope: &TenantAuthorizationScope,
            _node: GraphNodeId,
        ) -> bool {
            self.node_calls.fetch_add(1, Ordering::Relaxed);
            true
        }
    }

    let rcr = test_rcr(50);
    let forge = test_digest(b"forge-50");
    let nodes = vec![
        GraphNodeId::new(1),
        GraphNodeId::new(2),
        GraphNodeId::new(3),
    ];
    let edges = vec![GraphEdge::new(GraphNodeId::new(1), GraphNodeId::new(2), 1)];
    let gbody = graph_body(rcr, forge, "code-deps", true, &nodes, &edges);
    let graph_gen = gbody.generation_id().expect("graph gen");
    let sem_gen = test_gen_id(51);
    let id = fixture_identity(rcr, forge, Some(graph_gen), Some(sem_gen));
    let cands = fixture_candidates(GitHashAlgorithm::Sha256);
    let graph = GraphRefinementInput {
        generation: gbody,
        directed: true,
        nodes,
        edges,
        pagerank: PageRankConfig::new(8, 850_000),
        resource_receipt_root: test_digest(b"rr"),
        weight: GraphRefinementWeight::default(),
    };
    let reranker = build_reranker(sem_gen, rcr, forge, "linux-x86-64", None, false);
    let q = SemanticFeatureVector::new([(0, 65_536)], 8);

    let all_points = [
        CancellationPoint::BeforeAuthorize,
        CancellationPoint::DuringAuthorize,
        CancellationPoint::BeforeGraphChannel,
        CancellationPoint::AfterGraphChannel,
        CancellationPoint::BeforeSemanticChannel,
        CancellationPoint::AfterSemanticChannel,
        CancellationPoint::DuringMerge,
        CancellationPoint::BeforeFinalize,
    ];

    let mut cache = TenantScopedRefinementCache::new(8, 64 * 1024);
    for target_point in all_points {
        let auth = CountingAuthorizer {
            candidate_calls: AtomicUsize::new(0),
            node_calls: AtomicUsize::new(0),
        };
        let exec = RefinementPipeline::execute(
            RefinementRequest {
                identity: id.clone(),
                initial_candidates: &cands,
                graph_input: Some(&graph),
                semantic_policy: SemanticModelPolicy::OfflinePureRust(SemanticRerankerSpec {
                    reranker: &reranker,
                    query_features: q.clone(),
                    policy_gate: PolicyGate::all_clear(),
                    regime_config: None,
                    statistical_evidence: healthy_evidence(PolicySelection::Candidate),
                }),
                authorizer: &auth,
                options: RefinementOptions::default(),
            },
            Some(&mut cache),
            &mut |point| point == target_point,
        )
        .expect("cancelled execution completes cleanly");

        match target_point {
            CancellationPoint::BeforeAuthorize | CancellationPoint::DuringAuthorize => {
                // Early cancellation short-circuits BEFORE candidate authorization!
                assert_eq!(auth.candidate_calls.load(Ordering::Relaxed), 0);
                assert_eq!(auth.node_calls.load(Ordering::Relaxed), 0);
                assert_eq!(exec.stream.initial().unwrap().candidates.len(), 0);
            }
            CancellationPoint::BeforeGraphChannel => {
                // Candidates authorized; graph projection cancelled BEFORE node auth!
                assert_eq!(auth.candidate_calls.load(Ordering::Relaxed), 3);
                assert_eq!(auth.node_calls.load(Ordering::Relaxed), 0);
                assert_eq!(exec.stream.initial().unwrap().candidates.len(), 3);
            }
            _ => {
                // Initial is always preserved intact after authorization completes.
                assert_eq!(exec.stream.initial().unwrap().candidates.len(), 3);
            }
        }
        assert_eq!(
            cache.stats().entries,
            0,
            "cancellation at {target_point:?} must never pollute the cache"
        );
        assert!(matches!(
            exec.stream.terminal(),
            Some(RefinementTerminal::RefinementFailed(f))
                if f.initial_preserved
                    && f.drained
                    && f.reason == RefinementFailureReason::Cancelled { at: target_point }
        ));
    }

    // Mid-loop cancellation during DuringAuthorize stops after exactly 1 candidate!
    let mid_auth = CountingAuthorizer {
        candidate_calls: AtomicUsize::new(0),
        node_calls: AtomicUsize::new(0),
    };
    let mut during_seen = 0_usize;
    let mid_exec = RefinementPipeline::execute(
        RefinementRequest {
            identity: id,
            initial_candidates: &cands,
            graph_input: Some(&graph),
            semantic_policy: SemanticModelPolicy::OfflinePureRust(SemanticRerankerSpec {
                reranker: &reranker,
                query_features: q,
                policy_gate: PolicyGate::all_clear(),
                regime_config: None,
                statistical_evidence: healthy_evidence(PolicySelection::Candidate),
            }),
            authorizer: &mid_auth,
            options: RefinementOptions::default(),
        },
        Some(&mut cache),
        &mut |point| {
            if point == CancellationPoint::DuringAuthorize {
                during_seen += 1;
                during_seen >= 2
            } else {
                false
            }
        },
    )
    .expect("mid-loop DuringAuthorize cancel drains cleanly");
    assert_eq!(mid_auth.candidate_calls.load(Ordering::Relaxed), 1);
    assert_eq!(mid_auth.node_calls.load(Ordering::Relaxed), 0);
    assert_eq!(mid_exec.stream.initial().unwrap().candidates.len(), 1);
    assert_eq!(cache.stats().entries, 0);
    assert!(matches!(
        mid_exec.stream.terminal(),
        Some(RefinementTerminal::RefinementFailed(f))
            if f.initial_preserved
                && f.drained
                && f.reason == RefinementFailureReason::Cancelled {
                    at: CancellationPoint::DuringAuthorize
                }
    ));
}

#[test]
fn budget_exhaustion_is_typed_across_candidates_graph_fanout_tokens_memory_and_work_units() {
    let rcr = test_rcr(60);
    let forge = test_digest(b"forge-60");
    let nodes = vec![
        GraphNodeId::new(1),
        GraphNodeId::new(2),
        GraphNodeId::new(3),
    ];
    let edges = vec![
        GraphEdge::new(GraphNodeId::new(1), GraphNodeId::new(2), 1),
        GraphEdge::new(GraphNodeId::new(1), GraphNodeId::new(3), 1),
    ];
    let gbody = graph_body(rcr, forge, "code-deps", true, &nodes, &edges);
    let graph_gen = gbody.generation_id().expect("graph gen");
    let sem_gen = test_gen_id(61);
    let cands = fixture_candidates(GitHashAlgorithm::Sha256);
    let reranker = build_reranker(sem_gen, rcr, forge, "linux-x86-64", None, false);
    let q = SemanticFeatureVector::new([(0, 65_536)], 8);
    let graph = GraphRefinementInput {
        generation: gbody,
        directed: true,
        nodes,
        edges,
        pagerank: PageRankConfig::new(8, 850_000),
        resource_receipt_root: test_digest(b"rr"),
        weight: GraphRefinementWeight::default(),
    };

    type BudgetCase<'a> = (&'a str, fn(&mut RefinementBudget), BudgetDimension);
    let cases: [BudgetCase<'_>; 5] = [
        (
            "candidates",
            |b| b.max_candidates = 2,
            BudgetDimension::Candidates,
        ),
        (
            "graph_fanout",
            |b| b.max_graph_fanout = 1,
            BudgetDimension::GraphFanout,
        ),
        (
            "model_tokens",
            |b| b.max_model_tokens = 10,
            BudgetDimension::ModelTokens,
        ),
        (
            "memory_bytes",
            |b| b.max_memory_bytes = 300,
            BudgetDimension::MemoryBytes,
        ),
        (
            "work_units",
            |b| b.max_work_units = 2,
            BudgetDimension::WorkUnits,
        ),
    ];

    for (name, tighten, expected_dim) in cases {
        let mut id = fixture_identity(rcr, forge, Some(graph_gen), Some(sem_gen));
        tighten(&mut id.budget);
        let exec = RefinementPipeline::execute(
            RefinementRequest {
                identity: id,
                initial_candidates: &cands,
                graph_input: Some(&graph),
                semantic_policy: SemanticModelPolicy::OfflinePureRust(SemanticRerankerSpec {
                    reranker: &reranker,
                    query_features: q.clone(),
                    policy_gate: PolicyGate::all_clear(),
                    regime_config: None,
                    statistical_evidence: healthy_evidence(PolicySelection::Candidate),
                }),
                authorizer: &AllowAllAuthorizer,
                options: RefinementOptions::default(),
            },
            None,
            &mut |_| false,
        )
        .expect("budget check executes");
        assert!(
            matches!(
                exec.stream.terminal(),
                Some(RefinementTerminal::RefinementFailed(f))
                    if f.initial_preserved
                        && matches!(
                            f.reason,
                            RefinementFailureReason::BudgetExceeded { dimension, .. }
                                if dimension == expected_dim
                        )
            ),
            "case {name}: expected BudgetExceeded({expected_dim:?}), got {:?}",
            exec.stream.terminal()
        );
    }
}

#[test]
fn planted_authorization_leak_metamorphic_invariance_and_tenant_scoped_cache_isolation() {
    let rcr = test_rcr(70);
    let forge = test_digest(b"forge-70");
    let sem_gen = test_gen_id(71);
    let reranker = build_reranker(sem_gen, rcr, forge, "linux-x86-64", None, false);
    let q = SemanticFeatureVector::new([(0, 65_536), (1, 65_536)], 8);

    // Baseline world: ONLY authorized candidates + authorized graph nodes/edges.
    let clean_cands = fixture_candidates(GitHashAlgorithm::Sha256);
    let clean_nodes = vec![
        GraphNodeId::new(1),
        GraphNodeId::new(2),
        GraphNodeId::new(3),
    ];
    let clean_edges = vec![GraphEdge::new(GraphNodeId::new(1), GraphNodeId::new(2), 1)];
    let clean_gbody = graph_body(rcr, forge, "code-deps", true, &clean_nodes, &clean_edges);
    let clean_graph_gen = clean_gbody.generation_id().expect("clean graph gen");
    let id_clean = fixture_identity(rcr, forge, Some(clean_graph_gen), Some(sem_gen));
    let clean_graph = GraphRefinementInput {
        generation: clean_gbody,
        directed: true,
        nodes: clean_nodes,
        edges: clean_edges,
        pagerank: PageRankConfig::new(16, 850_000),
        resource_receipt_root: test_digest(b"rr"),
        weight: GraphRefinementWeight::default(),
    };

    // Planted secret world: adds an unauthorized secret candidate at rank 1 with
    // huge score & huge semantic features, PLUS unauthorized secret graph hubs
    // (nodes 99 & 100) pointing directly into authorized node 3, committed under
    // its own authentic generation body roots!
    let mut secret_cands = clean_cands.clone();
    secret_cands.insert(
        0,
        InitialCandidate {
            candidate_id: b"private/secret.rs".to_vec(),
            blob_id: test_oid(GitHashAlgorithm::Sha256, b"top-secret"),
            initial_rank: 1,
            initial_score_q16: 999_999,
            graph_node: Some(GraphNodeId::new(99)),
            semantic_features: Some(SemanticFeatureVector::new(
                [(0, 999_999), (1, 999_999)],
                500,
            )),
        },
    );
    let secret_nodes = vec![
        GraphNodeId::new(1),
        GraphNodeId::new(2),
        GraphNodeId::new(3),
        GraphNodeId::new(99),
        GraphNodeId::new(100),
    ];
    let secret_edges = vec![
        GraphEdge::new(GraphNodeId::new(1), GraphNodeId::new(2), 1),
        // Planted unauthorized edges that WOULD boost node 3 if filtered post-PPR!
        GraphEdge::new(GraphNodeId::new(99), GraphNodeId::new(3), 1),
        GraphEdge::new(GraphNodeId::new(100), GraphNodeId::new(3), 1),
        GraphEdge::new(GraphNodeId::new(99), GraphNodeId::new(100), 1),
    ];
    let secret_gbody = graph_body(rcr, forge, "code-deps", true, &secret_nodes, &secret_edges);
    let secret_graph_gen = secret_gbody.generation_id().expect("secret graph gen");
    let id_secret = fixture_identity(rcr, forge, Some(secret_graph_gen), Some(sem_gen));
    let secret_graph = GraphRefinementInput {
        generation: secret_gbody,
        directed: true,
        nodes: secret_nodes,
        edges: secret_edges,
        pagerank: PageRankConfig::new(16, 850_000),
        resource_receipt_root: test_digest(b"rr"),
        weight: GraphRefinementWeight::default(),
    };

    let authorizer = ScopedAuthorizer {
        denied_paths: BTreeSet::from([b"private/secret.rs".to_vec()]),
        denied_nodes: BTreeSet::from([GraphNodeId::new(99), GraphNodeId::new(100)]),
    };

    let mut cache_clean = TenantScopedRefinementCache::new(8, 64 * 1024);
    let exec_clean = RefinementPipeline::execute(
        RefinementRequest {
            identity: id_clean.clone(),
            initial_candidates: &clean_cands,
            graph_input: Some(&clean_graph),
            semantic_policy: SemanticModelPolicy::OfflinePureRust(SemanticRerankerSpec {
                reranker: &reranker,
                query_features: q.clone(),
                policy_gate: PolicyGate::all_clear(),
                regime_config: None,
                statistical_evidence: healthy_evidence(PolicySelection::Candidate),
            }),
            authorizer: &authorizer,
            options: RefinementOptions::default(),
        },
        Some(&mut cache_clean),
        &mut |_| false,
    )
    .expect("clean run");

    let exec_with_secrets = RefinementPipeline::execute(
        RefinementRequest {
            identity: id_secret,
            initial_candidates: &secret_cands,
            graph_input: Some(&secret_graph),
            semantic_policy: SemanticModelPolicy::OfflinePureRust(SemanticRerankerSpec {
                reranker: &reranker,
                query_features: q.clone(),
                policy_gate: PolicyGate::all_clear(),
                regime_config: None,
                statistical_evidence: healthy_evidence(PolicySelection::Candidate),
            }),
            authorizer: &authorizer,
            options: RefinementOptions::default(),
        },
        None,
        &mut |_| false,
    )
    .expect("secret-planted run");

    // Metamorphic zero-leak proof: Initial candidates & contiguous ranks,
    // refined scores & explanations, GraphDecisionWitness (authorized vertex/edge
    // counts, observed_operations, and result_root), statistical evidence,
    // AND AdvisoryRefinementReceipt (work_units_consumed, memory_bytes_used) are
    // BIT-FOR-BIT IDENTICAL across clean and secret-planted worlds!
    // (`graph_generation_ids` and `decision_path_root` intentionally bind each
    // world's authentic `GraphGenerationId`, whose roots commit to the complete
    // unprojected graph before authorization projection.)
    assert_eq!(
        exec_clean.stream.initial().unwrap().candidates,
        exec_with_secrets.stream.initial().unwrap().candidates
    );
    let Some(RefinementTerminal::Refined(clean_ref)) = exec_clean.stream.terminal() else {
        panic!("expected clean Refined");
    };
    let Some(RefinementTerminal::Refined(secret_ref)) = exec_with_secrets.stream.terminal() else {
        panic!("expected secret-filtered Refined");
    };
    assert_eq!(clean_ref.candidates, secret_ref.candidates);
    assert_eq!(
        clean_ref.statistical_evidence,
        secret_ref.statistical_evidence
    );
    assert_eq!(clean_ref.semantic_fallback, secret_ref.semantic_fallback);
    assert_eq!(clean_ref.receipt, secret_ref.receipt);
    let cw = clean_ref.graph_witness.as_ref().unwrap();
    let sw = secret_ref.graph_witness.as_ref().unwrap();
    assert_eq!(cw.graph_generation_ids, vec![clean_graph_gen]);
    assert_eq!(sw.graph_generation_ids, vec![secret_graph_gen]);
    assert_eq!(cw.vertices, 3);
    assert_eq!(cw.edges, 1);
    assert_eq!(cw.vertices, sw.vertices);
    assert_eq!(cw.edges, sw.edges);
    assert_eq!(cw.observed_operations, sw.observed_operations);
    assert_eq!(cw.result_root, sw.result_root);

    // Cross-tenant, cross-principal, and cross-scope cache lookups MUST miss!
    let mut other_tenant = id_clean.clone();
    other_tenant.capability_scope = scope(99, 2, 3, b"read-scope-a");
    let mut other_principal = id_clean.clone();
    other_principal.capability_scope = scope(1, 2, 99, b"read-scope-a");
    let mut other_scope = id_clean;
    other_scope.capability_scope = scope(1, 2, 3, b"read-scope-b");

    for isolated_id in [other_tenant, other_principal, other_scope] {
        let isolated_exec = RefinementPipeline::execute(
            RefinementRequest {
                identity: isolated_id,
                initial_candidates: &clean_cands,
                graph_input: Some(&clean_graph),
                semantic_policy: SemanticModelPolicy::OfflinePureRust(SemanticRerankerSpec {
                    reranker: &reranker,
                    query_features: q.clone(),
                    policy_gate: PolicyGate::all_clear(),
                    regime_config: None,
                    statistical_evidence: healthy_evidence(PolicySelection::Candidate),
                }),
                authorizer: &authorizer,
                options: RefinementOptions::default(),
            },
            Some(&mut cache_clean),
            &mut |_| false,
        )
        .expect("isolated run");
        let Some(RefinementTerminal::Refined(frame)) = isolated_exec.stream.terminal() else {
            panic!("expected Refined");
        };
        assert!(
            !frame.receipt.served_from_cache,
            "cross-tenant/principal/scope lookup must NEVER hit another scope's cache entry"
        );
    }
    assert_eq!(cache_clean.stats().hits, 0);
}

#[test]
fn planted_mixed_generation_channels_fail_closed_beside_exact_generation_permitted_twin() {
    let rcr_a = test_rcr(80);
    let rcr_b = test_rcr(81);
    let forge_a = test_digest(b"forge-a");
    let forge_b = test_digest(b"forge-b");
    let good_nodes = vec![
        GraphNodeId::new(1),
        GraphNodeId::new(2),
        GraphNodeId::new(3),
    ];
    let good_edges = vec![GraphEdge::new(GraphNodeId::new(1), GraphNodeId::new(2), 1)];
    let gbody_a = graph_body(rcr_a, forge_a, "code-deps", true, &good_nodes, &good_edges);
    let graph_gen_a = gbody_a.generation_id().expect("graph gen a");
    let sem_gen_a = test_gen_id(82);
    let sem_gen_b = test_gen_id(83);
    let cands = fixture_candidates(GitHashAlgorithm::Sha256);
    let q = SemanticFeatureVector::new([(0, 65_536)], 8);

    // 1. Graph channel from wrong RCR -> MixedGeneration (Initial preserved).
    let bad_rcr_nodes = vec![GraphNodeId::new(1), GraphNodeId::new(2)];
    let bad_rcr_edges = vec![GraphEdge::new(GraphNodeId::new(1), GraphNodeId::new(2), 1)];
    let wrong_rcr_gbody = graph_body(
        rcr_b,
        forge_a,
        "code-deps",
        true,
        &bad_rcr_nodes,
        &bad_rcr_edges,
    );
    let wrong_rcr_gen = wrong_rcr_gbody.generation_id().unwrap();
    let id_bad_rcr = fixture_identity(rcr_a, forge_a, Some(wrong_rcr_gen), None);
    let bad_graph_rcr = GraphRefinementInput {
        generation: wrong_rcr_gbody,
        directed: true,
        nodes: bad_rcr_nodes,
        edges: bad_rcr_edges,
        pagerank: PageRankConfig::new(8, 850_000),
        resource_receipt_root: test_digest(b"rr"),
        weight: GraphRefinementWeight::default(),
    };
    let exec_bad_rcr = RefinementPipeline::execute(
        RefinementRequest {
            identity: id_bad_rcr,
            initial_candidates: &cands,
            graph_input: Some(&bad_graph_rcr),
            semantic_policy: SemanticModelPolicy::LexicalFirstNoModel,
            authorizer: &AllowAllAuthorizer,
            options: RefinementOptions::default(),
        },
        None,
        &mut |_| false,
    )
    .expect("exec");
    assert!(matches!(
        exec_bad_rcr.stream.terminal(),
        Some(RefinementTerminal::RefinementFailed(f))
            if f.initial_preserved
                && matches!(f.reason, RefinementFailureReason::MixedGeneration { channel: "graph", .. })
    ));

    // 2. Semantic channel with mismatched generation ID -> MixedGeneration.
    let bad_sem = build_reranker(sem_gen_b, rcr_a, forge_a, "linux-x86-64", None, false);
    let id_bad_sem = fixture_identity(rcr_a, forge_a, None, Some(sem_gen_a));
    let exec_bad_sem = RefinementPipeline::execute(
        RefinementRequest {
            identity: id_bad_sem,
            initial_candidates: &cands,
            graph_input: None,
            semantic_policy: SemanticModelPolicy::OfflinePureRust(SemanticRerankerSpec {
                reranker: &bad_sem,
                query_features: q.clone(),
                policy_gate: PolicyGate::all_clear(),
                regime_config: None,
                statistical_evidence: healthy_evidence(PolicySelection::Candidate),
            }),
            authorizer: &AllowAllAuthorizer,
            options: RefinementOptions::default(),
        },
        None,
        &mut |_| false,
    )
    .expect("exec");
    assert!(matches!(
        exec_bad_sem.stream.terminal(),
        Some(RefinementTerminal::RefinementFailed(f))
            if f.initial_preserved
                && matches!(f.reason, RefinementFailureReason::MixedGeneration { channel: "semantic", .. })
    ));

    // 3. Semantic channel with mismatched forge position root -> MixedGeneration.
    let bad_forge_sem = build_reranker(sem_gen_a, rcr_a, forge_b, "linux-x86-64", None, false);
    let id_bad_forge = fixture_identity(rcr_a, forge_a, None, Some(sem_gen_a));
    let exec_bad_forge = RefinementPipeline::execute(
        RefinementRequest {
            identity: id_bad_forge,
            initial_candidates: &cands,
            graph_input: None,
            semantic_policy: SemanticModelPolicy::OfflinePureRust(SemanticRerankerSpec {
                reranker: &bad_forge_sem,
                query_features: q.clone(),
                policy_gate: PolicyGate::all_clear(),
                regime_config: None,
                statistical_evidence: healthy_evidence(PolicySelection::Candidate),
            }),
            authorizer: &AllowAllAuthorizer,
            options: RefinementOptions::default(),
        },
        None,
        &mut |_| false,
    )
    .expect("exec");
    assert!(matches!(
        exec_bad_forge.stream.terminal(),
        Some(RefinementTerminal::RefinementFailed(f))
            if f.initial_preserved
                && matches!(f.reason, RefinementFailureReason::MixedGeneration { channel: "semantic", .. })
    ));

    // 4. Permitted exact-generation twin succeeds cleanly.
    let good_sem = build_reranker(sem_gen_a, rcr_a, forge_a, "linux-x86-64", None, false);
    let good_graph = GraphRefinementInput {
        generation: gbody_a,
        directed: true,
        nodes: good_nodes,
        edges: good_edges,
        pagerank: PageRankConfig::new(8, 850_000),
        resource_receipt_root: test_digest(b"rr"),
        weight: GraphRefinementWeight::default(),
    };
    let good_id = fixture_identity(rcr_a, forge_a, Some(graph_gen_a), Some(sem_gen_a));
    let exec_good = RefinementPipeline::execute(
        RefinementRequest {
            identity: good_id,
            initial_candidates: &cands,
            graph_input: Some(&good_graph),
            semantic_policy: SemanticModelPolicy::OfflinePureRust(SemanticRerankerSpec {
                reranker: &good_sem,
                query_features: q,
                policy_gate: PolicyGate::all_clear(),
                regime_config: None,
                statistical_evidence: healthy_evidence(PolicySelection::Candidate),
            }),
            authorizer: &AllowAllAuthorizer,
            options: RefinementOptions::default(),
        },
        None,
        &mut |_| false,
    )
    .expect("exec");
    assert_eq!(exec_good.stream.phase(), StreamPhase::Refined);
}

#[test]
fn authority_promotion_is_refused_for_all_five_forbidden_targets() {
    for target in ForbiddenTarget::ALL {
        let refusal = check_forbidden_authority_target(target);
        assert_eq!(refusal, DecisionRefusal::ForbiddenTarget { target });
        assert_eq!(
            refuse_authority_promotion(ProposedTarget::Forbidden(target)),
            Err(DecisionRefusal::ForbiddenTarget { target })
        );
    }
    // Permitted advisory twin still resolves cleanly.
    assert_eq!(
        refuse_authority_promotion(ProposedTarget::PlanPreference),
        Ok(AdmissibleShape::PlanPreference)
    );
}

#[test]
fn hardening_covers_cache_eviction_undirected_edges_saturated_cusum_remote_uris_op_limit_and_required_semantic()
 {
    let rcr = test_rcr(90);
    let forge = test_digest(b"forge-90");
    let undirected_nodes = vec![
        GraphNodeId::new(1),
        GraphNodeId::new(2),
        GraphNodeId::new(3),
    ];
    let undirected_edges = vec![GraphEdge::new(GraphNodeId::new(1), GraphNodeId::new(2), 1)];
    let gbody = graph_body(
        rcr,
        forge,
        "undirected-deps",
        false,
        &undirected_nodes,
        &undirected_edges,
    );
    let graph_gen = gbody.generation_id().expect("graph gen");
    let sem_gen = test_gen_id(91);
    let cands = fixture_candidates(GitHashAlgorithm::Sha256);
    let q = SemanticFeatureVector::new([(0, 65_536)], 8);

    // 1. Undirected graph canonicalization: reversed duplicate edges (1,2) and
    //    (2,1) deduplicate identically to a single canonical edge (1,2) and
    //    share the exact same canonical edges_root.
    let undirected_clean = GraphRefinementInput {
        generation: gbody,
        directed: false,
        nodes: undirected_nodes,
        edges: undirected_edges,
        pagerank: PageRankConfig::new(8, 850_000),
        resource_receipt_root: test_digest(b"rr"),
        weight: GraphRefinementWeight::default(),
    };
    let undirected_reversed_dups = GraphRefinementInput {
        edges: vec![
            GraphEdge::new(GraphNodeId::new(2), GraphNodeId::new(1), 1),
            GraphEdge::new(GraphNodeId::new(1), GraphNodeId::new(2), 1),
        ],
        ..undirected_clean.clone()
    };
    let id_graph = fixture_identity(rcr, forge, Some(graph_gen), None);
    let exec_u1 = RefinementPipeline::execute(
        RefinementRequest {
            identity: id_graph.clone(),
            initial_candidates: &cands,
            graph_input: Some(&undirected_clean),
            semantic_policy: SemanticModelPolicy::LexicalFirstNoModel,
            authorizer: &AllowAllAuthorizer,
            options: RefinementOptions::default(),
        },
        None,
        &mut |_| false,
    )
    .expect("undirected clean");
    let exec_u2 = RefinementPipeline::execute(
        RefinementRequest {
            identity: id_graph.clone(),
            initial_candidates: &cands,
            graph_input: Some(&undirected_reversed_dups),
            semantic_policy: SemanticModelPolicy::LexicalFirstNoModel,
            authorizer: &AllowAllAuthorizer,
            options: RefinementOptions::default(),
        },
        None,
        &mut |_| false,
    )
    .expect("undirected reversed dups");
    assert_eq!(exec_u1.stream.terminal(), exec_u2.stream.terminal());

    // 2. GraphRefusal::OperationLimit maps to typed BudgetDimension::GraphOperations.
    let mut tight_ops = id_graph.clone();
    tight_ops.budget.max_graph_operations = 1;
    let exec_ops = RefinementPipeline::execute(
        RefinementRequest {
            identity: tight_ops,
            initial_candidates: &cands,
            graph_input: Some(&undirected_clean),
            semantic_policy: SemanticModelPolicy::LexicalFirstNoModel,
            authorizer: &AllowAllAuthorizer,
            options: RefinementOptions::default(),
        },
        None,
        &mut |_| false,
    )
    .expect("tight ops");
    assert!(matches!(
        exec_ops.stream.terminal(),
        Some(RefinementTerminal::RefinementFailed(f))
            if f.initial_preserved
                && matches!(
                    f.reason,
                    RefinementFailureReason::BudgetExceeded {
                        dimension: BudgetDimension::GraphOperations,
                        ..
                    }
                )
    ));

    // 3. require_semantic_channel=true refuses ModelAbsent even when graph succeeds.
    let exec_req_sem = RefinementPipeline::execute(
        RefinementRequest {
            identity: id_graph.clone(),
            initial_candidates: &cands,
            graph_input: Some(&undirected_clean),
            semantic_policy: SemanticModelPolicy::LexicalFirstNoModel,
            authorizer: &AllowAllAuthorizer,
            options: RefinementOptions {
                allow_graph_only_refinement: true,
                require_semantic_channel: true,
            },
        },
        None,
        &mut |_| false,
    )
    .expect("required semantic");
    assert!(matches!(
        exec_req_sem.stream.terminal(),
        Some(RefinementTerminal::RefinementFailed(f))
            if f.initial_preserved
                && f.reason
                    == RefinementFailureReason::SemanticUnavailable {
                        reason: SemanticFallbackReason::ModelAbsent
                    }
    ));

    // 4. RegimeBinding::saturated=true automatically selects NumericBoundViolation
    //    even if the caller left PolicyGate::all_clear().
    let reranker = build_reranker(sem_gen, rcr, forge, "linux-x86-64", None, false);
    let mut sat_evidence = healthy_evidence(PolicySelection::Candidate);
    sat_evidence.regime.saturated = true;
    let id_sem = fixture_identity(rcr, forge, None, Some(sem_gen));
    let exec_sat = RefinementPipeline::execute(
        RefinementRequest {
            identity: id_sem.clone(),
            initial_candidates: &cands,
            graph_input: None,
            semantic_policy: SemanticModelPolicy::OfflinePureRust(SemanticRerankerSpec {
                reranker: &reranker,
                query_features: q.clone(),
                policy_gate: PolicyGate::all_clear(),
                regime_config: None,
                statistical_evidence: sat_evidence,
            }),
            authorizer: &AllowAllAuthorizer,
            options: RefinementOptions::default(),
        },
        None,
        &mut |_| false,
    )
    .expect("saturated regime");
    assert!(matches!(
        exec_sat.stream.terminal(),
        Some(RefinementTerminal::RefinementFailed(f))
            if f.initial_preserved
                && f.reason
                    == RefinementFailureReason::RegimeDrift {
                        trigger: FallbackTrigger::NumericBoundViolation
                    }
    ));

    // 5. Additional forbidden remote URI forms fail closed (s3://, //host, file://remote).
    for uri in [
        "s3://bucket/model.bin",
        "//evil.invalid/model.bin",
        "file://remote-host/share/model.bin",
    ] {
        let remote = build_reranker(sem_gen, rcr, forge, "linux-x86-64", Some(uri.into()), false);
        let exec_uri = RefinementPipeline::execute(
            RefinementRequest {
                identity: id_sem.clone(),
                initial_candidates: &cands,
                graph_input: None,
                semantic_policy: SemanticModelPolicy::OfflinePureRust(SemanticRerankerSpec {
                    reranker: &remote,
                    query_features: q.clone(),
                    policy_gate: PolicyGate::all_clear(),
                    regime_config: None,
                    statistical_evidence: healthy_evidence(PolicySelection::Candidate),
                }),
                authorizer: &AllowAllAuthorizer,
                options: RefinementOptions::default(),
            },
            None,
            &mut |_| false,
        )
        .expect("remote uri check");
        assert!(
            matches!(
                exec_uri.stream.terminal(),
                Some(RefinementTerminal::RefinementFailed(f))
                    if matches!(
                        f.reason,
                        RefinementFailureReason::SemanticUnavailable {
                            reason: SemanticFallbackReason::NetworkDownloadForbidden { .. }
                        }
                    )
            ),
            "URI {uri} must fail closed as NetworkDownloadForbidden"
        );
    }

    // 6. TenantScopedRefinementCache deterministic FIFO eviction + zero-cap no-op.
    let mut noop_cache = TenantScopedRefinementCache::new(0, 0);
    let mut bounded_cache = TenantScopedRefinementCache::new(2, 64 * 1024);
    for query_tag in [b"q1".as_slice(), b"q2".as_slice(), b"q3".as_slice()] {
        let mut qid = id_graph.clone();
        qid.query_digest = test_digest(query_tag);
        let _ = RefinementPipeline::execute(
            RefinementRequest {
                identity: qid.clone(),
                initial_candidates: &cands,
                graph_input: Some(&undirected_clean),
                semantic_policy: SemanticModelPolicy::LexicalFirstNoModel,
                authorizer: &AllowAllAuthorizer,
                options: RefinementOptions::default(),
            },
            Some(&mut noop_cache),
            &mut |_| false,
        )
        .expect("noop cache exec");
        let _ = RefinementPipeline::execute(
            RefinementRequest {
                identity: qid,
                initial_candidates: &cands,
                graph_input: Some(&undirected_clean),
                semantic_policy: SemanticModelPolicy::LexicalFirstNoModel,
                authorizer: &AllowAllAuthorizer,
                options: RefinementOptions::default(),
            },
            Some(&mut bounded_cache),
            &mut |_| false,
        )
        .expect("bounded cache exec");
    }
    assert_eq!(noop_cache.stats().entries, 0);
    assert_eq!(bounded_cache.stats().entries, 2);
    assert_eq!(bounded_cache.stats().evictions, 1);

    // Oldest entry (q1) was evicted -> miss; q3 is still cached -> hit!
    let mut q3_id = id_graph.clone();
    q3_id.query_digest = test_digest(b"q3");
    let hit_exec = RefinementPipeline::execute(
        RefinementRequest {
            identity: q3_id.clone(),
            initial_candidates: &cands,
            graph_input: Some(&undirected_clean),
            semantic_policy: SemanticModelPolicy::LexicalFirstNoModel,
            authorizer: &AllowAllAuthorizer,
            options: RefinementOptions::default(),
        },
        Some(&mut bounded_cache),
        &mut |_| false,
    )
    .expect("q3 cache hit");
    assert!(matches!(
        hit_exec.stream.terminal(),
        Some(RefinementTerminal::Refined(frame)) if frame.receipt.served_from_cache
    ));

    // 7. Cache-key soundness: changing options (require_semantic_channel),
    //    semantic policy (Disabled vs LexicalFirstNoModel), or graph weight
    //    MUST NEVER falsely hit the cached q3 entry!
    let req_sem_miss = RefinementPipeline::execute(
        RefinementRequest {
            identity: q3_id.clone(),
            initial_candidates: &cands,
            graph_input: Some(&undirected_clean),
            semantic_policy: SemanticModelPolicy::LexicalFirstNoModel,
            authorizer: &AllowAllAuthorizer,
            options: RefinementOptions {
                allow_graph_only_refinement: true,
                require_semantic_channel: true,
            },
        },
        Some(&mut bounded_cache),
        &mut |_| false,
    )
    .expect("required semantic misses cache and fails closed");
    assert!(matches!(
        req_sem_miss.stream.terminal(),
        Some(RefinementTerminal::RefinementFailed(f))
            if f.reason
                == RefinementFailureReason::SemanticUnavailable {
                    reason: SemanticFallbackReason::ModelAbsent
                }
    ));

    let disabled_miss = RefinementPipeline::execute(
        RefinementRequest {
            identity: q3_id.clone(),
            initial_candidates: &cands,
            graph_input: Some(&undirected_clean),
            semantic_policy: SemanticModelPolicy::Disabled,
            authorizer: &AllowAllAuthorizer,
            options: RefinementOptions::default(),
        },
        Some(&mut bounded_cache),
        &mut |_| false,
    )
    .expect("disabled policy misses cache");
    assert!(matches!(
        disabled_miss.stream.terminal(),
        Some(RefinementTerminal::Refined(frame))
            if !frame.receipt.served_from_cache
                && frame.semantic_fallback == Some(SemanticFallbackReason::DisabledByPolicy)
    ));

    let mut heavier_graph = undirected_clean;
    heavier_graph.weight = GraphRefinementWeight { multiplier: 5 };
    let weight_miss = RefinementPipeline::execute(
        RefinementRequest {
            identity: q3_id,
            initial_candidates: &cands,
            graph_input: Some(&heavier_graph),
            semantic_policy: SemanticModelPolicy::LexicalFirstNoModel,
            authorizer: &AllowAllAuthorizer,
            options: RefinementOptions::default(),
        },
        Some(&mut bounded_cache),
        &mut |_| false,
    )
    .expect("heavier graph weight misses cache");
    assert!(matches!(
        weight_miss.stream.terminal(),
        Some(RefinementTerminal::Refined(frame)) if !frame.receipt.served_from_cache
    ));

    // 8. Protocol automaton refuses a RefinedFrame claiming CanonicalStateAffecting effect class.
    let mut proto_stream = ProgressiveRefinementStream::new();
    let initial = InitialFrame::build(id_graph.clone(), cands).expect("initial");
    let init_digest = initial.frame_digest;
    proto_stream.emit_initial(initial).expect("emit initial");
    let bad_refined = RefinedFrame {
        identity: id_graph,
        initial_frame_digest: init_digest,
        candidates: Vec::new(),
        graph_witness: None,
        statistical_evidence: None,
        semantic_fallback: None,
        receipt: AdvisoryRefinementReceipt {
            effect_class: EffectClass::CanonicalStateAffecting,
            tie_break_policy: REFINEMENT_TIE_BREAK_POLICY,
            arithmetic_profile: REFINEMENT_ARITHMETIC_PROFILE,
            served_from_cache: false,
            work_units_consumed: 0,
            memory_bytes_used: 0,
        },
    };
    assert_eq!(
        proto_stream.emit_refined(bad_refined),
        Err(RefinementProtocolError::ForbiddenAuthorityPromotion)
    );
}

#[test]
fn cross_authorization_cache_isolation_prevents_stale_hits_after_graph_node_revocation() {
    let rcr = test_rcr(101);
    let forge = test_digest(b"forge-101");
    let nodes = vec![
        GraphNodeId::new(1),
        GraphNodeId::new(2),
        GraphNodeId::new(3),
    ];
    let edges = vec![
        GraphEdge::new(GraphNodeId::new(1), GraphNodeId::new(2), 1),
        GraphEdge::new(GraphNodeId::new(3), GraphNodeId::new(2), 1),
    ];
    let gbody = graph_body(rcr, forge, "code-deps", true, &nodes, &edges);
    let graph_gen = gbody.generation_id().expect("graph gen");
    let id = fixture_identity(rcr, forge, Some(graph_gen), None);
    let cands = fixture_candidates(GitHashAlgorithm::Sha256);
    let graph = GraphRefinementInput {
        generation: gbody,
        directed: true,
        nodes,
        edges,
        pagerank: PageRankConfig::new(16, 850_000),
        resource_receipt_root: test_digest(b"rr-101"),
        weight: GraphRefinementWeight { multiplier: 2 },
    };

    let mut cache = TenantScopedRefinementCache::new(8, 64 * 1024);

    // Authorizer A allows all graph nodes {1, 2, 3}.
    let auth_a = ScopedAuthorizer {
        denied_paths: BTreeSet::new(),
        denied_nodes: BTreeSet::new(),
    };
    let run_a1 = RefinementPipeline::execute(
        RefinementRequest {
            identity: id.clone(),
            initial_candidates: &cands,
            graph_input: Some(&graph),
            semantic_policy: SemanticModelPolicy::LexicalFirstNoModel,
            authorizer: &auth_a,
            options: RefinementOptions::default(),
        },
        Some(&mut cache),
        &mut |_| false,
    )
    .expect("run A1");
    let Some(RefinementTerminal::Refined(frame_a1)) = run_a1.stream.terminal() else {
        panic!("expected Refined for A1");
    };
    assert!(!frame_a1.receipt.served_from_cache);
    assert_eq!(frame_a1.graph_witness.as_ref().unwrap().vertices, 3);
    assert_eq!(frame_a1.graph_witness.as_ref().unwrap().edges, 2);

    // Same authorizer A hits cache cleanly.
    let run_a2 = RefinementPipeline::execute(
        RefinementRequest {
            identity: id.clone(),
            initial_candidates: &cands,
            graph_input: Some(&graph),
            semantic_policy: SemanticModelPolicy::LexicalFirstNoModel,
            authorizer: &auth_a,
            options: RefinementOptions::default(),
        },
        Some(&mut cache),
        &mut |_| false,
    )
    .expect("run A2");
    assert!(matches!(
        run_a2.stream.terminal(),
        Some(RefinementTerminal::Refined(frame)) if frame.receipt.served_from_cache
    ));

    // Authorizer B revokes graph node 2 while keeping the EXACT same scope,
    // principal, generation, and candidate list: cache MUST MISS and recompute
    // strictly over {1, 3} with zero boost for node 2!
    let auth_b = ScopedAuthorizer {
        denied_paths: BTreeSet::new(),
        denied_nodes: BTreeSet::from([GraphNodeId::new(2)]),
    };
    let run_b = RefinementPipeline::execute(
        RefinementRequest {
            identity: id,
            initial_candidates: &cands,
            graph_input: Some(&graph),
            semantic_policy: SemanticModelPolicy::LexicalFirstNoModel,
            authorizer: &auth_b,
            options: RefinementOptions::default(),
        },
        Some(&mut cache),
        &mut |_| false,
    )
    .expect("run B");
    let Some(RefinementTerminal::Refined(frame_b)) = run_b.stream.terminal() else {
        panic!("expected Refined for B");
    };
    assert!(
        !frame_b.receipt.served_from_cache,
        "revoking graph node 2 must invalidate cache hit even within same scope/generation"
    );
    assert_eq!(frame_b.graph_witness.as_ref().unwrap().vertices, 2);
    assert_eq!(frame_b.graph_witness.as_ref().unwrap().edges, 0);
    let beta_b = frame_b
        .candidates
        .iter()
        .find(|c| c.candidate_id == b"src/beta.rs")
        .expect("beta present");
    assert_eq!(beta_b.explanation.graph_boost_q16, 0);
    assert_eq!(beta_b.explanation.graph_ppr_raw, None);
    assert_ne!(frame_a1.candidates, frame_b.candidates);
}

#[test]
fn per_tenant_cache_eviction_isolation_prevents_tenant_a_from_evicting_tenant_b() {
    let rcr = test_rcr(102);
    let forge = test_digest(b"forge-102");
    let nodes = vec![
        GraphNodeId::new(1),
        GraphNodeId::new(2),
        GraphNodeId::new(3),
    ];
    let edges = vec![GraphEdge::new(GraphNodeId::new(1), GraphNodeId::new(2), 1)];
    let gbody = graph_body(rcr, forge, "code-deps", true, &nodes, &edges);
    let graph_gen = gbody.generation_id().expect("graph gen");
    let cands = fixture_candidates(GitHashAlgorithm::Sha256);
    let graph = GraphRefinementInput {
        generation: gbody,
        directed: true,
        nodes,
        edges,
        pagerank: PageRankConfig::new(8, 850_000),
        resource_receipt_root: test_digest(b"rr-102"),
        weight: GraphRefinementWeight::default(),
    };

    let mut cache = TenantScopedRefinementCache::new(2, 64 * 1024);

    // Tenant B caches one query.
    let mut id_b = fixture_identity(rcr, forge, Some(graph_gen), None);
    id_b.capability_scope = scope(20, 2, 3, b"tenant-b");
    id_b.query_digest = test_digest(b"tenant-b-query");
    let _ = RefinementPipeline::execute(
        RefinementRequest {
            identity: id_b.clone(),
            initial_candidates: &cands,
            graph_input: Some(&graph),
            semantic_policy: SemanticModelPolicy::LexicalFirstNoModel,
            authorizer: &AllowAllAuthorizer,
            options: RefinementOptions::default(),
        },
        Some(&mut cache),
        &mut |_| false,
    )
    .expect("tenant B seed");

    // Tenant A floods 5 distinct queries into its own partition (max_entries=2).
    for idx in 0_u8..5 {
        let mut id_a = fixture_identity(rcr, forge, Some(graph_gen), None);
        id_a.capability_scope = scope(10, 2, 3, b"tenant-a");
        id_a.query_digest = test_digest(&[b'a', idx]);
        let _ = RefinementPipeline::execute(
            RefinementRequest {
                identity: id_a,
                initial_candidates: &cands,
                graph_input: Some(&graph),
                semantic_policy: SemanticModelPolicy::LexicalFirstNoModel,
                authorizer: &AllowAllAuthorizer,
                options: RefinementOptions::default(),
            },
            Some(&mut cache),
            &mut |_| false,
        )
        .expect("tenant A flood");
    }

    let stats_a = cache.partition_stats(
        TenantId::from_bytes([10; 16]),
        RepositoryId::from_bytes([2; 16]),
    );
    let stats_b = cache.partition_stats(
        TenantId::from_bytes([20; 16]),
        RepositoryId::from_bytes([2; 16]),
    );
    assert_eq!(stats_a.entries, 2);
    assert_eq!(stats_a.evictions, 3);
    assert_eq!(stats_b.entries, 1);
    assert_eq!(stats_b.evictions, 0);

    // Tenant B's cached entry MUST still hit!
    let hit_b = RefinementPipeline::execute(
        RefinementRequest {
            identity: id_b,
            initial_candidates: &cands,
            graph_input: Some(&graph),
            semantic_policy: SemanticModelPolicy::LexicalFirstNoModel,
            authorizer: &AllowAllAuthorizer,
            options: RefinementOptions::default(),
        },
        Some(&mut cache),
        &mut |_| false,
    )
    .expect("tenant B hit after A storm");
    assert!(matches!(
        hit_b.stream.terminal(),
        Some(RefinementTerminal::Refined(frame)) if frame.receipt.served_from_cache
    ));
}

#[test]
fn planted_tampered_graph_vertices_edges_or_direction_fail_closed_against_generation_roots() {
    let rcr = test_rcr(103);
    let forge = test_digest(b"forge-103");
    let valid_nodes = vec![
        GraphNodeId::new(1),
        GraphNodeId::new(2),
        GraphNodeId::new(3),
    ];
    let valid_edges = vec![GraphEdge::new(GraphNodeId::new(1), GraphNodeId::new(2), 1)];
    let gbody = graph_body(rcr, forge, "code-deps", true, &valid_nodes, &valid_edges);
    let graph_gen = gbody.generation_id().expect("graph gen");
    let id = fixture_identity(rcr, forge, Some(graph_gen), None);
    let cands = fixture_candidates(GitHashAlgorithm::Sha256);

    let valid_graph = GraphRefinementInput {
        generation: gbody,
        directed: true,
        nodes: valid_nodes,
        edges: valid_edges,
        pagerank: PageRankConfig::new(8, 850_000),
        resource_receipt_root: test_digest(b"rr-103"),
        weight: GraphRefinementWeight::default(),
    };

    // Permitted exact-root twin succeeds.
    let ok_exec = RefinementPipeline::execute(
        RefinementRequest {
            identity: id.clone(),
            initial_candidates: &cands,
            graph_input: Some(&valid_graph),
            semantic_policy: SemanticModelPolicy::LexicalFirstNoModel,
            authorizer: &AllowAllAuthorizer,
            options: RefinementOptions::default(),
        },
        None,
        &mut |_| false,
    )
    .expect("permitted exact root twin");
    assert_eq!(ok_exec.stream.phase(), StreamPhase::Refined);

    // 1. Tampered vertex set under exact same valid generation_id.
    let mut bad_vertices = valid_graph.clone();
    bad_vertices.nodes.push(GraphNodeId::new(4));
    // 2. Tampered edge set under exact same valid generation_id.
    let mut bad_edges = valid_graph.clone();
    bad_edges
        .edges
        .push(GraphEdge::new(GraphNodeId::new(3), GraphNodeId::new(2), 1));
    // 3. Tampered directed flag under exact same valid generation_id.
    let mut bad_direction = valid_graph;
    bad_direction.directed = false;

    for (label, tampered) in [
        ("vertices", bad_vertices),
        ("edges", bad_edges),
        ("directed", bad_direction),
    ] {
        let exec = RefinementPipeline::execute(
            RefinementRequest {
                identity: id.clone(),
                initial_candidates: &cands,
                graph_input: Some(&tampered),
                semantic_policy: SemanticModelPolicy::LexicalFirstNoModel,
                authorizer: &AllowAllAuthorizer,
                options: RefinementOptions::default(),
            },
            None,
            &mut |_| false,
        )
        .expect("tampered graph returns typed RefinementFailed");
        assert!(
            matches!(
                exec.stream.terminal(),
                Some(RefinementTerminal::RefinementFailed(f))
                    if f.initial_preserved
                        && matches!(
                            f.reason,
                            RefinementFailureReason::MixedGeneration { channel: "graph", .. }
                        )
            ),
            "tampered {label} must fail closed with MixedGeneration(graph), got {:?}",
            exec.stream.terminal()
        );
    }
}

#[test]
fn live_cusum_upward_and_downward_alarms_trigger_fallback_without_manual_policy_gate() {
    let rcr = test_rcr(104);
    let forge = test_digest(b"forge-104");
    let sem_gen = test_gen_id(104);
    let id = fixture_identity(rcr, forge, None, Some(sem_gen));
    let cands = fixture_candidates(GitHashAlgorithm::Sha256);
    let reranker = build_reranker(sem_gen, rcr, forge, "linux-x86-64", None, false);
    let q = SemanticFeatureVector::new([(0, 65_536), (1, 65_536)], 8);

    let cfg = CusumConfig {
        target: 1_000,
        slack: 100,
        threshold: 500,
        max_deviation: 2_000,
        max_observations: 100,
    };

    // 1. Permitted twin: in-regime CUSUM observations with PolicyGate::all_clear() -> Refined!
    let mut calm_detector = Cusum::new(cfg).expect("valid cusum");
    for obs in [1_050, 950, 1_020] {
        assert_eq!(calm_detector.observe(obs), None);
    }
    let mut calm_evidence = healthy_evidence(PolicySelection::Candidate);
    calm_evidence.regime = RegimeBinding::from_detector(10, &calm_detector);
    let calm_exec = RefinementPipeline::execute(
        RefinementRequest {
            identity: id.clone(),
            initial_candidates: &cands,
            graph_input: None,
            semantic_policy: SemanticModelPolicy::OfflinePureRust(SemanticRerankerSpec {
                reranker: &reranker,
                query_features: q.clone(),
                policy_gate: PolicyGate::all_clear(),
                regime_config: Some(cfg),
                statistical_evidence: calm_evidence,
            }),
            authorizer: &AllowAllAuthorizer,
            options: RefinementOptions::default(),
        },
        None,
        &mut |_| false,
    )
    .expect("in-regime permitted twin");
    assert_eq!(calm_exec.stream.phase(), StreamPhase::Refined);

    // 2. Live upward shift alarm triggers FallbackTrigger::RegimeAlarm AUTOMATICALLY
    //    even though PolicyGate::all_clear() and evidence.policy == Candidate!
    let mut up_detector = Cusum::new(cfg).expect("valid cusum");
    let mut up_shift = None;
    for _ in 0..4 {
        up_shift = up_detector.observe(1_400);
    }
    assert_eq!(up_shift, Some(Shift::Upward));
    let mut up_evidence = healthy_evidence(PolicySelection::Candidate);
    up_evidence.regime = RegimeBinding::from_detector(11, &up_detector);
    let up_exec = RefinementPipeline::execute(
        RefinementRequest {
            identity: id.clone(),
            initial_candidates: &cands,
            graph_input: None,
            semantic_policy: SemanticModelPolicy::OfflinePureRust(SemanticRerankerSpec {
                reranker: &reranker,
                query_features: q.clone(),
                policy_gate: PolicyGate::all_clear(),
                regime_config: Some(cfg),
                statistical_evidence: up_evidence,
            }),
            authorizer: &AllowAllAuthorizer,
            options: RefinementOptions::default(),
        },
        None,
        &mut |_| false,
    )
    .expect("upward drift executes");
    assert!(matches!(
        up_exec.stream.terminal(),
        Some(RefinementTerminal::RefinementFailed(f))
            if f.initial_preserved
                && f.reason == RefinementFailureReason::RegimeDrift {
                    trigger: FallbackTrigger::RegimeAlarm
                }
                && f.statistical_evidence.as_ref().map(|e| e.policy)
                    == Some(PolicySelection::Fallback(FallbackTrigger::RegimeAlarm))
    ));

    // 3. Live downward shift alarm ALSO triggers FallbackTrigger::RegimeAlarm!
    let mut down_detector = Cusum::new(cfg).expect("valid cusum");
    let mut down_shift = None;
    for _ in 0..4 {
        down_shift = down_detector.observe(600);
    }
    assert_eq!(down_shift, Some(Shift::Downward));
    let mut down_evidence = healthy_evidence(PolicySelection::Candidate);
    down_evidence.regime = RegimeBinding::from_detector(12, &down_detector);
    let down_exec = RefinementPipeline::execute(
        RefinementRequest {
            identity: id.clone(),
            initial_candidates: &cands,
            graph_input: None,
            semantic_policy: SemanticModelPolicy::OfflinePureRust(SemanticRerankerSpec {
                reranker: &reranker,
                query_features: q.clone(),
                policy_gate: PolicyGate::all_clear(),
                regime_config: Some(cfg),
                statistical_evidence: down_evidence,
            }),
            authorizer: &AllowAllAuthorizer,
            options: RefinementOptions::default(),
        },
        None,
        &mut |_| false,
    )
    .expect("downward drift executes");
    assert!(matches!(
        down_exec.stream.terminal(),
        Some(RefinementTerminal::RefinementFailed(f))
            if f.initial_preserved
                && f.reason == RefinementFailureReason::RegimeDrift {
                    trigger: FallbackTrigger::RegimeAlarm
                }
                && f.statistical_evidence.as_ref().map(|e| e.policy)
                    == Some(PolicySelection::Fallback(FallbackTrigger::RegimeAlarm))
    ));

    // 4. Invalid CusumConfig assumptions (slack=0) fail closed as NumericBoundViolation.
    let bad_cfg = CusumConfig { slack: 0, ..cfg };
    let bad_cfg_exec = RefinementPipeline::execute(
        RefinementRequest {
            identity: id,
            initial_candidates: &cands,
            graph_input: None,
            semantic_policy: SemanticModelPolicy::OfflinePureRust(SemanticRerankerSpec {
                reranker: &reranker,
                query_features: q,
                policy_gate: PolicyGate::all_clear(),
                regime_config: Some(bad_cfg),
                statistical_evidence: healthy_evidence(PolicySelection::Candidate),
            }),
            authorizer: &AllowAllAuthorizer,
            options: RefinementOptions::default(),
        },
        None,
        &mut |_| false,
    )
    .expect("invalid cusum assumptions execute");
    assert!(matches!(
        bad_cfg_exec.stream.terminal(),
        Some(RefinementTerminal::RefinementFailed(f))
            if f.initial_preserved
                && f.reason == RefinementFailureReason::RegimeDrift {
                    trigger: FallbackTrigger::NumericBoundViolation
                }
    ));
}

#[test]
fn memory_budget_accounts_for_authorized_graph_and_semantic_working_sets() {
    let rcr = test_rcr(105);
    let forge = test_digest(b"forge-105");
    let nodes = vec![
        GraphNodeId::new(1),
        GraphNodeId::new(2),
        GraphNodeId::new(3),
    ];
    let edges = vec![
        GraphEdge::new(GraphNodeId::new(1), GraphNodeId::new(2), 1),
        GraphEdge::new(GraphNodeId::new(3), GraphNodeId::new(2), 1),
    ];
    let gbody = graph_body(rcr, forge, "code-deps", true, &nodes, &edges);
    let graph_gen = gbody.generation_id().expect("graph gen");
    let sem_gen = test_gen_id(105);
    let cands = fixture_candidates(GitHashAlgorithm::Sha256);
    let reranker = build_reranker(sem_gen, rcr, forge, "linux-x86-64", None, false);
    let q = SemanticFeatureVector::new([(0, 65_536), (1, 65_536)], 8);
    let graph = GraphRefinementInput {
        generation: gbody,
        directed: true,
        nodes,
        edges,
        pagerank: PageRankConfig::new(8, 850_000),
        resource_receipt_root: test_digest(b"rr-105"),
        weight: GraphRefinementWeight::default(),
    };

    // 3 candidates alone consume 931 bytes; 1000 bytes allows candidates through
    // but MUST fail once authorized graph nodes/edges (+384 bytes) are charged.
    let mut id_tight_graph = fixture_identity(rcr, forge, Some(graph_gen), None);
    id_tight_graph.budget.max_memory_bytes = 1_000;
    let graph_oom = RefinementPipeline::execute(
        RefinementRequest {
            identity: id_tight_graph,
            initial_candidates: &cands,
            graph_input: Some(&graph),
            semantic_policy: SemanticModelPolicy::LexicalFirstNoModel,
            authorizer: &AllowAllAuthorizer,
            options: RefinementOptions::default(),
        },
        None,
        &mut |_| false,
    )
    .expect("tight graph memory check");
    assert!(matches!(
        graph_oom.stream.terminal(),
        Some(RefinementTerminal::RefinementFailed(f))
            if f.initial_preserved
                && matches!(
                    f.reason,
                    RefinementFailureReason::BudgetExceeded {
                        dimension: BudgetDimension::MemoryBytes,
                        ..
                    }
                )
    ));

    // With graph_input=None, 1000 bytes allows candidates (931 bytes) through
    // but MUST fail once semantic query features + score outputs are charged.
    let mut id_tight_sem = fixture_identity(rcr, forge, None, Some(sem_gen));
    id_tight_sem.budget.max_memory_bytes = 1_000;
    let sem_oom = RefinementPipeline::execute(
        RefinementRequest {
            identity: id_tight_sem,
            initial_candidates: &cands,
            graph_input: None,
            semantic_policy: SemanticModelPolicy::OfflinePureRust(SemanticRerankerSpec {
                reranker: &reranker,
                query_features: q.clone(),
                policy_gate: PolicyGate::all_clear(),
                regime_config: None,
                statistical_evidence: healthy_evidence(PolicySelection::Candidate),
            }),
            authorizer: &AllowAllAuthorizer,
            options: RefinementOptions::default(),
        },
        None,
        &mut |_| false,
    )
    .expect("tight semantic memory check");
    assert!(matches!(
        sem_oom.stream.terminal(),
        Some(RefinementTerminal::RefinementFailed(f))
            if f.initial_preserved
                && matches!(
                    f.reason,
                    RefinementFailureReason::BudgetExceeded {
                        dimension: BudgetDimension::MemoryBytes,
                        ..
                    }
                )
    ));

    // Generous budget twin succeeds and reports combined candidate + graph + semantic memory.
    let mut id_ok = fixture_identity(rcr, forge, Some(graph_gen), Some(sem_gen));
    id_ok.budget.max_memory_bytes = 4_096;
    let ok_exec = RefinementPipeline::execute(
        RefinementRequest {
            identity: id_ok,
            initial_candidates: &cands,
            graph_input: Some(&graph),
            semantic_policy: SemanticModelPolicy::OfflinePureRust(SemanticRerankerSpec {
                reranker: &reranker,
                query_features: q,
                policy_gate: PolicyGate::all_clear(),
                regime_config: None,
                statistical_evidence: healthy_evidence(PolicySelection::Candidate),
            }),
            authorizer: &AllowAllAuthorizer,
            options: RefinementOptions::default(),
        },
        None,
        &mut |_| false,
    )
    .expect("generous budget twin");
    let Some(RefinementTerminal::Refined(ok_frame)) = ok_exec.stream.terminal() else {
        panic!("expected Refined");
    };
    assert!(
        ok_frame.receipt.memory_bytes_used > 1_300,
        "expected combined candidate+graph+semantic memory > 1300, got {}",
        ok_frame.receipt.memory_bytes_used
    );
}

#[test]
fn tenant_scoped_cache_enforces_global_partition_and_byte_caps_with_lru_whole_partition_eviction() {
    let rcr = test_rcr(108);
    let forge = test_digest(b"forge-108");
    let nodes = vec![GraphNodeId::new(1), GraphNodeId::new(2)];
    let edges = vec![GraphEdge::new(GraphNodeId::new(1), GraphNodeId::new(2), 1)];
    let gbody = graph_body(rcr, forge, "code-deps", true, &nodes, &edges);
    let graph_gen = gbody.generation_id().expect("graph gen");
    let cands = fixture_candidates(GitHashAlgorithm::Sha256);
    let graph = GraphRefinementInput {
        generation: gbody,
        directed: true,
        nodes,
        edges,
        pagerank: PageRankConfig::new(8, 850_000),
        resource_receipt_root: test_digest(b"rr-108"),
        weight: GraphRefinementWeight::default(),
    };

    let run_for = |cache: &mut TenantScopedRefinementCache, tenant_byte: u8, query_tag: &[u8]| {
        let mut id = fixture_identity(rcr, forge, Some(graph_gen), None);
        id.capability_scope = scope(tenant_byte, 2, 3, &[tenant_byte]);
        id.query_digest = test_digest(query_tag);
        let exec = RefinementPipeline::execute(
            RefinementRequest {
                identity: id,
                initial_candidates: &cands,
                graph_input: Some(&graph),
                semantic_policy: SemanticModelPolicy::LexicalFirstNoModel,
                authorizer: &AllowAllAuthorizer,
                options: RefinementOptions::default(),
            },
            Some(cache),
            &mut |_| false,
        )
        .expect("refinement execute");
        let Some(RefinementTerminal::Refined(frame)) = exec.stream.terminal() else {
            panic!("expected Refined terminal");
        };
        frame.receipt.served_from_cache
    };

    // 1. Global max_partitions=2 with deterministic whole-partition LRU eviction:
    //    insert across 4 partitions (exceeding cap) and verify LRU order + zero empty partitions.
    let mut cap_parts =
        TenantScopedRefinementCache::with_global_limits(4, 64 * 1024, 2, 256 * 1024);
    assert!(!run_for(&mut cap_parts, 1, b"q1")); // partition 1 inserted (LRU=[1])
    assert!(!run_for(&mut cap_parts, 1, b"q2")); // partition 1 has 2 entries
    assert!(!run_for(&mut cap_parts, 2, b"q1")); // partition 2 inserted (LRU=[1, 2])
    assert_eq!(cap_parts.partition_count(), 2);
    assert_eq!(cap_parts.evicted_partitions(), 0);

    // Insert into partition 3 -> partition 1 (LRU) evicted whole with BOTH its entries!
    assert!(!run_for(&mut cap_parts, 3, b"q1")); // LRU=[2, 3]
    assert_eq!(cap_parts.partition_count(), 2);
    assert_eq!(cap_parts.evicted_partitions(), 1);
    assert_eq!(
        cap_parts
            .partition_stats(
                TenantId::from_bytes([1; 16]),
                RepositoryId::from_bytes([2; 16])
            )
            .entries,
        0
    );
    assert_eq!(
        cap_parts
            .partition_stats(
                TenantId::from_bytes([2; 16]),
                RepositoryId::from_bytes([2; 16])
            )
            .entries,
        1
    );
    assert_eq!(
        cap_parts
            .partition_stats(
                TenantId::from_bytes([3; 16]),
                RepositoryId::from_bytes([2; 16])
            )
            .entries,
        1
    );

    // Cache hit on partition 2 refreshes its recency (LRU becomes [3, 2]).
    assert!(run_for(&mut cap_parts, 2, b"q1"));

    // Insert into partition 4 -> partition 3 (now LRU) evicted whole; hot partition 2 survives!
    assert!(!run_for(&mut cap_parts, 4, b"q1"));
    assert_eq!(cap_parts.partition_count(), 2);
    assert_eq!(cap_parts.evicted_partitions(), 2);
    assert!(
        run_for(&mut cap_parts, 2, b"q1"),
        "hot partition 2 must survive"
    );
    assert!(
        !run_for(&mut cap_parts, 3, b"q1"),
        "evicted partition 3 must miss"
    );
    assert_eq!(cap_parts.partition_count(), 2);
    assert!(cap_parts.stats().bytes <= cap_parts.max_total_bytes());

    // Dropping a live partition explicitly leaves zero empty partitions and releases bytes.
    assert!(cap_parts.clear_partition(
        TenantId::from_bytes([2; 16]),
        RepositoryId::from_bytes([2; 16])
    ));
    assert_eq!(cap_parts.partition_count(), 1);
    assert!(
        !cap_parts.clear_partition(
            TenantId::from_bytes([2; 16]),
            RepositoryId::from_bytes([2; 16])
        ),
        "second clear on already-dropped partition returns false"
    );

    // 2. Global max_total_bytes bound across partitions (max_partitions=8 allows many,
    //    but max_total_bytes fits only 2 entries total -> evicts whole LRU partition).
    let single_entry_bytes = cap_parts.stats().bytes;
    assert!(single_entry_bytes > 0);
    let max_total = single_entry_bytes * 2;
    let mut cap_bytes =
        TenantScopedRefinementCache::with_global_limits(4, single_entry_bytes * 4, 8, max_total);
    assert!(!run_for(&mut cap_bytes, 10, b"b1"));
    assert!(!run_for(&mut cap_bytes, 11, b"b1"));
    assert_eq!(cap_bytes.partition_count(), 2);
    assert_eq!(cap_bytes.stats().bytes, max_total);

    // Inserting tenant 12 would exceed max_total -> evicts LRU tenant 10 whole!
    assert!(!run_for(&mut cap_bytes, 12, b"b1"));
    assert!(cap_bytes.stats().bytes <= max_total);
    assert_eq!(cap_bytes.partition_count(), 2);
    assert_eq!(cap_bytes.evicted_partitions(), 1);
    assert!(
        run_for(&mut cap_bytes, 11, b"b1"),
        "surviving partition 11 keeps entry intact"
    );
    assert!(run_for(&mut cap_bytes, 12, b"b1"));

    // 3. Oversized entry (smaller max_total_bytes than entry) never creates an empty partition
    //    and never evicts existing partitions.
    let mut tiny =
        TenantScopedRefinementCache::with_global_limits(4, 64 * 1024, 4, single_entry_bytes - 1);
    assert!(!run_for(&mut tiny, 20, b"too-big"));
    assert_eq!(tiny.partition_count(), 0);
    assert_eq!(tiny.stats().entries, 0);
    assert_eq!(tiny.evicted_partitions(), 0);

    // 4. Zero max_partitions is a strict no-op with zero partitions retained.
    let mut zero_parts =
        TenantScopedRefinementCache::with_global_limits(4, 64 * 1024, 0, 64 * 1024);
    assert!(!run_for(&mut zero_parts, 21, b"noop"));
    assert_eq!(zero_parts.partition_count(), 0);
    assert_eq!(zero_parts.stats().entries, 0);

    // 5. Default constructor enforces DEFAULT_MAX_PARTITIONS and finite global byte bound.
    let default_cache = TenantScopedRefinementCache::new(4, 32 * 1024);
    assert_eq!(
        default_cache.max_partitions(),
        TenantScopedRefinementCache::DEFAULT_MAX_PARTITIONS
    );
    assert_eq!(
        default_cache.max_total_bytes(),
        32 * 1024 * TenantScopedRefinementCache::DEFAULT_MAX_PARTITIONS
    );
}
