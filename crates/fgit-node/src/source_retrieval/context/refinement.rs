//! Node-layer bridge joining an authenticated [`InitialReport`] and its
//! deterministic [`ContextRanking`] to `fgit_graph::refinement`'s progressive
//! `Initial` → `Refined` / `RefinementFailed` pipeline (`FG-032c`).
//!
//! Enforces:
//! - Independent [`SourceReadContext`] re-authorization BEFORE converting any
//!   `InitialReport` row into refinement candidates;
//! - One immutable [`SearchGenerationVector`] bound directly from
//!   `report.source()` (`source_rcr`, `forge_position_root`) and
//!   `report.generations()` (`lexical`, `symbols`);
//! - Tenant/repository/principal scope isolation for caching and disclosure;
//! - Immutable preservation of `Initial` when graph/semantic refinement
//!   abstains, hits regime drift, exceeds budgets, or is cancelled.

use std::collections::BTreeMap;

use fgit_crypto::{IdentityDomain, internal_algorithm_id, internal_digest_value};
use fgit_graph::GraphNodeId;
use fgit_graph::refinement::{
    CancellationPoint, CandidateAuthorizer, GraphRefinementInput, InitialCandidate,
    REFINEMENT_ARITHMETIC_PROFILE, RefinementBudget, RefinementExecution, RefinementIdentity,
    RefinementOptions, RefinementPipeline, RefinementProfileId, RefinementRequest,
    SearchGenerationVector, SemanticFeatureVector, SemanticModelPolicy, TenantAuthorizationScope,
    TenantScopedRefinementCache,
};
use fgit_types::{AsciiSlug, Digest, PrincipalId, SchemaFamily, SchemaId};

use super::ranked::ContextRanking;
use super::{ContextLimits, InitialReport, ReportRows, RetrievalError};
use crate::OneNode;
use crate::source_retrieval::authorization::SourceReadContext;

const NODE_REFINEMENT_SCHEMA: SchemaId =
    SchemaId::new(SchemaFamily::from_static("node-search-refinement"), 1, 0);

/// Explicit profile slug emitted by [`OneNode::refine_source_initial_local_in`].
pub const NODE_REFINEMENT_PROFILE: &str = "fg032c-node-progressive-v1";

/// Optional per-path annotations supplying graph node bindings and sparse
/// offline semantic features for candidates that pass node authorization.
#[derive(Clone, Debug, Default)]
pub struct CandidateRefinementInputs {
    /// Optional mapping from raw path bytes to `GraphNodeId` in the pinned FG-031 view.
    pub graph_nodes: BTreeMap<Vec<u8>, GraphNodeId>,
    /// Optional mapping from raw path bytes to sparse integer Q16 features.
    pub semantic_features: BTreeMap<Vec<u8>, SemanticFeatureVector>,
}

/// Complete configuration for one progressive refinement run over a verified
/// [`InitialReport`].
pub struct NodeRefinementConfig<'a> {
    /// Canonical digest identifying the user query that produced `report`.
    pub query_digest: Digest,
    /// Target slug checked against offline D10 model manifests (e.g. `linux-x86-64`).
    pub target: AsciiSlug,
    /// Exact candidate-selection limits used to derive the Initial ranking.
    pub context_limits: ContextLimits,
    /// Hard finite refinement budgets checked before allocation and per step.
    pub refinement_budget: RefinementBudget,
    /// Optional FG-031 immutable graph view pinned to the same source RCR/forge root.
    pub graph_input: Option<&'a GraphRefinementInput>,
    /// D10 (`ADR-0006`) semantic policy (defaults to `LexicalFirstNoModel`).
    pub semantic_policy: SemanticModelPolicy<'a>,
    /// Per-candidate authorization for one stable view. Checked before fusion
    /// and independently by the graph pipeline for the selected candidates.
    pub authorizer: &'a dyn CandidateAuthorizer,
    /// Optional per-path graph node and semantic feature mappings.
    pub candidate_inputs: &'a CandidateRefinementInputs,
    /// Progressive fallback behavior options.
    pub options: RefinementOptions,
}

fn node_digest(payload: &[u8]) -> Digest {
    let bytes = internal_digest_value(IdentityDomain::MerkleLeaf, NODE_REFINEMENT_SCHEMA, payload);
    Digest::new(internal_algorithm_id(IdentityDomain::MerkleLeaf), bytes)
}

impl OneNode {
    /// Runs `FG-032c` progressive refinement (`Initial` → `Refined` |
    /// `RefinementFailed`) over an already-authenticated [`InitialReport`].
    ///
    /// Re-validates `read` against both this node's namespace and the report's
    /// bound authorization labels BEFORE converting any candidate or touching
    /// any cache, graph view, or semantic reranker.
    pub fn refine_source_initial_local_in(
        &self,
        read: &SourceReadContext,
        report: &InitialReport,
        config: NodeRefinementConfig<'_>,
        cache: Option<&mut TenantScopedRefinementCache>,
        cancelled_at: &mut impl FnMut(CancellationPoint) -> bool,
    ) -> Result<RefinementExecution, RetrievalError> {
        read.check_node(self)?;
        let mut live = |point| {
            if !read.is_live() || cancelled_at(point) {
                return Err(RetrievalError::Source(
                    crate::NodeWorkspaceRefusal::Cancelled { exhaustion: None },
                ));
            }
            Ok(())
        };
        report.validate_authorization(read, &mut || live(CancellationPoint::BeforeAuthorize))?;
        live(CancellationPoint::BeforeAuthorize)?;

        let source = report.source();
        let generations = report.generations();
        let graph_generation = match config.graph_input {
            Some(graph) => Some(
                graph
                    .generation
                    .generation_id()
                    .map_err(|_| RetrievalError::Invalid("graph generation identity"))?,
            ),
            None => None,
        };
        let semantic_generation = match &config.semantic_policy {
            SemanticModelPolicy::OfflinePureRust(spec) => {
                Some(spec.reranker.manifest().semantic_generation)
            }
            SemanticModelPolicy::LexicalFirstNoModel | SemanticModelPolicy::Disabled => None,
        };

        let generation_vector = SearchGenerationVector {
            source_rcr_id: source.source_rcr,
            source_forge_position_root: source.forge_position_root,
            lexical_generation: generations.lexical.generation_id,
            symbol_generation: generations.symbols.as_ref().map(|g| g.generation_id),
            graph_generation,
            semantic_generation,
        };

        let principal_id = read
            .principal()
            .unwrap_or_else(|| PrincipalId::from_bytes([0; 16]));
        let push_field = |buf: &mut Vec<u8>, bytes: &[u8]| {
            buf.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
            buf.extend_from_slice(bytes);
        };
        let mut scope_material = Vec::new();
        push_field(&mut scope_material, read.host().as_bytes());
        push_field(&mut scope_material, source.namespace.tenant.as_bytes());
        push_field(&mut scope_material, source.namespace.repository.as_bytes());
        push_field(&mut scope_material, source.namespace.incarnation.as_bytes());
        push_field(&mut scope_material, principal_id.as_bytes());
        if let Some(sponsor) = read.sponsor() {
            scope_material.push(1);
            push_field(&mut scope_material, sponsor.as_bytes());
        } else {
            scope_material.push(0);
        }
        if let Some(auth) = read.agent_authentication() {
            scope_material.push(1);
            scope_material.extend_from_slice(&auth.sponsor_kind().code_point().to_be_bytes());
            push_field(&mut scope_material, auth.credential_id().as_bytes());
            scope_material
                .extend_from_slice(&auth.grant_root().algorithm().code_point().to_be_bytes());
            push_field(&mut scope_material, auth.grant_root().bytes().as_bytes());
            push_field(&mut scope_material, auth.run_commitment());
        } else {
            scope_material.push(0);
        }
        let capability_scope = TenantAuthorizationScope {
            tenant_id: source.namespace.tenant,
            repository_id: source.namespace.repository,
            principal_id,
            scope_digest: node_digest(&scope_material),
        };

        // Applying this only inside the refinement pipeline would let a
        // rejected document change the score or displace a visible file
        // before the pipeline even receives the bounded selection.
        let ranking = ContextRanking::build_filtered(
            ReportRows::from(report),
            self.object_format,
            config.context_limits,
            &|| !read.is_live(),
            |path, blob| {
                live(CancellationPoint::DuringAuthorize)?;
                Ok(config
                    .authorizer
                    .authorizes_candidate(&capability_scope, path, blob))
            },
        )?;
        live(CancellationPoint::DuringAuthorize)?;

        let profile = RefinementProfileId {
            profile: AsciiSlug::try_new("refinement_profile", NODE_REFINEMENT_PROFILE.as_bytes())
                .map_err(|_| RetrievalError::Invalid("refinement profile slug"))?,
            target: config.target,
            arithmetic_fingerprint: node_digest(REFINEMENT_ARITHMETIC_PROFILE.as_bytes()),
        };

        let identity = RefinementIdentity {
            query_digest: config.query_digest,
            generation_vector,
            capability_scope,
            budget: config.refinement_budget,
            profile,
        };

        let mut initial_candidates = Vec::with_capacity(ranking.selected().len());
        for (idx, file) in ranking.selected().iter().enumerate() {
            live(CancellationPoint::DuringAuthorize)?;
            let path = file.path().to_vec();
            let graph_node = config.candidate_inputs.graph_nodes.get(&path).copied();
            let semantic_features = config
                .candidate_inputs
                .semantic_features
                .get(&path)
                .cloned();
            initial_candidates.push(InitialCandidate {
                candidate_id: path,
                blob_id: file.blob(),
                initial_rank: u32::try_from(idx + 1).unwrap_or(u32::MAX),
                initial_score_q16: u64::from(file.score_q16()),
                graph_node,
                semantic_features,
            });
        }

        let semantic_disabled = matches!(
            config.semantic_policy,
            SemanticModelPolicy::LexicalFirstNoModel | SemanticModelPolicy::Disabled
        );
        let mut live_or_cancelled = |point| !read.is_live() || cancelled_at(point);
        let execution = RefinementPipeline::execute(
            RefinementRequest {
                identity,
                initial_candidates: &initial_candidates,
                graph_input: config.graph_input,
                semantic_policy: config.semantic_policy,
                authorizer: config.authorizer,
                options: config.options,
            },
            cache,
            &mut live_or_cancelled,
        )
        .map_err(|_| RetrievalError::Invalid("progressive refinement protocol"))?;
        if semantic_disabled
            || matches!(
                execution.stream.terminal(),
                Some(fgit_graph::refinement::RefinementTerminal::RefinementFailed(_))
            )
        {
            let _ = self.evaluate_degradation(
                crate::degradation_runtime::FailureClass::SemanticRefinementUnavailable,
                crate::degradation_runtime::ServiceAction::Allowed(
                    crate::degradation_runtime::AllowedServiceMode::ConservativeConflictOrRetryUnchangedCorrectness,
                ),
            );
        }
        Ok(execution)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source_retrieval::{Checkpoints, InitialLimits, InitialQuery};
    use crate::{NodeConfig, OneNode};
    use fgit_crypto::{GitObjectKind, git_object_id};
    use fgit_graph::refinement::{
        AllowAllAuthorizer, GraphRefinementWeight, RefinementFailureReason, RefinementTerminal,
        SemanticFallbackReason, StreamPhase, canonical_edges_root, canonical_vertices_root,
    };
    use fgit_graph::{
        BuilderProfileId, GraphAuthorityClass, GraphEdge, GraphGenerationBody, GraphSchemaId,
        GraphSourceStamp, GraphViewId, PageRankConfig,
    };
    use fgit_types::{DecisionOutcome, GitHashAlgorithm, GitOid, RefName, RepositoryId, TenantId};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "fg-node-refinement-bridge-{}-{}",
                std::process::id(),
                NEXT_ID.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&path).expect("create scratch dir");
            Self(path)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn write_loose_object(
        root: &Path,
        format: GitHashAlgorithm,
        kind: GitObjectKind,
        name: &str,
        body: &[u8],
    ) -> GitOid {
        let id = git_object_id(format, kind, body);
        let raw = [format!("{name} {}\0", body.len()).as_bytes(), body].concat();
        let mut encoded = vec![0x78, 0x01];
        let chunks = raw.chunks(usize::from(u16::MAX));
        let count = chunks.len();
        for (ordinal, chunk) in chunks.enumerate() {
            let length = u16::try_from(chunk.len()).expect("chunk fits u16");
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
        let text = id.to_string();
        std::fs::create_dir_all(root.join("objects").join(&text[..2])).expect("mkdir objects");
        std::fs::write(
            root.join("objects").join(&text[..2]).join(&text[2..]),
            encoded,
        )
        .expect("write loose object");
        id
    }

    fn seed_node_with_files(
        scratch: &Scratch,
        format: GitHashAlgorithm,
    ) -> (OneNode, RefName, GitOid) {
        let config = NodeConfig::new(
            scratch.0.join("node"),
            TenantId::from_bytes([0x91; 16]),
            RepositoryId::from_bytes([0x92; 16]),
        )
        .with_object_format(format)
        .with_worker_threads(2);
        let (mut node, _) = OneNode::init(config).expect("init node");
        let selected = node
            .runtime()
            .block_on(node.authenticate_authority_head())
            .expect("authenticate head");
        node.bring_into_service(selected.receipt().generation())
            .expect("serve node");

        let git = scratch.0.join("git-source");
        std::fs::create_dir_all(git.join("refs/heads")).expect("mkdir refs");
        std::fs::write(git.join("HEAD"), "ref: refs/heads/main\n").expect("write HEAD");
        std::fs::write(
            git.join("config"),
            match format {
                GitHashAlgorithm::Sha1 => "[core]\nrepositoryformatversion = 0\nbare = true\n",
                GitHashAlgorithm::Sha256 => {
                    "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n"
                }
            },
        )
        .expect("write config");

        let alpha_blob = write_loose_object(
            &git,
            format,
            GitObjectKind::Blob,
            "blob",
            b"pub fn needle_alpha() { needle_shared(); }\n",
        );
        let beta_blob = write_loose_object(
            &git,
            format,
            GitObjectKind::Blob,
            "blob",
            b"pub fn needle_shared() -> u32 { 42 }\n",
        );
        let mut src_entries = Vec::new();
        for (name, id) in [
            (b"alpha.rs".as_slice(), alpha_blob),
            (b"beta.rs".as_slice(), beta_blob),
        ] {
            src_entries.extend_from_slice(b"100644 ");
            src_entries.extend_from_slice(name);
            src_entries.push(0);
            src_entries.extend_from_slice(id.as_bytes());
        }
        let src_tree = write_loose_object(&git, format, GitObjectKind::Tree, "tree", &src_entries);
        let mut root_entries = Vec::new();
        root_entries.extend_from_slice(b"40000 src\0");
        root_entries.extend_from_slice(src_tree.as_bytes());
        let root_tree =
            write_loose_object(&git, format, GitObjectKind::Tree, "tree", &root_entries);
        let commit_body = format!(
            "tree {root_tree}\nauthor Refiner <refiner@example.test> 1700000000 +0000\ncommitter Refiner <refiner@example.test> 1700000000 +0000\n\nseed refinement corpus\n"
        );
        let commit = write_loose_object(
            &git,
            format,
            GitObjectKind::Commit,
            "commit",
            commit_body.as_bytes(),
        );
        std::fs::write(git.join("refs/heads/main"), format!("{commit}\n")).expect("write main ref");

        let imported = node
            .runtime()
            .block_on(node.import_loose_git_directory_durable_in(
                &node.request_context(),
                &git,
                PrincipalId::from_bytes([0x93; 16]),
                b"fg032c-bridge-import",
            ))
            .expect("import loose git dir");
        assert!(
            imported
                .commands
                .iter()
                .all(|c| matches!(c.terminal.outcome, DecisionOutcome::Committed { .. }))
        );
        let branch = RefName::try_new(b"refs/heads/main").expect("ref");
        (node, branch, commit)
    }

    #[test]
    fn excluded_files_neither_consume_a_slot_nor_change_the_remaining_score() {
        struct OnlyBeta;
        impl CandidateAuthorizer for OnlyBeta {
            fn authorizes_candidate(
                &self,
                scope: &TenantAuthorizationScope,
                path: &[u8],
                _: GitOid,
            ) -> bool {
                assert_eq!(scope.tenant_id, TenantId::from_bytes([0x91; 16]));
                assert_eq!(scope.repository_id, RepositoryId::from_bytes([0x92; 16]));
                path == b"src/beta.rs"
            }
            fn authorizes_graph_node(&self, _: &TenantAuthorizationScope, _: GraphNodeId) -> bool {
                false
            }
        }

        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let scratch = Scratch::new();
            let (node, branch, commit) = seed_node_with_files(&scratch, format);
            node.runtime()
                .block_on(node.build_source_index_local_in(
                    &node.outbox_delivery_context(),
                    &branch,
                    None,
                    Some(commit),
                    None,
                    Default::default(),
                ))
                .expect("build index");
            let read = SourceReadContext::trusted_local_native(&node);
            let query = InitialQuery::new(&[b"needle_shared".to_vec()], &[]).unwrap();
            let report = node
                .runtime()
                .block_on(node.search_source_initial_local_in(
                    &node.outbox_delivery_context(),
                    &read,
                    &branch,
                    None,
                    Some(commit),
                    &Checkpoints::default(),
                    &query,
                    InitialLimits::default(),
                ))
                .unwrap();
            let hits = &report.content().results.hits;
            assert_eq!(hits.len(), 2);
            assert_eq!(hits[0].path, b"src/alpha.rs");
            assert_eq!(hits[1].path, b"src/beta.rs");
            assert!(report.path().results.hits.is_empty());
            let annotations = CandidateRefinementInputs::default();
            let mut cache = TenantScopedRefinementCache::new(4, 32 * 1024);
            let mut run = |authorizer: &dyn CandidateAuthorizer, max_files, stop| {
                node.refine_source_initial_local_in(
                    &read,
                    &report,
                    NodeRefinementConfig {
                        query_digest: node_digest(b"needle_shared"),
                        target: AsciiSlug::try_new("target", b"linux-x86-64").unwrap(),
                        context_limits: ContextLimits {
                            max_files,
                            ..ContextLimits::default()
                        },
                        refinement_budget: RefinementBudget::default(),
                        graph_input: None,
                        semantic_policy: SemanticModelPolicy::LexicalFirstNoModel,
                        authorizer,
                        candidate_inputs: &annotations,
                        options: RefinementOptions::default(),
                    },
                    Some(&mut cache),
                    &mut |at| stop == Some(at),
                )
            };
            let all = run(&AllowAllAuthorizer, 2, None).unwrap();
            let both = &all.stream.initial().unwrap().candidates;
            assert_eq!(both.len(), 2);
            assert_eq!(both[1].initial_score_q16, 65_536 / 62);
            let one = run(&OnlyBeta, 1, None).unwrap();
            let initial = one.stream.initial().unwrap();
            assert_eq!(initial.candidates.len(), 1);
            let selected = &initial.candidates[0];
            assert_eq!(selected.candidate_id, b"src/beta.rs");
            assert_eq!(selected.blob_id, hits[1].blob);
            assert_eq!(selected.initial_rank, 1);
            assert_eq!(selected.initial_score_q16, 65_536 / 61);
            assert!(matches!(one.stream.terminal(),
                Some(RefinementTerminal::RefinementFailed(f))
                    if f.initial_preserved && f.initial_frame_digest == initial.frame_digest
            ));
            let wider = run(&OnlyBeta, 2, None).unwrap();
            assert_eq!(wider.stream.initial().unwrap(), initial);
            for at in [
                CancellationPoint::BeforeAuthorize,
                CancellationPoint::DuringAuthorize,
            ] {
                assert!(matches!(
                    run(&OnlyBeta, 1, Some(at)),
                    Err(RetrievalError::Source(
                        crate::NodeWorkspaceRefusal::Cancelled { .. }
                    ))
                ));
            }
            let interrupted =
                run(&OnlyBeta, 1, Some(CancellationPoint::BeforeGraphChannel)).unwrap();
            assert_eq!(interrupted.stream.initial().unwrap(), initial);
            assert!(matches!(interrupted.stream.terminal(),
                Some(RefinementTerminal::RefinementFailed(f))
                    if f.initial_preserved && f.drained &&
                        matches!(f.reason, RefinementFailureReason::Cancelled { at: CancellationPoint::BeforeGraphChannel })
            ));
            let retry = run(&OnlyBeta, 1, None).unwrap();
            assert_eq!(retry.stream.initial().unwrap(), initial);
            node.shutdown().unwrap();
        }
    }

    #[test]
    fn node_refinement_bridge_refines_real_initial_reports_in_sha1_and_sha256_and_refuses_mixed_rcr()
     {
        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let scratch = Scratch::new();
            let (node, branch, commit) = seed_node_with_files(&scratch, format);

            node.runtime()
                .block_on(node.build_source_index_local_in(
                    &node.outbox_delivery_context(),
                    &branch,
                    None,
                    Some(commit),
                    None,
                    Default::default(),
                ))
                .expect("build lexical index");
            node.runtime()
                .block_on(node.build_source_symbol_index_local_in(
                    &node.outbox_delivery_context(),
                    &branch,
                    None,
                    Some(commit),
                    None,
                    Default::default(),
                ))
                .expect("build symbol index");

            let read = SourceReadContext::trusted_local_native(&node);
            let query = InitialQuery::new(&[b"needle_shared".to_vec()], &[]).expect("query");
            let report = node
                .runtime()
                .block_on(node.search_source_initial_local_in(
                    &node.outbox_delivery_context(),
                    &read,
                    &branch,
                    None,
                    None,
                    &Checkpoints::default(),
                    &query,
                    InitialLimits::default(),
                ))
                .expect("initial retrieval");
            assert_eq!(report.content().results.hits.len(), 2);

            let source = report.source();
            let nodes = vec![GraphNodeId::new(1), GraphNodeId::new(2)];
            let edges = vec![GraphEdge::new(GraphNodeId::new(1), GraphNodeId::new(2), 1)];
            let vertices_root = canonical_vertices_root(&nodes).expect("vertices root");
            let edges_root = canonical_edges_root(true, &edges).expect("edges root");
            let gbody = GraphGenerationBody::new(
                GraphViewId::try_new(b"node-deps").expect("view"),
                GraphSchemaId::new(SchemaFamily::from_static("code-graph"), 1, 0),
                GraphAuthorityClass::DeterministicDerived,
                GraphSourceStamp {
                    source_rcr_id: source.source_rcr,
                    source_forge_position_root: source.forge_position_root,
                    builder_profile: BuilderProfileId::try_new(b"fg031-ppr-v1").expect("profile"),
                    parser_model_root: node_digest(b"no-model"),
                },
                vertices_root,
                edges_root,
                node_digest(b"m"),
                node_digest(b"ev"),
                None,
            );
            let graph = GraphRefinementInput {
                generation: gbody,
                directed: true,
                nodes,
                edges,
                pagerank: PageRankConfig::new(12, 850_000),
                resource_receipt_root: node_digest(b"rcpt"),
                weight: GraphRefinementWeight { multiplier: 2 },
            };
            let mut inputs = CandidateRefinementInputs::default();
            inputs
                .graph_nodes
                .insert(b"src/alpha.rs".to_vec(), GraphNodeId::new(1));
            inputs
                .graph_nodes
                .insert(b"src/beta.rs".to_vec(), GraphNodeId::new(2));

            let target = AsciiSlug::try_new("target", b"linux-x86-64").expect("target");
            let mut cache = TenantScopedRefinementCache::new(4, 32 * 1024);

            // 1. Permitted twin: graph refinement succeeds while D10 semantic
            //    abstains cleanly with ModelAbsent, promoting src/beta.rs.
            let exec = node
                .refine_source_initial_local_in(
                    &read,
                    &report,
                    NodeRefinementConfig {
                        query_digest: node_digest(b"needle_shared"),
                        target,
                        context_limits: ContextLimits::default(),
                        refinement_budget: RefinementBudget::default(),
                        graph_input: Some(&graph),
                        semantic_policy: SemanticModelPolicy::LexicalFirstNoModel,
                        authorizer: &AllowAllAuthorizer,
                        candidate_inputs: &inputs,
                        options: RefinementOptions::default(),
                    },
                    Some(&mut cache),
                    &mut |_| false,
                )
                .expect("refine succeeds");
            assert_eq!(exec.stream.phase(), StreamPhase::Refined);
            let Some(RefinementTerminal::Refined(refined)) = exec.stream.terminal() else {
                panic!("expected Refined");
            };
            assert_eq!(refined.candidates[0].candidate_id, b"src/beta.rs");
            assert_eq!(
                refined.semantic_fallback,
                Some(SemanticFallbackReason::ModelAbsent)
            );
            assert!(refined.graph_witness.is_some());

            // 2. Planted authorization negative: mismatched SourceReadContext
            //    is refused BEFORE refinement or cache access.
            let wrong_read = SourceReadContext::trusted_local_cli(&node);
            let auth_err = node
                .refine_source_initial_local_in(
                    &wrong_read,
                    &report,
                    NodeRefinementConfig {
                        query_digest: node_digest(b"needle_shared"),
                        target,
                        context_limits: ContextLimits::default(),
                        refinement_budget: RefinementBudget::default(),
                        graph_input: Some(&graph),
                        semantic_policy: SemanticModelPolicy::LexicalFirstNoModel,
                        authorizer: &AllowAllAuthorizer,
                        candidate_inputs: &inputs,
                        options: RefinementOptions::default(),
                    },
                    Some(&mut cache),
                    &mut |_| false,
                )
                .expect_err("mismatched SourceReadContext must fail closed");
            assert!(matches!(auth_err, RetrievalError::Invalid(_)));
            assert_eq!(cache.stats().hits, 0);

            // 3. Planted mixed-generation negative: graph generation pinned to a
            //    mismatched RCR fails closed with MixedGeneration while preserving Initial.
            let wrong_rcr = fgit_types::RepositoryCommitId::from_internal_object_id(
                fgit_crypto::internal_object_id(
                    IdentityDomain::RepositoryCommitRecord,
                    NODE_REFINEMENT_SCHEMA,
                    fgit_types::CANONICAL_CODEC_VERSION,
                    b"stale-rcr-mismatch",
                ),
            )
            .expect("wrong rcr");
            let bad_gbody = GraphGenerationBody::new(
                GraphViewId::try_new(b"node-deps").expect("view"),
                GraphSchemaId::new(SchemaFamily::from_static("code-graph"), 1, 0),
                GraphAuthorityClass::DeterministicDerived,
                GraphSourceStamp {
                    source_rcr_id: wrong_rcr,
                    source_forge_position_root: source.forge_position_root,
                    builder_profile: BuilderProfileId::try_new(b"fg031-ppr-v1").expect("profile"),
                    parser_model_root: node_digest(b"no-model"),
                },
                vertices_root,
                edges_root,
                node_digest(b"m"),
                node_digest(b"ev"),
                None,
            );
            let bad_graph = GraphRefinementInput {
                generation: bad_gbody,
                ..graph.clone()
            };
            let bad_exec = node
                .refine_source_initial_local_in(
                    &read,
                    &report,
                    NodeRefinementConfig {
                        query_digest: node_digest(b"needle_shared"),
                        target,
                        context_limits: ContextLimits::default(),
                        refinement_budget: RefinementBudget::default(),
                        graph_input: Some(&bad_graph),
                        semantic_policy: SemanticModelPolicy::LexicalFirstNoModel,
                        authorizer: &AllowAllAuthorizer,
                        candidate_inputs: &inputs,
                        options: RefinementOptions::default(),
                    },
                    None,
                    &mut |_| false,
                )
                .expect("mixed generation returns typed RefinementFailed");
            assert!(matches!(
                bad_exec.stream.terminal(),
                Some(RefinementTerminal::RefinementFailed(f))
                    if f.initial_preserved
                        && matches!(
                            f.reason,
                            RefinementFailureReason::MixedGeneration { channel: "graph", .. }
                        )
            ));

            // 4. Planted tampered-edges negative: substituting edges under a valid
            //    generation_id fails closed against generation.edges_root().
            let mut tampered_graph = graph;
            tampered_graph
                .edges
                .push(GraphEdge::new(GraphNodeId::new(2), GraphNodeId::new(1), 1));
            let tampered_exec = node
                .refine_source_initial_local_in(
                    &read,
                    &report,
                    NodeRefinementConfig {
                        query_digest: node_digest(b"needle_shared"),
                        target,
                        context_limits: ContextLimits::default(),
                        refinement_budget: RefinementBudget::default(),
                        graph_input: Some(&tampered_graph),
                        semantic_policy: SemanticModelPolicy::LexicalFirstNoModel,
                        authorizer: &AllowAllAuthorizer,
                        candidate_inputs: &inputs,
                        options: RefinementOptions::default(),
                    },
                    None,
                    &mut |_| false,
                )
                .expect("tampered graph returns typed RefinementFailed");
            assert!(matches!(
                tampered_exec.stream.terminal(),
                Some(RefinementTerminal::RefinementFailed(f))
                    if f.initial_preserved
                        && matches!(
                            f.reason,
                            RefinementFailureReason::MixedGeneration { channel: "graph", .. }
                        )
            ));

            node.shutdown().expect("shutdown node");
        }
    }
}
