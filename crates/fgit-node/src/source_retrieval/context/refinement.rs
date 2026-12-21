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
use std::fmt::Write as _;

use fgit_crypto::{
    IdentityDomain, internal_algorithm_id, internal_digest_value, internal_object_id,
};
use fgit_forge::history::related::RelatedReport;
use fgit_graph::GraphNodeId;
use fgit_graph::refinement::celf_context::select_celf_context_packet_with_checkpoint;
use fgit_graph::refinement::{
    AllowAllAuthorizer, CancellationPoint, CandidateAuthorizer, CelfContextCandidate,
    CelfContextConfig, CelfContextSelectionReceipt, CelfSelectionMode, CelfSelectionRefusal,
    DEFAULT_MIN_CELF_CANDIDATES, GraphRefinementInput, InitialCandidate, PureRustSemanticReranker,
    REFINEMENT_ARITHMETIC_PROFILE, RefinementBudget, RefinementChannel, RefinementExecution,
    RefinementIdentity, RefinementOptions, RefinementPipeline, RefinementProfileId,
    RefinementRequest, RefinementTerminal, SearchGenerationVector, SemanticFallbackReason,
    SemanticFeatureVector, SemanticModelPolicy, SemanticRerankerSpec, TenantAuthorizationScope,
    TenantScopedRefinementCache, build_local_candidate_graph_input, build_local_sparse_reranker,
    build_local_statistical_evidence, extract_celf_unit_relevances, extract_local_ngram_features,
};
use fgit_statistics::fallback::{PolicyGate, PolicySelection};
use fgit_types::{
    AsciiSlug, CANONICAL_CODEC_VERSION, Digest, PrincipalId, RepositoryAuthorityHeadId,
    RepositoryCommitId, SchemaFamily, SchemaId,
};

use super::ranked::ContextRanking;
use super::{ContextLimits, InitialReport, ReportRows, RetrievalError};
use crate::OneNode;
use crate::source_retrieval::authorization::SourceReadContext;
use crate::source_retrieval::current_index::LexicalSource;
use crate::source_retrieval::current_index::initial::RevalidatedInitialReport;

const NODE_REFINEMENT_SCHEMA: SchemaId =
    SchemaId::new(SchemaFamily::from_static("node-search-refinement"), 1, 0);

/// Explicit profile slug emitted by [`OneNode::refine_source_initial_local_in`].
pub const NODE_REFINEMENT_PROFILE: &str = "fg032c-node-progressive-v1";
/// Opt-in source context selection using the live packet's winners.
pub const CELF_PROFILE: &str = "context-celf-v1";

/// Maximum wall/work budget in milliseconds admitted for live refinement.
pub const MAX_REFINE_BUDGET_MS: u64 = 60_000;
/// Default refinement budget in milliseconds when `refine_mode=hybrid` is selected.
pub const DEFAULT_REFINE_BUDGET_MS: u64 = 50;
/// Maximum CELF Context Packet token budget admitted per request.
pub const MAX_CELF_TOKEN_BUDGET: u64 = 1_048_576;
/// Default CELF Context Packet token budget.
pub const DEFAULT_CELF_TOKEN_BUDGET: u64 = 8_192;

/// Caller-selected live refinement mode (`frankengit-6f16`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RefineMode {
    /// Run deterministic local graph + offline pure-Rust n-gram semantic refinement
    /// and integer Knapsack-CELF context packet selection within hard budgets.
    Hybrid,
    /// Disable semantic/graph boosts and emit deterministic lexical-only fallback.
    LexicalOnly,
}

impl RefineMode {
    /// Canonical lowercase representation used in CLI, HTTP, and MCP surfaces.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hybrid => "hybrid",
            Self::LexicalOnly => "lexical-only",
        }
    }

    /// Parses a caller-supplied `refine_mode` value fail-closed.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "hybrid" => Some(Self::Hybrid),
            "lexical-only" => Some(Self::LexicalOnly),
            _ => None,
        }
    }
}

/// Request-scoped options for live progressive refinement and CELF selection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LiveRefinementOptions {
    /// Requested refinement mode (`hybrid` or `lexical-only`).
    pub mode: RefineMode,
    /// Hard budget in milliseconds (`0` selects deterministic lexical-only fallback).
    pub refine_budget_ms: u64,
    /// Optional token budget for Knapsack-CELF context packet selection.
    pub celf_token_budget: Option<u64>,
    /// Minimum pool size before engaging CELF instead of canonical top-K fallback.
    pub min_celf_candidates: usize,
}

impl Default for LiveRefinementOptions {
    fn default() -> Self {
        Self {
            mode: RefineMode::Hybrid,
            refine_budget_ms: DEFAULT_REFINE_BUDGET_MS,
            celf_token_budget: None,
            min_celf_candidates: DEFAULT_MIN_CELF_CANDIDATES,
        }
    }
}

/// Complete live refinement output returned by
/// [`OneNode::execute_live_source_refinement_in`] and
/// [`OneNode::execute_live_revalidated_refinement_in`].
#[derive(Clone, Debug)]
pub struct LiveRefinementResult {
    /// Mode requested by the caller.
    pub mode: RefineMode,
    /// Budget in milliseconds supplied by the caller.
    pub refine_budget_ms: u64,
    /// `true` iff hybrid graph+semantic refinement succeeded without fallback.
    pub semantic_refinement: bool,
    /// Complete progressive stream returned by `RefinementPipeline::execute`.
    pub execution: RefinementExecution,
    /// Integer-only Knapsack-CELF Context Packet selection receipt.
    pub celf_receipt: CelfContextSelectionReceipt,
    /// Canonical SHA-256 digest of the single immutable `SearchGenerationVector`.
    pub generation_vector_digest: Digest,
}

impl LiveRefinementResult {
    /// Rejoin a gateway selection to the read that produced its Initial frame.
    /// Only the already authorized candidates can supply path and blob pairs.
    pub(super) fn hydration_candidates(
        &self,
        read: &SourceReadContext,
        report: ReportRows<'_>,
        candidate_files: usize,
        limits: ContextLimits,
    ) -> Result<&[InitialCandidate], RetrievalError> {
        let initial = self
            .execution
            .stream
            .initial()
            .ok_or(RetrievalError::Invalid("missing packet candidates"))?;
        let vector = &initial.identity.generation_vector;
        if initial.identity.capability_scope != build_capability_scope(read, report.source)
            || vector.source_rcr_id != report.source.source_rcr
            || vector.source_forge_position_root != report.source.forge_position_root
        {
            return Err(RetrievalError::MixedSource);
        }
        if vector.lexical_generation != report.generations.lexical.generation_id
            || vector.symbol_generation
                != report.generations.symbols.as_ref().map(|g| g.generation_id)
            || vector
                .digest()
                .map_err(|_| RetrievalError::MixedGeneration)?
                != self.generation_vector_digest
        {
            return Err(RetrievalError::MixedGeneration);
        }
        if initial.identity.query_digest
            != node_digest(&join_query_terms(report.content.query.terms()))
        {
            return Err(RetrievalError::Invalid("context packet query"));
        }
        let receipt = &self.celf_receipt;
        if initial.candidates.len() != candidate_files.min(super::MAX_FILES)
            || receipt.candidate_count != initial.candidates.len()
            || receipt.selected_ids.len() > limits.max_files
            || receipt.total_tokens > receipt.token_budget
        {
            return Err(RetrievalError::Invalid("context packet inventory"));
        }
        Ok(&initial.candidates)
    }
}

/// Complete live refinement output for `fg related` / HTTP `/api/v1/source/related`
/// / MCP `frankengit_source_related`.
#[derive(Clone, Debug)]
pub struct RelatedLiveRefinement {
    /// Mode requested by the caller.
    pub mode: RefineMode,
    /// Budget in milliseconds supplied by the caller.
    pub refine_budget_ms: u64,
    /// `true` iff hybrid graph+semantic refinement succeeded without fallback.
    pub semantic_refinement: bool,
    /// Complete progressive stream returned by `RefinementPipeline::execute`.
    pub execution: RefinementExecution,
    /// Integer-only Knapsack-CELF Context Packet selection receipt.
    pub celf_receipt: CelfContextSelectionReceipt,
    /// Canonical SHA-256 digest of the single immutable `SearchGenerationVector`.
    pub generation_vector_digest: Digest,
}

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

        let capability_scope = build_capability_scope(read, source);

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

    /// Executes live progressive graph+semantic refinement AND integer
    /// Knapsack-CELF Context Packet selection over an authenticated exact-head
    /// [`InitialReport`], calling [`OneNode::refine_source_initial_local_in`]
    /// directly in production (`frankengit-6f16`).
    ///
    /// Enforces authorization-before-disclosure strictly: unauthorized paths
    /// are filtered out BEFORE feature extraction, local graph construction,
    /// semantic reranking, or CELF packet selection.
    pub fn execute_live_source_refinement_in(
        &self,
        read: &SourceReadContext,
        report: &InitialReport,
        query_terms: &[Vec<u8>],
        context_limits: ContextLimits,
        options: LiveRefinementOptions,
        authorizer: &dyn CandidateAuthorizer,
        cache: Option<&mut TenantScopedRefinementCache>,
        cancelled_at: &mut impl FnMut(CancellationPoint) -> bool,
    ) -> Result<LiveRefinementResult, RetrievalError> {
        self.execute_live_source_refinement_with_cap_in(
            read,
            report,
            query_terms,
            context_limits,
            context_limits.max_files,
            options,
            authorizer,
            cache,
            cancelled_at,
        )
    }

    // A packet can consider more authorized rows than it may hydrate. Keep
    // the original public API's single cap for callers seeking only a receipt.
    pub(crate) fn execute_live_source_refinement_with_cap_in(
        &self,
        read: &SourceReadContext,
        report: &InitialReport,
        query_terms: &[Vec<u8>],
        context_limits: ContextLimits,
        packet_max_files: usize,
        options: LiveRefinementOptions,
        authorizer: &dyn CandidateAuthorizer,
        cache: Option<&mut TenantScopedRefinementCache>,
        cancelled_at: &mut impl FnMut(CancellationPoint) -> bool,
    ) -> Result<LiveRefinementResult, RetrievalError> {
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
        let capability_scope = build_capability_scope(read, source);
        let pre_ranking = ContextRanking::build_filtered(
            ReportRows::from(report),
            self.object_format,
            context_limits,
            &|| !read.is_live(),
            |path, blob| {
                live(CancellationPoint::DuringAuthorize)?;
                Ok(authorizer.authorizes_candidate(&capability_scope, path, blob))
            },
        )?;

        let target = current_target_slug();
        let query_bytes = join_query_terms(query_terms);
        let query_digest = node_digest(&query_bytes);
        let query_features = extract_local_ngram_features(&query_bytes);

        let mut candidate_inputs = CandidateRefinementInputs::default();
        let mut features_by_path: BTreeMap<Vec<u8>, SemanticFeatureVector> = BTreeMap::new();
        for file in pre_ranking.selected() {
            live(CancellationPoint::DuringAuthorize)?;
            let feat = extract_local_ngram_features(file.path());
            features_by_path.insert(file.path().to_vec(), feat.clone());
            candidate_inputs
                .semantic_features
                .insert(file.path().to_vec(), feat);
        }

        let engage_hybrid = options.mode == RefineMode::Hybrid
            && options.refine_budget_ms > 0
            && !pre_ranking.selected().is_empty();

        let (graph_input, neighbors_by_path) = if engage_hybrid {
            let feat_refs: Vec<(&[u8], &SemanticFeatureVector)> = features_by_path
                .iter()
                .map(|(p, f)| (p.as_slice(), f))
                .collect();
            let (graph, path_to_node, neighbors) = build_local_candidate_graph_input(
                source.source_rcr,
                source.forge_position_root.clone(),
                &feat_refs,
            )
            .map_err(|_| RetrievalError::Invalid("local refinement graph"))?;
            candidate_inputs.graph_nodes = path_to_node;
            (Some(graph), neighbors)
        } else {
            (None, BTreeMap::new())
        };

        let reranker = if engage_hybrid {
            Some(
                build_local_sparse_reranker(
                    source.source_rcr,
                    source.forge_position_root.clone(),
                    target.clone(),
                )
                .map_err(|_| RetrievalError::Invalid("local sparse reranker"))?,
            )
        } else {
            None
        };

        let semantic_policy = match reranker.as_ref() {
            Some(model) => {
                let stats = build_local_statistical_evidence(
                    "live_source_refinement",
                    "hybrid_graph_semantic",
                    pre_ranking.selected().len(),
                    PolicySelection::Candidate,
                )
                .ok_or(RetrievalError::Invalid("statistical evidence binding"))?;
                SemanticModelPolicy::OfflinePureRust(SemanticRerankerSpec {
                    reranker: model,
                    query_features,
                    policy_gate: PolicyGate::all_clear(),
                    regime_config: None,
                    statistical_evidence: stats,
                })
            }
            None => SemanticModelPolicy::Disabled,
        };

        let refinement_budget = budget_for_ms(options.refine_budget_ms);
        let pipeline_options = RefinementOptions {
            allow_graph_only_refinement: engage_hybrid,
            require_semantic_channel: false,
        };

        let execution = self.refine_source_initial_local_in(
            read,
            report,
            NodeRefinementConfig {
                query_digest,
                target,
                context_limits,
                refinement_budget,
                graph_input: graph_input.as_ref(),
                semantic_policy,
                authorizer,
                candidate_inputs: &candidate_inputs,
                options: pipeline_options,
            },
            cache,
            cancelled_at,
        )?;

        finalize_live_refinement(
            options,
            ContextLimits {
                max_files: packet_max_files,
                ..context_limits
            },
            execution,
            &features_by_path,
            &neighbors_by_path,
            || read.is_live() && !cancelled_at(CancellationPoint::BeforeFinalize),
        )
    }

    /// Executes live progressive graph+semantic refinement AND integer
    /// Knapsack-CELF Context Packet selection over an authenticated
    /// current-source [`RevalidatedInitialReport`] (`index_source=current-native-v1`).
    pub fn execute_live_revalidated_refinement_in(
        &self,
        read: &SourceReadContext,
        report: &RevalidatedInitialReport,
        query_terms: &[Vec<u8>],
        context_limits: ContextLimits,
        options: LiveRefinementOptions,
        authorizer: &dyn CandidateAuthorizer,
        cache: Option<&mut TenantScopedRefinementCache>,
        cancelled_at: &mut impl FnMut(CancellationPoint) -> bool,
    ) -> Result<LiveRefinementResult, RetrievalError> {
        self.execute_live_revalidated_refinement_with_cap_in(
            read,
            report,
            query_terms,
            context_limits,
            context_limits.max_files,
            options,
            authorizer,
            cache,
            cancelled_at,
        )
    }

    // A packet can consider more authorized rows than it may hydrate. Keep
    // the original public API's single cap for callers seeking only a receipt.
    pub(crate) fn execute_live_revalidated_refinement_with_cap_in(
        &self,
        read: &SourceReadContext,
        report: &RevalidatedInitialReport,
        query_terms: &[Vec<u8>],
        context_limits: ContextLimits,
        packet_max_files: usize,
        options: LiveRefinementOptions,
        authorizer: &dyn CandidateAuthorizer,
        cache: Option<&mut TenantScopedRefinementCache>,
        cancelled_at: &mut impl FnMut(CancellationPoint) -> bool,
    ) -> Result<LiveRefinementResult, RetrievalError> {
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

        let source = report.current_source();
        let generations = report.generations();
        let capability_scope = build_capability_scope(read, source);
        let ranking = ContextRanking::build_filtered(
            ReportRows::from(report),
            self.object_format,
            context_limits,
            &|| !read.is_live(),
            |path, blob| {
                live(CancellationPoint::DuringAuthorize)?;
                Ok(authorizer.authorizes_candidate(&capability_scope, path, blob))
            },
        )?;

        let target = current_target_slug();
        let query_bytes = join_query_terms(query_terms);
        let query_digest = node_digest(&query_bytes);
        let query_features = extract_local_ngram_features(&query_bytes);

        let mut features_by_path: BTreeMap<Vec<u8>, SemanticFeatureVector> = BTreeMap::new();
        for file in ranking.selected() {
            live(CancellationPoint::DuringAuthorize)?;
            features_by_path.insert(
                file.path().to_vec(),
                extract_local_ngram_features(file.path()),
            );
        }

        let engage_hybrid = options.mode == RefineMode::Hybrid
            && options.refine_budget_ms > 0
            && !ranking.selected().is_empty();

        let (graph_input, path_to_node, neighbors_by_path) = if engage_hybrid {
            let feat_refs: Vec<(&[u8], &SemanticFeatureVector)> = features_by_path
                .iter()
                .map(|(p, f)| (p.as_slice(), f))
                .collect();
            let (graph, nodes, neighbors) = build_local_candidate_graph_input(
                source.source_rcr,
                source.forge_position_root.clone(),
                &feat_refs,
            )
            .map_err(|_| RetrievalError::Invalid("local refinement graph"))?;
            (Some(graph), nodes, neighbors)
        } else {
            (None, BTreeMap::new(), BTreeMap::new())
        };

        let reranker = if engage_hybrid {
            Some(
                build_local_sparse_reranker(
                    source.source_rcr,
                    source.forge_position_root.clone(),
                    target.clone(),
                )
                .map_err(|_| RetrievalError::Invalid("local sparse reranker"))?,
            )
        } else {
            None
        };

        let graph_generation = match graph_input.as_ref() {
            Some(graph) => Some(
                graph
                    .generation
                    .generation_id()
                    .map_err(|_| RetrievalError::Invalid("graph generation identity"))?,
            ),
            None => None,
        };
        let semantic_generation = reranker.as_ref().map(|r| r.manifest().semantic_generation);

        let generation_vector = SearchGenerationVector {
            source_rcr_id: source.source_rcr,
            source_forge_position_root: source.forge_position_root.clone(),
            lexical_generation: generations.lexical.generation_id,
            symbol_generation: generations.symbols.as_ref().map(|g| g.generation_id),
            graph_generation,
            semantic_generation,
        };

        let profile = RefinementProfileId {
            profile: AsciiSlug::try_new("refinement_profile", NODE_REFINEMENT_PROFILE.as_bytes())
                .map_err(|_| RetrievalError::Invalid("refinement profile slug"))?,
            target,
            arithmetic_fingerprint: node_digest(REFINEMENT_ARITHMETIC_PROFILE.as_bytes()),
        };

        let refinement_budget = budget_for_ms(options.refine_budget_ms);
        let identity = RefinementIdentity {
            query_digest,
            generation_vector,
            capability_scope,
            budget: refinement_budget,
            profile,
        };

        let mut initial_candidates = Vec::with_capacity(ranking.selected().len());
        for (idx, file) in ranking.selected().iter().enumerate() {
            live(CancellationPoint::DuringAuthorize)?;
            let path = file.path().to_vec();
            initial_candidates.push(InitialCandidate {
                candidate_id: path.clone(),
                blob_id: file.blob(),
                initial_rank: u32::try_from(idx + 1).unwrap_or(u32::MAX),
                initial_score_q16: u64::from(file.score_q16()),
                graph_node: path_to_node.get(&path).copied(),
                semantic_features: features_by_path.get(&path).cloned(),
            });
        }

        let semantic_policy = match reranker.as_ref() {
            Some(model) => {
                let stats = build_local_statistical_evidence(
                    "live_revalidated_refinement",
                    "hybrid_graph_semantic",
                    initial_candidates.len(),
                    PolicySelection::Candidate,
                )
                .ok_or(RetrievalError::Invalid("statistical evidence binding"))?;
                SemanticModelPolicy::OfflinePureRust(SemanticRerankerSpec {
                    reranker: model,
                    query_features,
                    policy_gate: PolicyGate::all_clear(),
                    regime_config: None,
                    statistical_evidence: stats,
                })
            }
            None => SemanticModelPolicy::Disabled,
        };

        let mut live_or_cancelled = |point| !read.is_live() || cancelled_at(point);
        let execution = RefinementPipeline::execute(
            RefinementRequest {
                identity,
                initial_candidates: &initial_candidates,
                graph_input: graph_input.as_ref(),
                semantic_policy,
                authorizer,
                options: RefinementOptions {
                    allow_graph_only_refinement: engage_hybrid,
                    require_semantic_channel: false,
                },
            },
            cache,
            &mut live_or_cancelled,
        )
        .map_err(|_| RetrievalError::Invalid("progressive refinement protocol"))?;

        finalize_live_refinement(
            options,
            ContextLimits {
                max_files: packet_max_files,
                ..context_limits
            },
            execution,
            &features_by_path,
            &neighbors_by_path,
            || !live_or_cancelled(CancellationPoint::BeforeFinalize),
        )
    }

    /// Executes live progressive graph+semantic refinement AND integer
    /// Knapsack-CELF subset selection over a verified [`RelatedReport`]
    /// (`fg related`, HTTP `/api/v1/source/related`, MCP `frankengit_source_related`).
    pub fn refine_related_report_local_in(
        &self,
        head: RepositoryAuthorityHeadId,
        report: &RelatedReport,
        options: LiveRefinementOptions,
        cancelled_at: &mut impl FnMut(CancellationPoint) -> bool,
    ) -> Result<RelatedLiveRefinement, RetrievalError> {
        let mut stamp_payload = Vec::new();
        stamp_payload.extend_from_slice(head.as_internal_object_id().digest().as_bytes());
        stamp_payload.extend_from_slice(report.tip.as_bytes());
        let rcr_obj = internal_object_id(
            IdentityDomain::RepositoryCommitRecord,
            NODE_REFINEMENT_SCHEMA,
            CANONICAL_CODEC_VERSION,
            &stamp_payload,
        );
        let source_rcr = RepositoryCommitId::from_internal_object_id(rcr_obj)
            .map_err(|_| RetrievalError::Invalid("related rcr identity"))?;
        let forge_root = node_digest(&stamp_payload);
        let lex_obj = internal_object_id(
            IdentityDomain::Generation,
            NODE_REFINEMENT_SCHEMA,
            CANONICAL_CODEC_VERSION,
            &[b"related-cochange-gen".as_slice(), &stamp_payload].concat(),
        );
        let lex_gen = fgit_graph::GraphGenerationId::from_internal_object_id(lex_obj)
            .map_err(|_| RetrievalError::Invalid("related generation identity"))?;

        let target = current_target_slug();
        let query_bytes = join_query_terms(&report.seed_paths);
        let query_digest = node_digest(&query_bytes);
        let query_features = extract_local_ngram_features(&query_bytes);

        let mut features_by_path: BTreeMap<Vec<u8>, SemanticFeatureVector> = BTreeMap::new();
        for file in &report.files {
            features_by_path.insert(file.path.clone(), extract_local_ngram_features(&file.path));
        }

        let engage_hybrid = options.mode == RefineMode::Hybrid
            && options.refine_budget_ms > 0
            && !report.files.is_empty();

        let (graph_input, path_to_node, neighbors_by_path) = if engage_hybrid {
            let feat_refs: Vec<(&[u8], &SemanticFeatureVector)> = features_by_path
                .iter()
                .map(|(p, f)| (p.as_slice(), f))
                .collect();
            let (graph, nodes, neighbors) =
                build_local_candidate_graph_input(source_rcr, forge_root.clone(), &feat_refs)
                    .map_err(|_| RetrievalError::Invalid("related refinement graph"))?;
            (Some(graph), nodes, neighbors)
        } else {
            (None, BTreeMap::new(), BTreeMap::new())
        };

        let reranker = if engage_hybrid {
            Some(
                build_local_sparse_reranker(source_rcr, forge_root.clone(), target.clone())
                    .map_err(|_| RetrievalError::Invalid("related sparse reranker"))?,
            )
        } else {
            None
        };

        let graph_generation = match graph_input.as_ref() {
            Some(g) => Some(
                g.generation
                    .generation_id()
                    .map_err(|_| RetrievalError::Invalid("related graph gen"))?,
            ),
            None => None,
        };
        let semantic_generation = reranker.as_ref().map(|r| r.manifest().semantic_generation);

        let generation_vector = SearchGenerationVector {
            source_rcr_id: source_rcr,
            source_forge_position_root: forge_root,
            lexical_generation: lex_gen,
            symbol_generation: None,
            graph_generation,
            semantic_generation,
        };
        let capability_scope = TenantAuthorizationScope {
            tenant_id: self.tenant_id,
            repository_id: self.repository_id,
            principal_id: PrincipalId::from_bytes([0; 16]),
            scope_digest: node_digest(b"related-cochange-scope"),
        };
        let profile = RefinementProfileId {
            profile: AsciiSlug::try_new("refinement_profile", NODE_REFINEMENT_PROFILE.as_bytes())
                .map_err(|_| RetrievalError::Invalid("refinement profile slug"))?,
            target,
            arithmetic_fingerprint: node_digest(REFINEMENT_ARITHMETIC_PROFILE.as_bytes()),
        };
        let identity = RefinementIdentity {
            query_digest,
            generation_vector,
            capability_scope,
            budget: budget_for_ms(options.refine_budget_ms),
            profile,
        };

        let initial_candidates: Vec<InitialCandidate> = report
            .files
            .iter()
            .enumerate()
            .map(|(idx, file)| InitialCandidate {
                candidate_id: file.path.clone(),
                blob_id: file.blob,
                initial_rank: u32::try_from(idx + 1).unwrap_or(u32::MAX),
                initial_score_q16: u64::try_from(file.shared_commits)
                    .unwrap_or(1)
                    .saturating_mul(65_536),
                graph_node: path_to_node.get(&file.path).copied(),
                semantic_features: features_by_path.get(&file.path).cloned(),
            })
            .collect();

        let semantic_policy = match reranker.as_ref() {
            Some(model) => {
                let stats = build_local_statistical_evidence(
                    "live_related_refinement",
                    "hybrid_cochange_semantic",
                    initial_candidates.len(),
                    PolicySelection::Candidate,
                )
                .ok_or(RetrievalError::Invalid("related statistical evidence"))?;
                SemanticModelPolicy::OfflinePureRust(SemanticRerankerSpec {
                    reranker: model,
                    query_features,
                    policy_gate: PolicyGate::all_clear(),
                    regime_config: None,
                    statistical_evidence: stats,
                })
            }
            None => SemanticModelPolicy::Disabled,
        };

        let execution = RefinementPipeline::execute(
            RefinementRequest {
                identity,
                initial_candidates: &initial_candidates,
                graph_input: graph_input.as_ref(),
                semantic_policy,
                authorizer: &AllowAllAuthorizer,
                options: RefinementOptions {
                    allow_graph_only_refinement: engage_hybrid,
                    require_semantic_channel: false,
                },
            },
            None,
            cancelled_at,
        )
        .map_err(|_| RetrievalError::Invalid("related refinement protocol"))?;

        let limits = ContextLimits {
            max_files: report.files.len().clamp(1, 32),
            ..ContextLimits::default()
        };
        let live = finalize_live_refinement(
            options,
            limits,
            execution,
            &features_by_path,
            &neighbors_by_path,
            || !cancelled_at(CancellationPoint::BeforeFinalize),
        )?;
        Ok(RelatedLiveRefinement {
            mode: live.mode,
            refine_budget_ms: live.refine_budget_ms,
            semantic_refinement: live.semantic_refinement,
            execution: live.execution,
            celf_receipt: live.celf_receipt,
            generation_vector_digest: live.generation_vector_digest,
        })
    }
}

fn build_capability_scope(
    read: &SourceReadContext,
    source: &LexicalSource,
) -> TenantAuthorizationScope {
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
        scope_material.extend_from_slice(&auth.grant_root().algorithm().code_point().to_be_bytes());
        push_field(&mut scope_material, auth.grant_root().bytes().as_bytes());
        push_field(&mut scope_material, auth.run_commitment());
    } else {
        scope_material.push(0);
    }
    TenantAuthorizationScope {
        tenant_id: source.namespace.tenant,
        repository_id: source.namespace.repository,
        principal_id,
        scope_digest: node_digest(&scope_material),
    }
}

fn current_target_slug() -> AsciiSlug {
    let raw = format!(
        "{}-{}",
        std::env::consts::OS,
        std::env::consts::ARCH.replace('_', "-")
    );
    AsciiSlug::try_new("target", raw.as_bytes())
        .unwrap_or_else(|_| AsciiSlug::from_static("linux-x86-64"))
}

fn join_query_terms(terms: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, term) in terms.iter().enumerate() {
        if i != 0 {
            out.push(b' ');
        }
        out.extend_from_slice(term);
    }
    out
}

fn budget_for_ms(refine_budget_ms: u64) -> RefinementBudget {
    let base = RefinementBudget::default();
    if refine_budget_ms == 0 {
        return base;
    }
    // Scale graph/work budgets deterministically with `refine_budget_ms` while
    // staying strictly inside hard safety ceilings (`AGENTS.md` §14).
    let clamped = refine_budget_ms.clamp(1, MAX_REFINE_BUDGET_MS);
    let max_work = clamped.saturating_mul(5_000).clamp(1_000, 10_000_000);
    let max_graph_ops = clamped.saturating_mul(10_000).clamp(1_000, 10_000_000);
    RefinementBudget {
        max_work_units: max_work,
        max_graph_operations: max_graph_ops,
        ..base
    }
}

impl From<CelfSelectionRefusal> for RetrievalError {
    fn from(_: CelfSelectionRefusal) -> Self {
        Self::Invalid("celf context packet selection")
    }
}

fn finalize_live_refinement(
    options: LiveRefinementOptions,
    context_limits: ContextLimits,
    execution: RefinementExecution,
    features_by_path: &BTreeMap<Vec<u8>, SemanticFeatureVector>,
    neighbors_by_path: &BTreeMap<Vec<u8>, Vec<u32>>,
    mut live: impl FnMut() -> bool,
) -> Result<LiveRefinementResult, RetrievalError> {
    // The graph stream has already preserved Initial and drained. Propagate
    // cancellation to the caller that owns Initial before doing any packet work.
    use fgit_graph::refinement::RefinementFailureReason;
    let terminal = execution
        .stream
        .terminal()
        .ok_or(RetrievalError::Invalid("missing terminal refinement frame"))?;
    let mut packet_budget_ms = match options.mode {
        RefineMode::LexicalOnly => 0,
        RefineMode::Hybrid => options.refine_budget_ms,
    };
    if let RefinementTerminal::RefinementFailed(failed) = terminal {
        match failed.reason {
            RefinementFailureReason::Cancelled { .. } => {
                return Err(RetrievalError::Source(
                    crate::NodeWorkspaceRefusal::Cancelled { exhaustion: None },
                ));
            }
            // Keep the original failure and authorized lexical ranks. A spent
            // work budget cannot fund another round of greedy selection.
            RefinementFailureReason::BudgetExceeded { .. } => packet_budget_ms = 0,
            _ => {}
        }
    }

    let mut checkpoint = || {
        if live() {
            Ok(())
        } else {
            Err(RetrievalError::Source(
                crate::NodeWorkspaceRefusal::Cancelled { exhaustion: None },
            ))
        }
    };
    checkpoint()?;
    let initial = execution
        .stream
        .initial()
        .ok_or(RetrievalError::Invalid("missing initial refinement frame"))?;
    let gen_digest = initial
        .identity
        .generation_vector
        .digest()
        .map_err(|_| RetrievalError::Invalid("generation vector digest"))?;

    let mut candidate = |id: &[u8], score, neighbors: &[u32]| {
        checkpoint()?;
        let fallback;
        let feat = match features_by_path.get(id) {
            Some(feat) => feat,
            None => {
                fallback = extract_local_ngram_features(id);
                &fallback
            }
        };
        Ok(CelfContextCandidate {
            candidate_id: id.to_vec(),
            token_cost: feat.token_count.max(1),
            base_rank_score_q16: score,
            unit_relevances: extract_celf_unit_relevances(id, feat, neighbors),
        })
    };
    let (semantic_refinement, celf_candidates) = match terminal {
        RefinementTerminal::Refined(frame) => {
            let sem_ok = options.mode == RefineMode::Hybrid
                && options.refine_budget_ms > 0
                && frame.semantic_fallback.is_none();
            let items = frame
                .candidates
                .iter()
                .map(|c| {
                    let nbrs = neighbors_by_path
                        .get(&c.candidate_id)
                        .map_or(&[][..], Vec::as_slice);
                    candidate(&c.candidate_id, c.explanation.final_score_q16, nbrs)
                })
                .collect::<Result<Vec<_>, RetrievalError>>()?;
            (sem_ok, items)
        }
        RefinementTerminal::RefinementFailed(_) => {
            let items = initial
                .candidates
                .iter()
                .map(|c| candidate(&c.candidate_id, c.initial_score_q16, &[]))
                .collect::<Result<Vec<_>, RetrievalError>>()?;
            (false, items)
        }
    };

    let celf_cfg = CelfContextConfig {
        token_budget: options
            .celf_token_budget
            .unwrap_or(DEFAULT_CELF_TOKEN_BUDGET)
            .clamp(1, MAX_CELF_TOKEN_BUDGET),
        max_items: context_limits.max_files.clamp(1, 128),
        min_celf_candidates: options.min_celf_candidates,
        budget_ms: packet_budget_ms,
        unit_weights: BTreeMap::new(),
    };
    let celf_receipt =
        select_celf_context_packet_with_checkpoint(&celf_candidates, &celf_cfg, checkpoint)?;

    Ok(LiveRefinementResult {
        mode: options.mode,
        refine_budget_ms: options.refine_budget_ms,
        semantic_refinement,
        execution,
        celf_receipt,
        generation_vector_digest: gen_digest,
    })
}

/// Renders a canonical, deterministic JSON object describing one live
/// refinement + integer Knapsack-CELF execution (`frankengit-6f16`).
#[must_use]
pub fn render_live_refinement_json(result: &LiveRefinementResult) -> String {
    render_refinement_parts_json(
        result.mode,
        result.refine_budget_ms,
        result.semantic_refinement,
        &result.execution,
        &result.celf_receipt,
        &result.generation_vector_digest,
    )
}

/// Renders a canonical, deterministic JSON object describing one live related
/// co-change refinement + integer Knapsack-CELF execution (`frankengit-6f16`).
#[must_use]
pub fn render_related_refinement_json(result: &RelatedLiveRefinement) -> String {
    render_refinement_parts_json(
        result.mode,
        result.refine_budget_ms,
        result.semantic_refinement,
        &result.execution,
        &result.celf_receipt,
        &result.generation_vector_digest,
    )
}

fn render_refinement_parts_json(
    mode: RefineMode,
    refine_budget_ms: u64,
    semantic_refinement: bool,
    execution: &RefinementExecution,
    celf: &CelfContextSelectionReceipt,
    generation_vector_digest: &Digest,
) -> String {
    let mut out = String::new();
    let initial_digest_hex = execution
        .stream
        .initial()
        .map(|f| hex_lower(f.frame_digest.bytes().as_bytes()))
        .unwrap_or_default();
    let gen_digest_hex = hex_lower(generation_vector_digest.bytes().as_bytes());

    let (terminal_phase, fallback_reason, work_units, rank_changes_json) = match execution
        .stream
        .terminal()
    {
        Some(RefinementTerminal::Refined(frame)) => {
            let fb = frame.semantic_fallback.as_ref().map(semantic_fallback_slug);
            let mut rows = String::from("[");
            for (idx, c) in frame.candidates.iter().enumerate() {
                if idx != 0 {
                    rows.push(',');
                }
                let mut chans = String::from("[");
                for (ci, ch) in c.explanation.channels_applied.iter().enumerate() {
                    if ci != 0 {
                        chans.push(',');
                    }
                    let name = match ch {
                        RefinementChannel::InitialExact => "initial",
                        RefinementChannel::GraphPpr => "graph",
                        RefinementChannel::SemanticOffline => "semantic",
                    };
                    let _ = write!(chans, "\"{name}\"");
                }
                chans.push(']');
                let _ = write!(
                    rows,
                    concat!(
                        "{{\"path_hex\":\"{}\",\"blob\":\"{}\",\"initial_rank\":{},\"refined_rank\":{},",
                        "\"initial_score_q16\":{},\"graph_boost_q16\":{},\"semantic_boost_q16\":{},",
                        "\"final_score_q16\":{},\"channels\":{}}}"
                    ),
                    hex_lower(&c.candidate_id),
                    c.blob_id,
                    c.explanation.initial_rank,
                    c.explanation.refined_rank,
                    c.explanation.initial_score_q16,
                    c.explanation.graph_boost_q16,
                    c.explanation.semantic_boost_q16,
                    c.explanation.final_score_q16,
                    chans,
                );
            }
            rows.push(']');
            ("Refined", fb, frame.receipt.work_units_consumed, rows)
        }
        Some(RefinementTerminal::RefinementFailed(failed)) => {
            let reason = match &failed.reason {
                fgit_graph::refinement::RefinementFailureReason::SemanticUnavailable { reason } => {
                    Some(semantic_fallback_slug(reason))
                }
                fgit_graph::refinement::RefinementFailureReason::BudgetExceeded { .. } => {
                    Some("budget_exceeded")
                }
                fgit_graph::refinement::RefinementFailureReason::MixedGeneration { .. } => {
                    Some("mixed_generation")
                }
                fgit_graph::refinement::RefinementFailureReason::Cancelled { .. } => {
                    Some("cancelled")
                }
                fgit_graph::refinement::RefinementFailureReason::RegimeDrift { .. } => {
                    Some("regime_drift")
                }
                fgit_graph::refinement::RefinementFailureReason::GraphChannelRefused { .. } => {
                    Some("graph_channel_refused")
                }
                fgit_graph::refinement::RefinementFailureReason::ScoreOverflow => {
                    Some("score_overflow")
                }
                fgit_graph::refinement::RefinementFailureReason::CodecFailure { .. } => {
                    Some("codec_failure")
                }
            };
            (
                "RefinementFailed",
                reason,
                failed.work_units_consumed,
                "[]".to_owned(),
            )
        }
        None => ("Initial", Some("not_refined"), 0, "[]".to_owned()),
    };

    let celf_fallback = match celf.mode {
        CelfSelectionMode::DeterministicTopKFallback { reason } => {
            format!("\"{}\"", reason.as_str())
        }
        _ => "null".to_owned(),
    };
    let mut celf_selected = String::from("[");
    for (i, id) in celf.selected_ids.iter().enumerate() {
        if i != 0 {
            celf_selected.push(',');
        }
        let _ = write!(celf_selected, "\"{}\"", hex_lower(id));
    }
    celf_selected.push(']');

    let mut celf_trace = String::from("[");
    for (i, step) in celf.trace.iter().enumerate() {
        if i != 0 {
            celf_trace.push(',');
        }
        let _ = write!(
            celf_trace,
            "{{\"step\":{},\"path_hex\":\"{}\",\"token_cost\":{},\"marginal_gain_ppm\":{},\"gain_per_token_ppm\":{},\"cumulative_value_ppm\":{},\"lazy_reevaluations\":{}}}",
            step.step,
            hex_lower(&step.candidate_id),
            step.token_cost,
            step.marginal_gain_ppm,
            step.gain_per_token_ppm,
            step.cumulative_value_ppm,
            step.lazy_reevaluations,
        );
    }
    celf_trace.push(']');

    let fb_json = match fallback_reason {
        Some(code) => format!("\"{code}\""),
        None => "null".to_owned(),
    };

    let _ = write!(
        out,
        concat!(
            "{{\"profile\":\"{}\",\"mode\":\"{}\",\"refine_budget_ms\":{},",
            "\"semantic_refinement\":{},\"advisory_only\":true,\"terminal_phase\":\"{}\",",
            "\"fallback_reason\":{},\"work_units_consumed\":{},",
            "\"initial_frame_digest\":\"{}\",\"generation_vector_digest\":\"{}\",",
            "\"rank_changes\":{},",
            "\"celf_packet\":{{\"mode\":\"{}\",\"fallback_reason\":{},\"candidate_count\":{},",
            "\"token_budget\":{},\"total_tokens\":{},\"achieved_ppm\":{},\"upper_bound_ppm\":{},",
            "\"guarantee_ratio_ppm\":{},\"submodularity_checks\":{},\"submodularity_violations\":{},",
            "\"certificate_digest\":\"{}\",\"selected_paths_hex\":{},\"trace\":{}}}}}"
        ),
        NODE_REFINEMENT_PROFILE,
        mode.as_str(),
        refine_budget_ms,
        semantic_refinement,
        terminal_phase,
        fb_json,
        work_units,
        initial_digest_hex,
        gen_digest_hex,
        rank_changes_json,
        celf.mode.as_str(),
        celf_fallback,
        celf.candidate_count,
        celf.token_budget,
        celf.total_tokens,
        celf.achieved_ppm,
        celf.upper_bound_ppm,
        celf.guarantee_ratio_ppm,
        celf.submodularity_checks.len(),
        celf.submodularity_violations,
        hex_lower(celf.certificate_digest.bytes().as_bytes()),
        celf_selected,
        celf_trace,
    );
    out
}

const fn semantic_fallback_slug(reason: &SemanticFallbackReason) -> &'static str {
    match reason {
        SemanticFallbackReason::ModelAbsent => "model_absent",
        SemanticFallbackReason::DisabledByPolicy => "disabled_by_policy",
        SemanticFallbackReason::UnsupportedTarget { .. } => "unsupported_target",
        SemanticFallbackReason::NetworkDownloadForbidden { .. } => "network_download_forbidden",
        SemanticFallbackReason::MalformedArtifact { .. } => "malformed_artifact",
        SemanticFallbackReason::ArtifactDigestMismatch => "artifact_digest_mismatch",
        SemanticFallbackReason::StatisticalFallback { .. } => "statistical_fallback",
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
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
            let mut limited = all.stream.initial().unwrap().identity.clone();
            limited.budget.max_work_units = 1;
            let spent = RefinementPipeline::execute(
                RefinementRequest {
                    identity: limited,
                    initial_candidates: both,
                    graph_input: None,
                    semantic_policy: SemanticModelPolicy::LexicalFirstNoModel,
                    authorizer: &AllowAllAuthorizer,
                    options: RefinementOptions::default(),
                },
                None,
                &mut |_| false,
            )
            .unwrap();
            let fallback = finalize_live_refinement(
                LiveRefinementOptions {
                    mode: RefineMode::Hybrid,
                    refine_budget_ms: 50,
                    min_celf_candidates: 2,
                    ..LiveRefinementOptions::default()
                },
                ContextLimits::default(),
                spent,
                &BTreeMap::new(),
                &BTreeMap::new(),
                || true,
            )
            .expect("retain the two ranked lexical hits");
            assert!(matches!(
                fallback.execution.stream.terminal(),
                Some(RefinementTerminal::RefinementFailed(f)) if f.initial_preserved
                    && matches!(f.reason, RefinementFailureReason::BudgetExceeded { .. })
            ));
            assert_eq!(
                fallback.celf_receipt.mode,
                CelfSelectionMode::DeterministicTopKFallback {
                    reason: fgit_graph::refinement::CelfFallbackReason::ZeroTimeBudget,
                }
            );
            assert!(fallback.celf_receipt.trace.is_empty());
            assert_eq!(
                fallback.celf_receipt.selected_ids,
                both.iter()
                    .map(|c| c.candidate_id.clone())
                    .collect::<Vec<_>>()
            );
            // The fallback remains a usable selection only for its original
            // authorized rows. Reject malformed joins before any source read.
            let plan = |packet: &LiveRefinementResult, grant: &SourceReadContext, cap, cancel| {
                super::super::Plan::packet(
                    (&report).into(),
                    grant,
                    ContextLimits {
                        max_files: cap,
                        ..ContextLimits::default()
                    },
                    packet,
                    &|| cancel,
                )
            };
            let selected = plan(&fallback, &read, 2, false).unwrap();
            assert_eq!(selected.files.len(), hits.len());
            for (file, hit) in selected.files.iter().zip(hits) {
                assert_eq!((&file.path, file.blob), (&hit.path, hit.blob));
            }
            assert!(matches!(
                plan(&fallback, &read, 1, false),
                Err(RetrievalError::Invalid("context packet inventory"))
            ));
            assert!(matches!(
                plan(&fallback, &read, 2, true),
                Err(RetrievalError::Source(
                    crate::NodeWorkspaceRefusal::Cancelled { .. }
                ))
            ));
            assert!(matches!(
                plan(
                    &fallback,
                    &SourceReadContext::trusted_local_cli(&node),
                    2,
                    false
                ),
                Err(RetrievalError::MixedSource)
            ));
            let mut invalid = fallback.clone();
            invalid.generation_vector_digest = node_digest(b"unrelated generation");
            assert!(matches!(
                plan(&invalid, &read, 2, false),
                Err(RetrievalError::MixedGeneration)
            ));
            let mut invalid = fallback.clone();
            invalid.celf_receipt.selected_ids[1] = hits[0].path.clone();
            assert!(matches!(
                plan(&invalid, &read, 2, false),
                Err(RetrievalError::Invalid("context selection path"))
            ));
            invalid.celf_receipt.selected_ids[1] = b"unlisted.rs".to_vec();
            assert!(matches!(
                plan(&invalid, &read, 2, false),
                Err(RetrievalError::Invalid("context packet candidate"))
            ));
            assert_eq!(plan(&fallback, &read, 2, false).unwrap().files.len(), 2);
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
