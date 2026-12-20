//! Progressive semantic and graph search refinement pipeline (`FG-032c`).
//!
//! Implements the `Initial` → `Refined` / `RefinementFailed` progressive
//! retrieval state machine bound to one immutable generation vector, one
//! tenant/principal authorization scope, finite resource/work budgets, and
//! deterministic closed tie-breaking:
//!
//! - **Lexical-first by default (`ADR-0006` / D10):** `Initial` results from
//!   exact lexical/path/symbol channels are always emitted first and are never
//!   retracted or mutated if refinement abstains, exhausts budgets, observes
//!   regime drift, or fails.
//! - **Graph refinement (`ADR-0005` / D9 / `FG-031`):** consumes immutable
//!   generation-pinned graph views through pre-authorized subgraph projection
//!   and `PersonalizedPageRank`, preserving `GraphDecisionWitness` complexity
//!   and decision-path provenance.
//! - **Authorization before disclosure (`AGENTS.md` §8):** every candidate,
//!   graph vertex, graph edge, and semantic feature vector passes an explicit
//!   [`CandidateAuthorizer`] check before text, embeddings, neighbors, scores,
//!   or aggregate counts are computed or cached.
//! - **Advisory only (`fgit-statistics` §33.4):** refinement outputs are
//!   explicitly advisory rankings; they carry no authority to grant access,
//!   move refs, delete data, or alter canonical ordering.

pub mod authorization;
pub mod celf_context;
pub mod graph_channel;
pub mod local_semantic;
pub mod pipeline;
pub mod semantic_channel;

#[cfg(test)]
mod tests;

use fgit_codec::{CodecRefusal, Encoder};
use fgit_crypto::{IdentityDomain, internal_algorithm_id, internal_digest_value};
use fgit_statistics::authority::{
    AdmissibleShape, DecisionRefusal, EffectClass, ForbiddenTarget, ProposedTarget, resolve,
};
use fgit_statistics::evidence::StatisticalEvidenceBody;
use fgit_statistics::fallback::FallbackTrigger;
use fgit_types::{
    AsciiSlug, Digest, GitOid, PrincipalId, RepositoryCommitId, RepositoryId, SchemaFamily,
    SchemaId, TenantId,
};

use crate::algorithms::{GraphDecisionWitness, GraphNodeId, GraphRefusal};
use crate::generation::GraphGenerationId;

pub use authorization::{
    AllowAllAuthorizer, CacheStats, CandidateAuthorizer, RefinementCacheKey,
    TenantScopedRefinementCache,
};
pub use celf_context::{
    CELF_PPM, CelfContextCandidate, CelfContextConfig, CelfContextSelectionReceipt,
    CelfFallbackReason, CelfSelectionMode, CelfSelectionRefusal, DEFAULT_MIN_CELF_CANDIDATES,
    GreedySelectionStep, HARD_MAX_CELF_CANDIDATES, HARD_MAX_CELF_SELECTED,
    KNAPSACK_CELF_THEORY_FLOOR_PPM, SubmodularityCheckEntry, UNIFORM_CELF_THEORY_FLOOR_PPM,
    concave_log_ppm, evaluate_coverage_objective, marginal_gain_ppm, select_celf_context_packet,
};
pub use graph_channel::{
    GraphChannelOutput, GraphRefinementInput, GraphRefinementWeight, canonical_edges_root,
    canonical_vertices_root, run_graph_refinement,
};
pub use local_semantic::{
    LOCAL_NGRAM_ARTIFACT_ID, LOCAL_NGRAM_FEATURE_DIM, LOCAL_NGRAM_MAX_TOKENS,
    build_local_candidate_graph_input, build_local_sparse_reranker,
    build_local_statistical_evidence, extract_celf_unit_relevances, extract_local_ngram_features,
};
pub use pipeline::{RefinementExecution, RefinementOptions, RefinementPipeline, RefinementRequest};
pub use semantic_channel::{
    PureRustSemanticReranker, SemanticArtifactManifest, SemanticChannelOutcome,
    SemanticFallbackReason, SemanticFeatureVector, SemanticModelPolicy, SemanticRerankerSpec,
    SparseIntegerReranker,
};

const REFINEMENT_SCHEMA: SchemaId =
    SchemaId::new(SchemaFamily::from_static("search-refinement"), 1, 0);

/// Fixed-point Q16 scale (`2^16 = 65_536`) shared with `fgit-node`'s ranked
/// initial retrieval (`context-weighted-rrf-q16-v1`).
pub const SCORE_SCALE_Q16: u64 = 65_536;

/// Closed tie-break declaration emitted in every [`RefinedFrame`].
pub const REFINEMENT_TIE_BREAK_POLICY: &str =
    "final_score_q16_desc_then_initial_rank_asc_then_candidate_id_asc";

/// Fixed-point integer arithmetic fingerprint binding deterministic integer Q16
/// evaluation (`AGENTS.md` §8).
pub const REFINEMENT_ARITHMETIC_PROFILE: &str = "q16-checked-u64-no-float-v1";

/// Computes a canonical domain-separated digest for search-refinement records.
pub(crate) fn refinement_digest(label: &[u8], payload: &[u8]) -> Result<Digest, CodecRefusal> {
    let mut encoder = Encoder::new();
    encoder.write_bytes("refinement_digest.label", label)?;
    encoder.write_bytes("refinement_digest.payload", payload)?;
    let bytes = internal_digest_value(
        IdentityDomain::MerkleLeaf,
        REFINEMENT_SCHEMA,
        encoder.as_bytes(),
    );
    Ok(Digest::new(
        internal_algorithm_id(IdentityDomain::MerkleLeaf),
        bytes,
    ))
}

/// One immutable generation vector across all search and refinement channels.
///
/// Every channel executed during refinement must agree on the exact committed
/// repository position (`source_rcr_id` + `source_forge_position_root`) and on
/// the exact generation ID declared here; mixed generations fail closed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SearchGenerationVector {
    /// Committed repository commit record that all channels were built from.
    pub source_rcr_id: RepositoryCommitId,
    /// Forge position root committed alongside `source_rcr_id`.
    pub source_forge_position_root: Digest,
    /// Immutable lexical index generation serving `Initial`.
    pub lexical_generation: GraphGenerationId,
    /// Optional immutable symbol index generation serving `Initial`.
    pub symbol_generation: Option<GraphGenerationId>,
    /// Optional immutable FG-031 graph generation pinned for graph refinement.
    pub graph_generation: Option<GraphGenerationId>,
    /// Optional immutable semantic generation pinned for D10 semantic reranking.
    pub semantic_generation: Option<GraphGenerationId>,
}

impl SearchGenerationVector {
    /// Canonical digest identifying this exact generation vector.
    pub fn digest(&self) -> Result<Digest, CodecRefusal> {
        let mut encoder = Encoder::new();
        encoder.write_internal_object_id(self.source_rcr_id.as_internal_object_id())?;
        encoder.write_digest(&self.source_forge_position_root)?;
        encoder.write_internal_object_id(self.lexical_generation.as_internal_object_id())?;
        match self.symbol_generation {
            Some(id) => {
                encoder.write_bool(true);
                encoder.write_internal_object_id(id.as_internal_object_id())?;
            }
            None => encoder.write_bool(false),
        }
        match self.graph_generation {
            Some(id) => {
                encoder.write_bool(true);
                encoder.write_internal_object_id(id.as_internal_object_id())?;
            }
            None => encoder.write_bool(false),
        }
        match self.semantic_generation {
            Some(id) => {
                encoder.write_bool(true);
                encoder.write_internal_object_id(id.as_internal_object_id())?;
            }
            None => encoder.write_bool(false),
        }
        refinement_digest(b"search-generation-vector-v1", encoder.as_bytes())
    }
}

/// Tenant, repository, and principal authorization boundary for one query.
///
/// Carried into every frame and every cache key so a refinement result or cache
/// entry can never leak across tenants, repositories, principals, or scopes.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct TenantAuthorizationScope {
    /// Tenant owning the repository and cache partition.
    pub tenant_id: TenantId,
    /// Repository scoped by this request.
    pub repository_id: RepositoryId,
    /// Principal authorized for this query.
    pub principal_id: PrincipalId,
    /// Canonical commitment to the caller's exact read-scope/visibility rules.
    pub scope_digest: Digest,
}

/// Pinned refinement profile identifier and arithmetic fingerprint.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct RefinementProfileId {
    /// Profile slug (e.g. `fg032c-progressive-refinement-v1`).
    pub profile: AsciiSlug,
    /// Target identifier checked against offline model manifests (e.g. `linux-x86-64`).
    pub target: AsciiSlug,
    /// Arithmetic / toolchain fingerprint binding deterministic score replay.
    pub arithmetic_fingerprint: Digest,
}

impl RefinementProfileId {
    /// Canonical digest identifying this exact profile and target.
    pub fn digest(&self) -> Result<Digest, CodecRefusal> {
        let mut encoder = Encoder::new();
        encoder.write_bytes("profile.slug", self.profile.as_bytes())?;
        encoder.write_bytes("profile.target", self.target.as_bytes())?;
        encoder.write_digest(&self.arithmetic_fingerprint)?;
        refinement_digest(b"refinement-profile-v1", encoder.as_bytes())
    }
}

/// Hard finite budgets checked before allocation and during every channel step.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RefinementBudget {
    /// Maximum authorized candidates admitted into refinement.
    pub max_candidates: usize,
    /// Maximum authorized vertices materialized in the graph channel.
    pub max_graph_nodes: u32,
    /// Maximum authorized edges materialized in the graph channel.
    pub max_graph_edges: u32,
    /// Maximum out-degree / fan-out inspected per authorized graph vertex.
    pub max_graph_fanout: usize,
    /// Maximum primitive operations allowed inside `fgit-graph` PPR.
    pub max_graph_operations: u64,
    /// Maximum total query + candidate feature tokens processed by semantic reranking.
    pub max_model_tokens: u64,
    /// Maximum working memory bytes reserved for refinement state and explanations.
    pub max_memory_bytes: usize,
    /// Maximum logical work units across authorization, channels, and fusion.
    pub max_work_units: u64,
}

impl Default for RefinementBudget {
    fn default() -> Self {
        Self {
            max_candidates: 128,
            max_graph_nodes: 2_048,
            max_graph_edges: 16_384,
            max_graph_fanout: 256,
            max_graph_operations: 500_000,
            max_model_tokens: 16_384,
            max_memory_bytes: 2 * 1024 * 1024,
            max_work_units: 250_000,
        }
    }
}

impl RefinementBudget {
    /// Hard structural ceilings that no request may exceed.
    pub const HARD_MAX_CANDIDATES: usize = 1_024;
    pub const HARD_MAX_GRAPH_NODES: u32 = 4_096;
    pub const HARD_MAX_GRAPH_EDGES: u32 = 65_536;
    pub const HARD_MAX_GRAPH_FANOUT: usize = 4_096;
    pub const HARD_MAX_MODEL_TOKENS: u64 = 262_144;
    pub const HARD_MAX_MEMORY_BYTES: usize = 16 * 1024 * 1024;

    /// Validates that every budget dimension is strictly positive and within
    /// hard safety ceilings before any refinement allocation occurs.
    pub fn validate(&self) -> Result<(), RefinementFailureReason> {
        let check_usize = |dim: BudgetDimension,
                           value: usize,
                           hard: usize|
         -> Result<(), RefinementFailureReason> {
            if value == 0 || value > hard {
                return Err(RefinementFailureReason::BudgetExceeded {
                    dimension: dim,
                    limit: hard as u64,
                    observed: value as u64,
                });
            }
            Ok(())
        };
        let check_u64 =
            |dim: BudgetDimension, value: u64, hard: u64| -> Result<(), RefinementFailureReason> {
                if value == 0 || value > hard {
                    return Err(RefinementFailureReason::BudgetExceeded {
                        dimension: dim,
                        limit: hard,
                        observed: value,
                    });
                }
                Ok(())
            };
        check_usize(
            BudgetDimension::Candidates,
            self.max_candidates,
            Self::HARD_MAX_CANDIDATES,
        )?;
        check_u64(
            BudgetDimension::GraphNodes,
            u64::from(self.max_graph_nodes),
            u64::from(Self::HARD_MAX_GRAPH_NODES),
        )?;
        check_u64(
            BudgetDimension::GraphEdges,
            u64::from(self.max_graph_edges),
            u64::from(Self::HARD_MAX_GRAPH_EDGES),
        )?;
        check_usize(
            BudgetDimension::GraphFanout,
            self.max_graph_fanout,
            Self::HARD_MAX_GRAPH_FANOUT,
        )?;
        check_u64(
            BudgetDimension::GraphOperations,
            self.max_graph_operations,
            10_000_000,
        )?;
        check_u64(
            BudgetDimension::ModelTokens,
            self.max_model_tokens,
            Self::HARD_MAX_MODEL_TOKENS,
        )?;
        check_usize(
            BudgetDimension::MemoryBytes,
            self.max_memory_bytes,
            Self::HARD_MAX_MEMORY_BYTES,
        )?;
        check_u64(BudgetDimension::WorkUnits, self.max_work_units, 10_000_000)?;
        Ok(())
    }

    /// Canonical digest binding this exact budget configuration.
    pub fn digest(&self) -> Result<Digest, CodecRefusal> {
        let mut encoder = Encoder::new();
        encoder.write_scalar(self.max_candidates as u64);
        encoder.write_scalar(u64::from(self.max_graph_nodes));
        encoder.write_scalar(u64::from(self.max_graph_edges));
        encoder.write_scalar(self.max_graph_fanout as u64);
        encoder.write_scalar(self.max_graph_operations);
        encoder.write_scalar(self.max_model_tokens);
        encoder.write_scalar(self.max_memory_bytes as u64);
        encoder.write_scalar(self.max_work_units);
        refinement_digest(b"refinement-budget-v1", encoder.as_bytes())
    }
}

/// Named budget dimension reported on typed budget exhaustion.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum BudgetDimension {
    Candidates,
    GraphNodes,
    GraphEdges,
    GraphFanout,
    GraphOperations,
    ModelTokens,
    MemoryBytes,
    WorkUnits,
}

/// Complete immutable identity carried by every frame in a progressive stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RefinementIdentity {
    /// Canonical digest of the query (terms, prefixes, symbol query, flags).
    pub query_digest: Digest,
    /// Exact single immutable generation vector across all channels.
    pub generation_vector: SearchGenerationVector,
    /// Tenant/repository/principal authorization scope.
    pub capability_scope: TenantAuthorizationScope,
    /// Explicit finite budget bounding all refinement channels.
    pub budget: RefinementBudget,
    /// Pinned refinement profile, target, and arithmetic fingerprint.
    pub profile: RefinementProfileId,
}

/// One candidate produced by the lexical/path/symbol `Initial` phase.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InitialCandidate {
    /// Stable canonical identifier (typically raw repository path bytes).
    pub candidate_id: Vec<u8>,
    /// Native Git blob identity at the pinned commit.
    pub blob_id: GitOid,
    /// One-based rank in the `Initial` response (1 = top item).
    pub initial_rank: u32,
    /// Deterministic Q16 score from `Initial` (e.g. RRF Q16 or lexical score).
    pub initial_score_q16: u64,
    /// Optional corresponding node identity in the pinned FG-031 graph view.
    pub graph_node: Option<GraphNodeId>,
    /// Optional token-weight features used only if an offline pure-Rust D10
    /// reranker is enabled and the candidate passes authorization first.
    pub semantic_features: Option<SemanticFeatureVector>,
}

/// Refinement channel identifiers tracked in per-item explanations.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum RefinementChannel {
    /// Exact lexical/path/symbol baseline carried from `Initial`.
    InitialExact,
    /// FG-031 immutable graph view (`PersonalizedPageRank`).
    GraphPpr,
    /// D10 offline pure-Rust semantic reranker.
    SemanticOffline,
}

/// Explains exactly how one candidate moved between `Initial` and `Refined`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RefinementExplanation {
    /// One-based rank in the emitted `Initial` frame.
    pub initial_rank: u32,
    /// One-based rank in the emitted `Refined` frame.
    pub refined_rank: u32,
    /// Signed rank movement (`initial_rank - refined_rank`; positive means promoted).
    pub rank_delta: i32,
    /// Exact Q16 score carried from `Initial`.
    pub initial_score_q16: u64,
    /// Exact Q16 boost contributed by the FG-031 graph channel (0 if unused).
    pub graph_boost_q16: u64,
    /// Exact raw fixed-point PPR score from `fgit-graph`, when applied.
    pub graph_ppr_raw: Option<u64>,
    /// Exact Q16 boost contributed by the D10 semantic channel (0 if unused/fallback).
    pub semantic_boost_q16: u64,
    /// Pinned artifact digest of the offline semantic reranker, when applied.
    pub semantic_artifact_digest: Option<Digest>,
    /// Exact total Q16 score (`initial + graph + semantic`).
    pub final_score_q16: u64,
    /// Channels that contributed to this item, in deterministic enum order.
    pub channels_applied: Vec<RefinementChannel>,
}

/// One ranked candidate emitted in [`RefinedFrame`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RefinedCandidate {
    /// Stable canonical candidate identifier (exact match to `InitialCandidate`).
    pub candidate_id: Vec<u8>,
    /// Native Git blob identity (never altered by refinement).
    pub blob_id: GitOid,
    /// Deterministic explanation of how refinement adjusted this item from `Initial`.
    pub explanation: RefinementExplanation,
}

/// First progressive stream frame: immutable authorized `Initial` baseline.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InitialFrame {
    /// Complete query, generation vector, scope, budget, and profile identity.
    pub identity: RefinementIdentity,
    /// Authorized initial candidates in deterministic `Initial` order.
    pub candidates: Vec<InitialCandidate>,
    /// Canonical digest pinning this emitted `InitialFrame` so downstream
    /// `Refined` / `RefinementFailed` frames prove `Initial` was never mutated.
    pub frame_digest: Digest,
}

impl InitialFrame {
    /// Constructs a canonical, digest-bound `InitialFrame`.
    pub fn build(
        identity: RefinementIdentity,
        candidates: Vec<InitialCandidate>,
    ) -> Result<Self, CodecRefusal> {
        let mut encoder = Encoder::new();
        encoder.write_digest(&identity.query_digest)?;
        let genvec = identity.generation_vector.digest()?;
        encoder.write_digest(&genvec)?;
        encoder.write_bytes(
            "scope.tenant",
            identity.capability_scope.tenant_id.as_bytes(),
        )?;
        encoder.write_bytes(
            "scope.repo",
            identity.capability_scope.repository_id.as_bytes(),
        )?;
        encoder.write_bytes(
            "scope.principal",
            identity.capability_scope.principal_id.as_bytes(),
        )?;
        encoder.write_digest(&identity.capability_scope.scope_digest)?;
        let budget_digest = identity.budget.digest()?;
        encoder.write_digest(&budget_digest)?;
        let profile_digest = identity.profile.digest()?;
        encoder.write_digest(&profile_digest)?;
        encoder.write_sequence("initial.candidates", &candidates, |out, c| {
            out.write_bytes("candidate.id", &c.candidate_id)?;
            out.write_git_oid(&c.blob_id);
            out.write_scalar(u64::from(c.initial_rank));
            out.write_scalar(c.initial_score_q16);
            Ok(())
        })?;
        let frame_digest = refinement_digest(b"initial-frame-v1", encoder.as_bytes())?;
        Ok(Self {
            identity,
            candidates,
            frame_digest,
        })
    }
}

/// Explicitly advisory-only receipt attached to every [`RefinedFrame`].
///
/// Refinement scores may rank/prioritize candidates; they carry zero capability
/// to authorize access, move refs, delete data, or impose sanctions.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdvisoryRefinementReceipt {
    /// Always `EffectClass::AnswerAffectingExecution` (never canonical state).
    pub effect_class: EffectClass,
    /// Closed tie-break rule applied to produce `RefinedFrame.candidates`.
    pub tie_break_policy: &'static str,
    /// Deterministic integer arithmetic profile.
    pub arithmetic_profile: &'static str,
    /// Whether this frame was served from the tenant-scoped refinement cache.
    pub served_from_cache: bool,
    /// Exact work units consumed across authorization, channels, and fusion.
    pub work_units_consumed: u64,
    /// Peak working memory bytes accounted during refinement.
    pub memory_bytes_used: usize,
}

/// Terminal success frame emitted strictly after [`InitialFrame`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RefinedFrame {
    /// Exact identity matching the prior `InitialFrame`.
    pub identity: RefinementIdentity,
    /// Exact digest of the prior `InitialFrame` this refinement derives from.
    pub initial_frame_digest: Digest,
    /// Refined candidates in closed deterministic order.
    pub candidates: Vec<RefinedCandidate>,
    /// FG-031 graph decision witness when the graph channel ran.
    pub graph_witness: Option<GraphDecisionWitness>,
    /// Identity-bound statistical evidence when the semantic channel evaluated
    /// or gated a candidate reranker (`AGENTS.md` §8).
    pub statistical_evidence: Option<StatisticalEvidenceBody>,
    /// Explicit fallback reason when semantic refinement abstained cleanly
    /// under D10 (`ADR-0006`) while `Initial` + graph remained useful.
    pub semantic_fallback: Option<SemanticFallbackReason>,
    /// Advisory-only provenance and resource receipt.
    pub receipt: AdvisoryRefinementReceipt,
}

/// Exact checkpoint where cancellation was observed during request → drain → finalize.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum CancellationPoint {
    BeforeAuthorize,
    DuringAuthorize,
    BeforeGraphChannel,
    AfterGraphChannel,
    BeforeSemanticChannel,
    AfterSemanticChannel,
    DuringMerge,
    BeforeFinalize,
}

/// Typed reason refinement did not produce a [`RefinedFrame`].
///
/// Every variant preserves the previously emitted [`InitialFrame`] untouched.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RefinementFailureReason {
    /// A channel generation or source commit disagreed with the pinned
    /// immutable generation vector.
    MixedGeneration {
        channel: &'static str,
        detail: String,
    },
    /// A hard finite budget was exhausted before or during refinement.
    BudgetExceeded {
        dimension: BudgetDimension,
        limit: u64,
        observed: u64,
    },
    /// Cancellation occurred at the named checkpoint and channels drained.
    Cancelled { at: CancellationPoint },
    /// The semantic model/artifact was absent, disabled, unsupported,
    /// network-sourced, malformed, or digest-mismatched (`ADR-0006` / D10).
    SemanticUnavailable { reason: SemanticFallbackReason },
    /// Statistical regime drift or missing support triggered deterministic
    /// fallback (`AGENTS.md` §8 / `fgit-statistics`).
    RegimeDrift { trigger: FallbackTrigger },
    /// Underlying FG-031 graph execution refused the query.
    GraphChannelRefused { detail: String },
    /// Numeric overflow prevented checked Q16 score fusion.
    ScoreOverflow,
    /// Canonical codec encoding failed while sealing frame digests.
    CodecFailure { detail: String },
}

impl From<GraphRefusal> for RefinementFailureReason {
    fn from(value: GraphRefusal) -> Self {
        match value {
            GraphRefusal::OperationLimit { limit } => Self::BudgetExceeded {
                dimension: BudgetDimension::GraphOperations,
                limit,
                observed: limit.saturating_add(1),
            },
            GraphRefusal::ArithmeticOverflow => Self::ScoreOverflow,
            other => Self::GraphChannelRefused {
                detail: format!("{other:?}"),
            },
        }
    }
}

/// Terminal fallback frame emitted strictly after [`InitialFrame`] when
/// refinement cannot complete. Never retracts or alters [`InitialFrame`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RefinementFailedFrame {
    /// Exact identity matching the prior `InitialFrame`.
    pub identity: RefinementIdentity,
    /// Exact digest of the prior `InitialFrame`, proving it remains intact.
    pub initial_frame_digest: Digest,
    /// Always `true`: `Initial` remains valid and usable to the caller.
    pub initial_preserved: bool,
    /// Always `true` once request → drain → finalize completed cleanly.
    pub drained: bool,
    /// Typed failure/fallback reason.
    pub reason: RefinementFailureReason,
    /// Optional statistical evidence explaining regime drift / fallback.
    pub statistical_evidence: Option<StatisticalEvidenceBody>,
    /// Exact work units accounted before stopping.
    pub work_units_consumed: u64,
}

/// Terminal outcome emitted by [`ProgressiveRefinementStream`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RefinementTerminal {
    /// Refinement succeeded (possibly with an explicit D10 semantic fallback).
    Refined(Box<RefinedFrame>),
    /// Refinement failed or abstained; `Initial` stays intact and useful.
    RefinementFailed(Box<RefinementFailedFrame>),
}

/// Observable phase of [`ProgressiveRefinementStream`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamPhase {
    /// No frame has been emitted yet.
    Idle,
    /// `Initial` has been emitted; awaiting `Refined` or `RefinementFailed`.
    InitialEmitted,
    /// Terminal `Refined` emitted; stream is closed.
    Refined,
    /// Terminal `RefinementFailed` emitted; stream is closed (`Initial` intact).
    RefinementFailed,
}

/// Typed protocol violation when a caller drives the progressive state machine
/// out of order or mismatches the `InitialFrame` digest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RefinementProtocolError {
    /// Attempted to emit `Initial` more than once.
    InitialAlreadyEmitted,
    /// Attempted to emit `Refined` or `RefinementFailed` before `Initial`.
    InitialRequiredFirst,
    /// Attempted to emit another frame after a terminal frame closed the stream.
    StreamAlreadyClosed { terminal: StreamPhase },
    /// Terminal frame digest/identity did not match the emitted `InitialFrame`.
    InitialBindingMismatch,
    /// Terminal `RefinedFrame` attempted to claim a forbidden non-advisory effect class.
    ForbiddenAuthorityPromotion,
}

/// Enforces the exact progressive search protocol automaton:
/// `Idle` → `InitialEmitted` → (`Refined` | `RefinementFailed`).
///
/// Once [`Self::emit_initial`] succeeds, the emitted [`InitialFrame`] is
/// immutable and remains readable even if refinement later transitions to
/// [`StreamPhase::RefinementFailed`].
#[derive(Clone, Debug, Default)]
pub struct ProgressiveRefinementStream {
    initial: Option<InitialFrame>,
    terminal: Option<RefinementTerminal>,
}

impl ProgressiveRefinementStream {
    /// Creates a new stream in [`StreamPhase::Idle`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            initial: None,
            terminal: None,
        }
    }

    /// Current automaton state.
    #[must_use]
    pub const fn phase(&self) -> StreamPhase {
        match (&self.initial, &self.terminal) {
            (None, _) => StreamPhase::Idle,
            (Some(_), None) => StreamPhase::InitialEmitted,
            (Some(_), Some(RefinementTerminal::Refined(_))) => StreamPhase::Refined,
            (Some(_), Some(RefinementTerminal::RefinementFailed(_))) => {
                StreamPhase::RefinementFailed
            }
        }
    }

    /// The immutable `InitialFrame`, once emitted. Never cleared by failure.
    #[must_use]
    pub const fn initial(&self) -> Option<&InitialFrame> {
        self.initial.as_ref()
    }

    /// The terminal frame (`Refined` or `RefinementFailed`), once closed.
    #[must_use]
    pub const fn terminal(&self) -> Option<&RefinementTerminal> {
        self.terminal.as_ref()
    }

    /// Transitions `Idle` → `InitialEmitted`.
    pub fn emit_initial(&mut self, frame: InitialFrame) -> Result<(), RefinementProtocolError> {
        if self.terminal.is_some() {
            return Err(RefinementProtocolError::StreamAlreadyClosed {
                terminal: self.phase(),
            });
        }
        if self.initial.is_some() {
            return Err(RefinementProtocolError::InitialAlreadyEmitted);
        }
        self.initial = Some(frame);
        Ok(())
    }

    /// Transitions `InitialEmitted` → `Refined`, verifying exact binding to
    /// the previously emitted `InitialFrame`.
    pub fn emit_refined(&mut self, frame: RefinedFrame) -> Result<(), RefinementProtocolError> {
        if self.terminal.is_some() {
            return Err(RefinementProtocolError::StreamAlreadyClosed {
                terminal: self.phase(),
            });
        }
        let Some(initial) = &self.initial else {
            return Err(RefinementProtocolError::InitialRequiredFirst);
        };
        if frame.initial_frame_digest != initial.frame_digest || frame.identity != initial.identity
        {
            return Err(RefinementProtocolError::InitialBindingMismatch);
        }
        if frame.receipt.effect_class != EffectClass::AnswerAffectingExecution {
            return Err(RefinementProtocolError::ForbiddenAuthorityPromotion);
        }
        self.terminal = Some(RefinementTerminal::Refined(Box::new(frame)));
        Ok(())
    }

    /// Transitions `InitialEmitted` → `RefinementFailed`, verifying exact
    /// binding to the previously emitted `InitialFrame` and preserving it.
    pub fn emit_refinement_failed(
        &mut self,
        frame: RefinementFailedFrame,
    ) -> Result<(), RefinementProtocolError> {
        if self.terminal.is_some() {
            return Err(RefinementProtocolError::StreamAlreadyClosed {
                terminal: self.phase(),
            });
        }
        let Some(initial) = &self.initial else {
            return Err(RefinementProtocolError::InitialRequiredFirst);
        };
        if !frame.initial_preserved
            || frame.initial_frame_digest != initial.frame_digest
            || frame.identity != initial.identity
        {
            return Err(RefinementProtocolError::InitialBindingMismatch);
        }
        self.terminal = Some(RefinementTerminal::RefinementFailed(Box::new(frame)));
        Ok(())
    }
}

/// Explicitly enforces `AGENTS.md` §8 and `fgit-statistics` §33.4: a search
/// refinement score or graph/model output may never promote into an authority
/// decision (identity, authorization, retention, deletion, or canonical order).
pub const fn refuse_authority_promotion(
    target: ProposedTarget,
) -> Result<AdmissibleShape, DecisionRefusal> {
    resolve(target)
}

/// Convenience helper for testing/proving all five forbidden authority targets
/// fail closed through [`refuse_authority_promotion`].
#[must_use]
pub const fn check_forbidden_authority_target(target: ForbiddenTarget) -> DecisionRefusal {
    match refuse_authority_promotion(ProposedTarget::Forbidden(target)) {
        Err(refusal) => refusal,
        Ok(_) => DecisionRefusal::ForbiddenTarget { target },
    }
}
