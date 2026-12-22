#![forbid(unsafe_code)]
//! Immutable, position-bound graph generations and deterministic exact graph algorithms.
//!
//! This crate owns the graph half of the generation contract shared with search:
//! a generation body is immutable, activation is an authority-head CAS against
//! its exact predecessor, and an unresolved CAS is never interpreted as a
//! negative result.  The algorithm surface is deliberately bounded and uses
//! sorted maps/sets for every observable choice, so no result or witness can
//! depend on hash-table or scheduler order.

mod algorithms;
mod architecture;
mod generation;
mod temporal;

/// Worst-case optimal Leapfrog Triejoin (Veldhuizen / AGM bound) over dense
/// sorted integer tries with pre-traversal authorization filters (`frankengit-ltnen`, `A10`).
pub mod leapfrog;
/// Persistent lexical document/term graph primitives.
pub mod lexical;
/// Pinned cross-repository dependency and artifact impact explanations (`frankengit-9zbb`).
pub mod org_impact;
/// Commutative why-provenance semiring tags (`frankengit-ltnen`, `A10`).
pub mod provenance_semiring;
/// Progressive semantic and graph search refinement pipeline (`FG-032c`).
pub mod refinement;

pub use crate::leapfrog::{
    AllowAllPredicate, AnnotatedRow, ConjunctiveQuery, DEFAULT_MAX_JOIN_TUPLES,
    DEFAULT_MAX_LEAPFROG_SEEKS, DEFAULT_MAX_QUERY_WALL_MS, DenseTrie, EntityAllowlistPredicate,
    JoinBudgets, JoinEngineMode, JoinQueryResult, JoinTelemetryReceipt,
    LEAPFROG_CANCEL_POLL_STRIDE, LeapfrogRefusal, MAX_QUERY_RELATIONS, MAX_QUERY_VARIABLES,
    MAX_RELATION_ARITY, QueryRelation, TrieIter, TriePredicateFilter, execute_conjunctive_join,
};
pub use crate::provenance_semiring::{
    MAX_PROVENANCE_MONOMIALS_PER_TUPLE, MAX_PROVENANCE_WITNESSES_PER_MONOMIAL, ProvenanceMonomial,
    ProvenancePolynomial, ProvenanceWitnessId,
};

pub use crate::algorithms::{
    AdvisoryRank, ArticulationBridgeReport, BetweennessCentrality, BipartiteMatching,
    ComplexityTerm, CriticalPath, DeterministicGraph, FlowCost, GraphAlgorithm, GraphBuilder,
    GraphBuilderError, GraphDecision, GraphDecisionWitness, GraphEdge, GraphLimits, GraphNodeId,
    GraphQuery, GraphRefusal, GraphResult, GraphSnapshot, GraphViewPolicy, HitsConfig, HitsScores,
    KShortestPaths, MinCostFlow, MinCostFlowRequest, MinimumCut, PageRankConfig,
    PersonalizedPageRank, RationalScore, Reachability, SetCover, SetCoverCandidate,
    SetCoverRequest, ShortestPath, SteinerTree, StronglyConnectedComponents, TopologicalOrder,
};
pub use crate::architecture::{
    ArchitecturalDriftReport, ArchitectureAdvisoryFence, ArchitectureAlgorithm,
    ArchitectureAnalysis, ArchitectureDecisionWitness, ArchitectureLimits, ArchitectureProposal,
    ArchitectureRefusal, CommunityBoundary, CommunityPartitionProposal, CoreDecompositionProposal,
    CoreMembership, FeedbackEdgeSetProposal, TransitiveReductionProposal,
};
pub use crate::generation::{
    BuilderProfileId, ExactGraphGeneration, GenerationActivation, GenerationAuthority,
    GenerationAuthorityError, GenerationReadLimits, GenerationRecovery, GraphAuthorityClass,
    GraphAuthorityClassRefusal, GraphGenerationBody, GraphGenerationId, GraphSchemaId,
    GraphSourceStamp, GraphViewId, PinnedGeneration, SelectedGeneration,
};
pub use crate::org_impact::{
    ArchitectureGraphShape, ArtifactLifecycle, ImpactEdge, ImpactEdgeKind, ImpactEvidenceClass,
    ImpactEvidencePath, ImpactNodeKey, ImpactOmission, ImpactTieGroup, InvalidationReason,
    MAX_ORG_IMPACT_EDGES, MAX_ORG_IMPACT_LABEL_BYTES, MAX_ORG_IMPACT_NODES,
    ORG_IMPACT_TIE_BREAK_POLICY, OrgArchitectureSummary, OrgAuthorizationView, OrgImpactCheckpoint,
    OrgImpactEngine, OrgImpactExecutionOutcome, OrgImpactRefusal, OrgImpactReport,
    OrgImpactRequest, OrgImpactResourceCounters, OrgImpactSession, OrgImpactSnapshot,
    OrgImpactStepOutcome, OrgImpactWitness, OrgImpactWorkBudget, OrgLiveState, RepoLiveAuthority,
    RepoSnapshotBinding,
};
pub use crate::temporal::{
    BranchAgentOverlay, CrossTimeJoinPolicy, CrossTimeJoinReceipt, CrossTimeJoinRequest,
    ModelEpoch, TemporalCrossTimeJoin, TemporalEdge, TemporalGraphCatalog, TemporalGraphGeneration,
    TemporalGraphLimits, TemporalGraphRefusal, TemporalGraphView, TemporalNode,
    TemporalOverlayRowKind, TemporalPosition, TemporalProjection, TemporalQueryMode,
    TemporalQueryResult, TemporalRowKind, TemporalValidity,
};
/// Pure-Rust `#![forbid(unsafe_code)]` Roaring-Bitmap commit-graph reachability
/// index, minimal-suffix FST ref/path table, and `O(N/64)` `want \ have`
/// upload-pack closure solver (`frankengit-yjtl`, `A1`).
pub use fgit_pack::{
    BITSET_WORDS, ClosureFallbackReason, ClosureFilter, ClosureMode, ClosureQuery, ClosureResult,
    ClosureTelemetry, Container, FstRefPathTable, FstRefusal, FstTableBuilder,
    MAX_BITMAP_BUILD_TIME_MS, MAX_BITMAP_MEMORY_BYTES, MAX_COMMIT_SELECT_COUNT, MAX_FST_BYTES,
    MAX_FST_KEY_BYTES, MAX_ROARING_BYTES, MemoryObjectGraph, ROARING_ARRAY_MAX_LEN,
    ReachabilityBitmapIndexV2, ReachabilityBitmapLimits, ReachabilityGraphNode,
    ReachabilityIndexRefusal, ReachabilityObjectGraph, RoaringBitmap, RoaringRefusal, Run16,
    bfs_reference_closure, compute_upload_pack_closure, compute_upload_pack_closure_from_file,
    sorted_oids_sha256_hex,
};
