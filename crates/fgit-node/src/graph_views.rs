//! Typed, position-bound graph intelligence views (`GRAPH-002..009`) wired onto
//! `OneNode` over `fgit-graph`'s deterministic algorithm core
//! (`frankengit-fg064-context-routing-6hmx.1`, `frankengit-root-doctrine-x2mv.4.64`).
//!
//! Every view follows the exact constitutional authority class, source, builder,
//! allowed decisions, and forbidden decisions registered in
//! `registries/graph_views.tsv`:
//! - `GRAPH-002` (`canonical_exact`): Git object & ref root closure graph
//!   (`ReachabilityV1`, `DominatorsV1`)
//! - `GRAPH-003` (`canonical_exact`): repository decision & outcome provenance
//!   lineage (`ReachabilityV1`, `TopologicalOrderV1`, `DominatorsV1`)
//! - `GRAPH-004` (`deterministic_derived`): canonical-blob symbol & change-impact
//!   graph (`ReachabilityV1`, `StronglyConnectedComponentsV1`,
//!   `TopologicalOrderV1`, `BetweennessCentralityV1`)
//! - `GRAPH-005` (`deterministic_derived`): forge review & ownership projector
//!   (`HitsV1`, `PageRankV1`, `BetweennessCentralityV1`, with deterministic
//!   low-support fallback)
//! - `GRAPH-006` (`deterministic_derived`): workflow & build receipt provenance
//!   graph (`StronglyConnectedComponentsV1`, `TopologicalOrderV1`, `CriticalPathV1`)
//! - `GRAPH-007` (`deterministic_derived`): agent coordination & effect graph
//!   (`StronglyConnectedComponentsV1`, `TopologicalOrderV1`, `BetweennessCentralityV1`,
//!   `HitsV1`)
//! - `GRAPH-008` (`deterministic_derived`): segment placement & repair topology
//!   graph (`ArticulationBridgesV1`, `MinimumCutV1`)
//! - `GRAPH-009` (`statistical_inferred`): calibrated change & history risk graph
//!   (`PageRankV1`, `BetweennessCentralityV1`, with explicit deterministic fallback
//!   below minimum sample support)
//!
//! Security & constitutional invariants:
//! 1. Pre-disclosure authorization runs against canonical ownership, access, and
//!    organisation membership BEFORE reading or disclosing any graph nodes, edges,
//!    labels, or aggregates.
//! 2. Hidden refs from both canonical hidden-ref policy and caller `RefVisibility`
//!    are filtered BEFORE graph construction.
//! 3. Every query binds one immutable `RepositoryAuthorityHead` and produces a
//!    `GraphGenerationBody` + cryptographic `GraphDecisionWitness`es with
//!    deterministic tie-breaking and zero floating-point arithmetic.
//! 4. Graph outputs NEVER grant authority (`authority_grant_forbidden: true`);
//!    derived/statistical views carry `advisory_only: true`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::{self, Display, Formatter, Write as _};
use std::fs;
use std::path::{Path, PathBuf};

use fgit_admission::merge::native::{
    accounts, agent_credentials, attachments, issues, load_forge_positions, organisations,
    principal_lifecycle, pull_request, releases, repository_access, repository_ownership,
    workflow_checks,
};
use fgit_authority::{AsyncAuthorityStore, HeadRead, authority_head_identity};
use fgit_authority_fsqlite::FsqliteAuthorityStore;
use fgit_chronicle::PublicationBasis;
use fgit_crypto::{DigestHasher, GitObjectKind, Sha256Hasher, git_object_id, sha256_digest};
use fgit_forge::PullRequestNumber;
use fgit_forge::event::account::AccountKind;
use fgit_forge::event::attachment::AttachmentTarget;
use fgit_forge::event::issue::cross_reference::CrossReferenceTarget;
use fgit_forge::event::principal_lifecycle::PrincipalLifecycleStatus;
use fgit_forge::event::repository_access::{AccessDecision, AccessRequirement};
use fgit_forge::event::workflow_check::{WorkflowCheckConclusion, WorkflowCheckId};
use fgit_git_object::{
    AcceptanceProfile, ObjectType, ParseLimits, parse_annotated_tag, parse_commit, parse_tree,
};
use fgit_graph::{
    AllowAllPredicate, AnnotatedRow, BuilderProfileId, ComplexityTerm, ConjunctiveQuery,
    GraphAlgorithm, GraphAuthorityClass, GraphBuilder, GraphDecision, GraphDecisionWitness,
    GraphEdge, GraphGenerationBody, GraphGenerationId, GraphNodeId, GraphRefusal, GraphSchemaId,
    GraphSnapshot, GraphSourceStamp, GraphViewId, GraphViewPolicy, HitsConfig, PageRankConfig,
    QueryRelation, RationalScore, execute_conjunctive_join,
};
pub use fgit_graph::{
    GraphLimits, JoinBudgets, JoinEngineMode, JoinTelemetryReceipt, LeapfrogRefusal,
    ProvenancePolynomial, ProvenanceWitnessId, TriePredicateFilter,
};
use fgit_object_fabric::fabric::ManifestLimits;
use fgit_raptorq::{MAX_PROTECTED_WIRE_BYTES, ProtectedMicrosegment};
use fgit_types::cell::{CellRefusal, ReadMode, admits_read};
use fgit_types::{
    Digest, DigestAlgorithmId, DigestBytes, GitHashAlgorithm, GitOid, PrincipalId, RefName,
    RepositoryAuthorityHeadId, RepositoryCommitId, SchemaFamily, SchemaId,
};
use fgit_wire::visibility::RefVisibility;

use crate::plane_channel::json_quote;
use crate::storage_maintenance::raptorq_repair::parse_manifest_id_hex;
use crate::{
    AdmissionMaterializationRefusal, ClosureSelectionSource, NodeRequestContext, OneNode,
    PackContextCheckpoint, checkpoint_pack_context,
};

/// Canonical response schema version for `fg graph view`, HTTP, and MCP.
pub const GRAPH_VIEW_SCHEMA: &str = "frankengit.graph_view.v1";

/// Default maximum vertices admitted by a single graph view query.
pub const DEFAULT_GRAPH_VIEW_MAX_NODES: u32 = 2_048;

/// Default maximum edges admitted by a single graph view query.
pub const DEFAULT_GRAPH_VIEW_MAX_EDGES: u32 = 16_384;

/// Hard upper bound on vertices admitted by a single graph view query.
pub const HARD_GRAPH_VIEW_MAX_NODES: u32 = 4_096;

/// Hard upper bound on edges admitted by a single graph view query.
pub const HARD_GRAPH_VIEW_MAX_EDGES: u32 = 65_536;

/// Hard operation budget per `fgit-graph` algorithm call.
const DEFAULT_OPERATION_LIMIT: u64 = 2_000_000;

/// Maximum commits scanned in `GRAPH-009` bounded history window.
const MAX_RISK_WINDOW_COMMITS: usize = 128;

/// Minimum observed commits required for calibrated statistical regime in `GRAPH-009`.
pub const MIN_RISK_SUPPORT_COMMITS: usize = 3;

/// Maximum tree depth explored when expanding commit trees.
const MAX_TREE_DEPTH: usize = 32;

/// Maximum manifest bytes read during `GRAPH-008` placement verification.
const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum directory entries scanned in manifests/raptorq custody directories.
const MAX_CUSTODY_SCAN_ENTRIES: usize = 1_024;

/// Maximum `NativeTaskStore` or `EffectJournal` custody directories bound into
/// one `GRAPH-007` agent-coordination query.
const MAX_AGENT_COORDINATION_DIRS: usize = 64;

/// Maximum bytes read from one `agent-execution-envelope.bin` or `effect.journal`
/// custody file during `GRAPH-007` projection (pre-allocation bound).
const MAX_AGENT_COORDINATION_FILE_BYTES: u64 = 1024 * 1024;

#[path = "graph_views_phase7.rs"]
mod phase7;

/// Registered typed graph views (`GRAPH-002..009` in `registries/graph_views.tsv`).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum GraphViewKind {
    /// `GRAPH-002` (`canonical_exact`): Git object & ref root closure.
    ObjectClosure,
    /// `GRAPH-003` (`canonical_exact`): repository decision & outcome lineage.
    DecisionLineage,
    /// `GRAPH-004` (`deterministic_derived`): canonical-blob symbol & change impact.
    SymbolImpact,
    /// `GRAPH-005` (`deterministic_derived`): forge review & ownership projector.
    ReviewOwnership,
    /// `GRAPH-006` (`deterministic_derived`): workflow & build receipt provenance.
    BuildProvenance,
    /// `GRAPH-007` (`deterministic_derived`): agent coordination & effect graph.
    AgentCoordination,
    /// `GRAPH-008` (`deterministic_derived`): segment placement & repair topology.
    PlacementRepair,
    /// `GRAPH-009` (`statistical_inferred`): calibrated change & history risk.
    ChangeRisk,
}

impl GraphViewKind {
    /// All materialized typed graph views (`GRAPH-002..009`) in canonical registry order.
    pub const ALL: [Self; 8] = [
        Self::ObjectClosure,
        Self::DecisionLineage,
        Self::SymbolImpact,
        Self::ReviewOwnership,
        Self::BuildProvenance,
        Self::AgentCoordination,
        Self::PlacementRepair,
        Self::ChangeRisk,
    ];

    /// Parse canonical lowercase slug (`graph-002`..`graph-009`) or uppercase
    /// registry ID (`GRAPH-002`..`GRAPH-009`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "graph-002" | "GRAPH-002" | "object-closure" => Some(Self::ObjectClosure),
            "graph-003" | "GRAPH-003" | "decision-lineage" => Some(Self::DecisionLineage),
            "graph-004" | "GRAPH-004" | "symbol-impact" => Some(Self::SymbolImpact),
            "graph-005" | "GRAPH-005" | "review-ownership" => Some(Self::ReviewOwnership),
            "graph-006" | "GRAPH-006" | "build-provenance" => Some(Self::BuildProvenance),
            "graph-007" | "GRAPH-007" | "agent-coordination" => Some(Self::AgentCoordination),
            "graph-008" | "GRAPH-008" | "placement-repair" => Some(Self::PlacementRepair),
            "graph-009" | "GRAPH-009" | "change-risk" => Some(Self::ChangeRisk),
            _ => None,
        }
    }

    /// Registry ID matching `registries/graph_views.tsv`.
    #[must_use]
    pub const fn registry_id(self) -> &'static str {
        match self {
            Self::ObjectClosure => "GRAPH-002",
            Self::DecisionLineage => "GRAPH-003",
            Self::SymbolImpact => "GRAPH-004",
            Self::ReviewOwnership => "GRAPH-005",
            Self::BuildProvenance => "GRAPH-006",
            Self::AgentCoordination => "GRAPH-007",
            Self::PlacementRepair => "GRAPH-008",
            Self::ChangeRisk => "GRAPH-009",
        }
    }

    /// Canonical lowercase `GraphViewId` slug.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::ObjectClosure => "graph-002",
            Self::DecisionLineage => "graph-003",
            Self::SymbolImpact => "graph-004",
            Self::ReviewOwnership => "graph-005",
            Self::BuildProvenance => "graph-006",
            Self::AgentCoordination => "graph-007",
            Self::PlacementRepair => "graph-008",
            Self::ChangeRisk => "graph-009",
        }
    }

    /// Non-promotable authority class matching `registries/graph_views.tsv`.
    #[must_use]
    pub const fn authority_class(self) -> GraphAuthorityClass {
        match self {
            Self::ObjectClosure | Self::DecisionLineage => GraphAuthorityClass::Exact,
            Self::SymbolImpact
            | Self::ReviewOwnership
            | Self::BuildProvenance
            | Self::AgentCoordination
            | Self::PlacementRepair => GraphAuthorityClass::DeterministicDerived,
            Self::ChangeRisk => GraphAuthorityClass::Statistical,
        }
    }

    /// Registry authority-class label matching `registries/graph_views.tsv`.
    #[must_use]
    pub const fn authority_class_label(self) -> &'static str {
        match self {
            Self::ObjectClosure | Self::DecisionLineage => "canonical_exact",
            Self::SymbolImpact
            | Self::ReviewOwnership
            | Self::BuildProvenance
            | Self::AgentCoordination
            | Self::PlacementRepair => "deterministic_derived",
            Self::ChangeRisk => "statistical_inferred",
        }
    }

    /// Whether this view is strictly advisory (never authority).
    #[must_use]
    pub const fn advisory_only(self) -> bool {
        !matches!(self, Self::ObjectClosure | Self::DecisionLineage)
    }

    /// Allowed decisions declared in `registries/graph_views.tsv`.
    #[must_use]
    pub const fn allowed_decisions(self) -> &'static str {
        match self {
            Self::ObjectClosure => "retention and closure proof",
            Self::DecisionLineage => "outcome and provenance lineage",
            Self::SymbolImpact => "context, impact, build evidence",
            Self::ReviewOwnership => "reviewer candidates and explanations",
            Self::BuildProvenance => "scheduling and provenance",
            Self::AgentCoordination => "task assignment and deadlock evidence",
            Self::PlacementRepair => "failure-domain and repair planning",
            Self::ChangeRisk => "priority and bounded review escalation",
        }
    }

    /// Forbidden decisions declared in `registries/graph_views.tsv`.
    #[must_use]
    pub const fn forbidden_decisions(self) -> &'static str {
        match self {
            Self::ObjectClosure => "GC from incomplete projection",
            Self::DecisionLineage => "last-writer conflict resolution",
            Self::SymbolImpact => "authorization without policy revalidation",
            Self::ReviewOwnership => "centrality-based authority grant",
            Self::BuildProvenance => "trusting undeclared observed input as canonical",
            Self::AgentCoordination => "self-declared verifier independence",
            Self::PlacementRepair => "accepting unverified placement",
            Self::ChangeRisk => "guilt, punishment, or merge authorization",
        }
    }

    /// Whether this view builds a directed graph.
    #[must_use]
    pub const fn directed(self) -> bool {
        match self {
            Self::ObjectClosure
            | Self::DecisionLineage
            | Self::SymbolImpact
            | Self::ReviewOwnership
            | Self::BuildProvenance
            | Self::AgentCoordination => true,
            Self::PlacementRepair | Self::ChangeRisk => false,
        }
    }

    const fn builder_profile(self) -> &'static [u8] {
        match self {
            Self::ObjectClosure => b"graph-002-object-closure-v1",
            Self::DecisionLineage => b"graph-003-decision-lineage-v1",
            Self::SymbolImpact => b"graph-004-symbol-impact-v1",
            Self::ReviewOwnership => b"graph-005-review-ownership-v1",
            Self::BuildProvenance => b"graph-006-build-provenance-v1",
            Self::AgentCoordination => b"graph-007-agent-coordination-v1",
            Self::PlacementRepair => b"graph-008-placement-repair-v1",
            Self::ChangeRisk => b"graph-009-change-risk-v1",
        }
    }

    const fn schema_id(self) -> GraphSchemaId {
        let family = match self {
            Self::ObjectClosure => SchemaFamily::from_static("graph-view-002-object-closure"),
            Self::DecisionLineage => SchemaFamily::from_static("graph-view-003-decision-lineage"),
            Self::SymbolImpact => SchemaFamily::from_static("graph-view-004-symbol-impact"),
            Self::ReviewOwnership => SchemaFamily::from_static("graph-view-005-review-ownership"),
            Self::BuildProvenance => SchemaFamily::from_static("graph-view-006-build-provenance"),
            Self::AgentCoordination => {
                SchemaFamily::from_static("graph-view-007-agent-coordination")
            }
            Self::PlacementRepair => SchemaFamily::from_static("graph-view-008-placement-repair"),
            Self::ChangeRisk => SchemaFamily::from_static("graph-view-009-change-risk"),
        };
        SchemaId::new(family, 1, 0)
    }

    fn view_policy(self) -> GraphViewPolicy {
        match self {
            Self::ObjectClosure => {
                GraphViewPolicy::new([GraphDecision::Reachability, GraphDecision::Dominators])
            }
            Self::DecisionLineage => GraphViewPolicy::new([
                GraphDecision::Reachability,
                GraphDecision::TopologicalOrder,
                GraphDecision::Dominators,
            ]),
            Self::SymbolImpact => GraphViewPolicy::new([
                GraphDecision::Reachability,
                GraphDecision::StronglyConnectedComponents,
                GraphDecision::TopologicalOrder,
                GraphDecision::BetweennessCentrality,
            ]),
            Self::ReviewOwnership => GraphViewPolicy::new([
                GraphDecision::Hits,
                GraphDecision::PageRank,
                GraphDecision::BetweennessCentrality,
            ]),
            Self::BuildProvenance => GraphViewPolicy::new([
                GraphDecision::Reachability,
                GraphDecision::StronglyConnectedComponents,
                GraphDecision::TopologicalOrder,
                GraphDecision::CriticalPath,
            ]),
            Self::AgentCoordination => GraphViewPolicy::new([
                GraphDecision::StronglyConnectedComponents,
                GraphDecision::TopologicalOrder,
                GraphDecision::BetweennessCentrality,
                GraphDecision::Hits,
            ]),
            Self::PlacementRepair => GraphViewPolicy::new([
                GraphDecision::ArticulationBridges,
                GraphDecision::MinimumCut,
            ]),
            Self::ChangeRisk => GraphViewPolicy::new([
                GraphDecision::PageRank,
                GraphDecision::BetweennessCentrality,
            ]),
        }
    }
}

/// Request options for [`OneNode::read_graph_view_in`].
#[derive(Clone, Debug)]
pub struct GraphViewRequest {
    pub view: GraphViewKind,
    /// Authenticated caller principal for pre-disclosure repository authorization.
    pub principal: Option<PrincipalId>,
    /// Optional exact authority head pin; mismatch refuses with `StaleAuthorityHead`.
    pub expected_head: Option<RepositoryAuthorityHeadId>,
    /// Additional transport/caller hidden-ref filter applied alongside canonical hidden refs.
    pub visibility: RefVisibility,
    /// Bounded vertex/edge limits checked before graph allocation.
    pub limits: GraphLimits,
    /// Optional named changed paths scoping `GRAPH-004` (impact set) and `GRAPH-005`
    /// (reviewer suggestions). Filtered strictly against visible paths before use.
    pub changed_paths: Vec<String>,
    /// Optional private `NativeTaskStore` directories bound into `GRAPH-007`
    /// (`agent-coordination`). Inspected strictly read-only under pre-traversal
    /// principal authorization and finite node/edge/file budgets.
    pub agent_task_dirs: Vec<PathBuf>,
    /// Optional private agent execution / `EffectJournal` directories bound
    /// into `GRAPH-007` (`agent-coordination`). Inspected strictly read-only
    /// under pre-traversal principal authorization and finite budgets.
    pub agent_journal_dirs: Vec<PathBuf>,
    /// Multi-way conjunctive join engine (`Leapfrog` default vs explicit
    /// `PairwiseReference` comparison/rollback oracle, `frankengit-ltnen`).
    pub join_engine: JoinEngineMode,
    /// Pre-allocation seek, output-tuple, and wall-ms budgets for `GRAPH-007`
    /// cyclic coordination joins (`frankengit-ltnen`).
    pub join_budgets: JoinBudgets,
    /// Rollback switch controlling bounded e-graph certified policy rewriting
    /// on `GRAPH-007` pre-traversal/residual predicates (`frankengit-po3tr`).
    pub certified_rewrites: fgit_policy::CertifiedRewriteMode,
}

impl GraphViewRequest {
    /// Construct a bounded read request for `view`.
    #[must_use]
    pub const fn new(view: GraphViewKind, principal: Option<PrincipalId>) -> Self {
        Self {
            view,
            principal,
            expected_head: None,
            visibility: RefVisibility::new(),
            limits: GraphLimits {
                nodes: DEFAULT_GRAPH_VIEW_MAX_NODES,
                edges: DEFAULT_GRAPH_VIEW_MAX_EDGES,
            },
            changed_paths: Vec::new(),
            agent_task_dirs: Vec::new(),
            agent_journal_dirs: Vec::new(),
            join_engine: JoinEngineMode::Leapfrog,
            join_budgets: JoinBudgets::default_budgets(),
            certified_rewrites: fgit_policy::CertifiedRewriteMode::Enabled,
        }
    }

    #[must_use]
    pub fn with_agent_task_dirs(mut self, dirs: Vec<PathBuf>) -> Self {
        self.agent_task_dirs = dirs;
        self
    }

    #[must_use]
    pub fn with_agent_journal_dirs(mut self, dirs: Vec<PathBuf>) -> Self {
        self.agent_journal_dirs = dirs;
        self
    }

    #[must_use]
    pub const fn with_join_engine(mut self, join_engine: JoinEngineMode) -> Self {
        self.join_engine = join_engine;
        self
    }

    #[must_use]
    pub const fn with_join_budgets(mut self, join_budgets: JoinBudgets) -> Self {
        self.join_budgets = join_budgets;
        self
    }

    #[must_use]
    pub const fn with_certified_rewrites(
        mut self,
        certified_rewrites: fgit_policy::CertifiedRewriteMode,
    ) -> Self {
        self.certified_rewrites = certified_rewrites;
        self
    }

    #[must_use]
    pub const fn with_expected_head(mut self, expected: RepositoryAuthorityHeadId) -> Self {
        self.expected_head = Some(expected);
        self
    }

    #[must_use]
    pub fn with_visibility(mut self, visibility: RefVisibility) -> Self {
        self.visibility = visibility;
        self
    }

    #[must_use]
    pub const fn with_limits(mut self, limits: GraphLimits) -> Self {
        self.limits = limits;
        self
    }

    #[must_use]
    pub fn with_changed_paths(mut self, changed_paths: Vec<String>) -> Self {
        self.changed_paths = changed_paths;
        self
    }
}

/// Typed refusal returned by [`OneNode::read_graph_view_in`].
#[derive(Debug)]
pub enum GraphViewRefusal {
    /// Caller lacks canonical read authorization on this repository (pre-disclosure).
    Unauthorized,
    /// Node cell state admits no current read.
    Cell(CellRefusal),
    /// Caller requested limits exceeding hard bounds or invalid request parameters.
    InvalidRequest(&'static str),
    /// Pinned `expected_head` does not match the current authenticated `RepositoryAuthorityHead`.
    StaleAuthorityHead {
        expected: RepositoryAuthorityHeadId,
        current: RepositoryAuthorityHeadId,
    },
    /// Graph size or work limit exceeded before completing allocation.
    ResourceLimit {
        resource: &'static str,
        observed: u64,
        limit: u64,
    },
    /// Canonical authority or object state unavailable or corrupt.
    AuthorityUnavailable(String),
    /// Underlying `fgit-graph` algorithm refusal.
    Graph(GraphRefusal),
    /// Request cancelled or deadline exhausted.
    Cancelled,
}

impl GraphViewRefusal {
    /// Stable machine-readable refusal cause (safe for HTTP/MCP/CLI responses).
    #[must_use]
    pub const fn cause(&self) -> &'static str {
        match self {
            Self::Unauthorized => "unauthorized",
            Self::Cell(_) => "node_not_serving",
            Self::InvalidRequest(_) => "invalid_request",
            Self::StaleAuthorityHead { .. } => "source_snapshot_moved",
            Self::ResourceLimit { .. } => "resource_budget_exceeded",
            Self::AuthorityUnavailable(_) => "authority_unavailable",
            Self::Graph(_) => "graph_algorithm_refused",
            Self::Cancelled => "cancelled",
        }
    }
}

impl Display for GraphViewRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthorized => write!(f, "graph view read refused: unauthorized"),
            Self::Cell(err) => write!(f, "graph view read refused by cell state: {err}"),
            Self::InvalidRequest(msg) => write!(f, "invalid graph view request: {msg}"),
            Self::StaleAuthorityHead { expected, current } => write!(
                f,
                "graph view head moved: expected {expected}, current {current}"
            ),
            Self::ResourceLimit {
                resource,
                observed,
                limit,
            } => write!(
                f,
                "graph view resource limit exceeded for {resource}: observed {observed} > limit {limit}"
            ),
            Self::AuthorityUnavailable(detail) => {
                write!(f, "graph view authority state unavailable: {detail}")
            }
            Self::Graph(err) => write!(f, "graph algorithm refusal: {err:?}"),
            Self::Cancelled => write!(f, "graph view operation cancelled"),
        }
    }
}

impl std::error::Error for GraphViewRefusal {}

/// One deterministic vertex in a materialized graph view.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GraphViewNode {
    pub id: GraphNodeId,
    pub kind: String,
    pub label: String,
}

/// One deterministic edge in a materialized graph view.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GraphViewEdge {
    pub from: GraphNodeId,
    pub to: GraphNodeId,
    pub capacity: u64,
    pub relation: String,
}

/// Serialized summary of one cryptographic `fgit-graph` decision witness.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GraphWitnessSummary {
    pub algorithm: &'static str,
    pub authority_class: &'static str,
    pub vertices: u64,
    pub edges: u64,
    pub dominant_term: &'static str,
    pub observed_operations: u64,
    pub tie_break_policy: &'static str,
    pub decision_path_root: String,
    pub result_root: String,
    pub resource_receipt_root: String,
}

impl GraphWitnessSummary {
    fn from_witness(w: &GraphDecisionWitness) -> Self {
        Self {
            algorithm: algorithm_label(w.algorithm),
            authority_class: authority_class_str(w.authority_class),
            vertices: w.vertices,
            edges: w.edges,
            dominant_term: complexity_label(w.dominant_term),
            observed_operations: w.observed_operations,
            tie_break_policy: w.tie_break_policy,
            decision_path_root: hex_digest(&w.decision_path_root),
            result_root: hex_digest(&w.result_root),
            resource_receipt_root: hex_digest(&w.resource_receipt_root),
        }
    }
}

/// Exact rational score entry (zero floats).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GraphRationalEntry {
    pub node: GraphNodeId,
    pub label: String,
    pub numerator: u64,
    pub denominator: u64,
}

/// Advisory integer rank entry (zero floats).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GraphRankEntry {
    pub node: GraphNodeId,
    pub label: String,
    pub score: u64,
}

/// One affected file in a `GRAPH-004` blast-radius impact set.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GraphImpactEntry {
    pub node: GraphNodeId,
    pub path: String,
    pub distance: u64,
    pub defining_symbols: Vec<String>,
}

/// One advisory reviewer candidate with explicit decision-path reasons (`GRAPH-005`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GraphReviewerCandidate {
    pub node: GraphNodeId,
    pub candidate_id: String,
    pub principal: Option<String>,
    pub score: u64,
    pub reasons: Vec<String>,
}

/// View-specific deterministic analysis output backed by `fgit-graph` witnesses.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GraphViewAnalysis {
    /// `GRAPH-002`: exact object closure & dominator retention proof.
    ObjectClosure {
        visible_ref_roots: usize,
        reachable_objects: usize,
        per_root_reachable: Vec<(String, usize)>,
        dominator_entries: usize,
    },
    /// `GRAPH-003`: exact canonical decision & outcome provenance lineage.
    DecisionLineage {
        batches: usize,
        decisions: usize,
        committed_rcrs: usize,
        latest_decision_sequence: Option<u64>,
        reachable_nodes: usize,
        acyclic: bool,
        topological_order: Vec<GraphNodeId>,
        dominator_entries: usize,
    },
    /// `GRAPH-004`: deterministic symbol & change blast-radius impact set.
    SymbolImpact {
        files_scanned: usize,
        symbols_extracted: usize,
        seed_changed_paths: Vec<String>,
        impact_set: Vec<GraphImpactEntry>,
        affected_symbols: Vec<String>,
        acyclic: bool,
        strongly_connected_components: usize,
        topological_order: Vec<GraphNodeId>,
        bottleneck_modules: Vec<GraphRationalEntry>,
    },
    /// `GRAPH-005`: deterministic advisory reviewer suggestions and ownership reasons.
    ReviewOwnership {
        seed_changed_paths: Vec<String>,
        protection_rules_matched: usize,
        reviews_inspected: usize,
        commits_scanned: usize,
        regime: &'static str,
        deterministic_fallback: bool,
        reviewer_candidates: Vec<GraphReviewerCandidate>,
        betweenness: Vec<GraphRationalEntry>,
    },
    /// `GRAPH-006`: workflow & build provenance DAG schedule + critical path.
    BuildProvenance {
        workflow_checks: usize,
        releases: usize,
        attachments: usize,
        acyclic: bool,
        topological_order: Vec<GraphNodeId>,
        critical_path_duration: u64,
        critical_path: Vec<GraphNodeId>,
        strongly_connected_components: usize,
    },
    /// `GRAPH-007`: agent coordination, intent runs, task leases, effect records,
    /// deadlock cycles, worst-case optimal Leapfrog cyclic coordination joins
    /// with why-provenance semiring witnesses (`frankengit-ltnen`), and
    /// bottleneck centrality.
    AgentCoordination {
        active_credentials: usize,
        revoked_credentials: usize,
        intent_runs: usize,
        task_leases: usize,
        effect_records: usize,
        omissions: Vec<String>,
        issues: usize,
        pull_requests: usize,
        acyclic: bool,
        deadlock_cycles: Vec<Vec<GraphNodeId>>,
        topological_order: Vec<GraphNodeId>,
        bottleneck_betweenness: Vec<GraphRationalEntry>,
        authority_ranks: Vec<GraphRankEntry>,
        coordination_joins: CoordinationJoinReport,
    },
    /// `GRAPH-008`: segment placement failure domains, SPOFs, and redundancy min-cut.
    PlacementRepair {
        verified_manifests: usize,
        verified_raptorq_bundles: usize,
        unverified_placements_excluded: usize,
        loose_only_objects: usize,
        articulation_nodes: Vec<GraphNodeId>,
        bridge_edges: Vec<(GraphNodeId, GraphNodeId)>,
        minimum_cut_capacity: Option<u64>,
        minimum_cut_side: Vec<GraphNodeId>,
    },
    /// `GRAPH-009`: calibrated statistical change-risk ranking with deterministic fallback.
    ChangeRisk {
        population: String,
        window_commits: usize,
        min_support_commits: usize,
        regime: &'static str,
        deterministic_fallback: bool,
        implementation_fingerprint: String,
        ranked_paths: Vec<GraphRankEntry>,
        betweenness_paths: Vec<GraphRationalEntry>,
    },
}

/// Complete position-bound response for one typed graph view.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GraphViewReport {
    pub view: GraphViewKind,
    pub authority_head: RepositoryAuthorityHeadId,
    pub head_generation: u64,
    pub source_rcr_id: Option<RepositoryCommitId>,
    pub graph_generation_id: GraphGenerationId,
    pub advisory_only: bool,
    pub authority_grant_forbidden: bool,
    pub directed: bool,
    pub nodes: Vec<GraphViewNode>,
    pub edges: Vec<GraphViewEdge>,
    pub analysis: GraphViewAnalysis,
    pub witnesses: Vec<GraphWitnessSummary>,
}

impl GraphViewReport {
    /// Deterministic canonical JSON representation shared across CLI, Smart HTTP, and MCP.
    #[must_use]
    pub fn to_json(&self) -> String {
        self.render_json(false)
    }

    /// Include the supporting edge sets of already-authorized GRAPH-007 matches.
    #[must_use]
    pub fn to_json_with_join_witnesses(&self) -> String {
        self.render_json(true)
    }

    fn render_json(&self, join_witnesses: bool) -> String {
        let mut out = String::with_capacity(1024);
        let head_id = self.authority_head.as_internal_object_id();
        let snapshot_token = format!(
            "alg:{}:{}",
            head_id.algorithm().code_point(),
            hex_slice(head_id.digest().as_bytes())
        );
        let _ = write!(
            out,
            "{{\"schema\":{},\"schema_version\":1,\"graph_view_id\":{},\"registry_id\":{},\"authority_class\":{},\"authority_head\":{},\"snapshot_token\":{},\"head_generation\":{},\"source_rcr_id\":{},\"graph_generation_id\":{},\"advisory_only\":{},\"authority_grant_forbidden\":{},\"allowed_decisions\":{},\"forbidden_decisions\":{},\"directed\":{},\"node_count\":{},\"edge_count\":{},\"nodes\":[",
            json_quote(GRAPH_VIEW_SCHEMA),
            json_quote(self.view.slug()),
            json_quote(self.view.registry_id()),
            json_quote(self.view.authority_class_label()),
            json_quote(&self.authority_head.to_string()),
            json_quote(&snapshot_token),
            self.head_generation,
            self.source_rcr_id
                .map_or_else(|| "null".to_owned(), |id| json_quote(&id.to_string())),
            json_quote(&self.graph_generation_id.to_string()),
            self.advisory_only,
            self.authority_grant_forbidden,
            json_quote(self.view.allowed_decisions()),
            json_quote(self.view.forbidden_decisions()),
            self.directed,
            self.nodes.len(),
            self.edges.len(),
        );
        for (idx, n) in self.nodes.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "{{\"id\":{},\"kind\":{},\"label\":{}}}",
                n.id.get(),
                json_quote(&n.kind),
                json_quote(&n.label),
            );
        }
        out.push_str("],\"edges\":[");
        for (idx, e) in self.edges.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "{{\"from\":{},\"to\":{},\"capacity\":{},\"relation\":{}}}",
                e.from.get(),
                e.to.get(),
                e.capacity,
                json_quote(&e.relation),
            );
        }
        out.push_str("],\"analysis\":");
        write_analysis_json(&mut out, &self.analysis, join_witnesses);
        out.push_str(",\"witnesses\":[");
        for (idx, w) in self.witnesses.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "{{\"algorithm\":{},\"authority_class\":{},\"vertices\":{},\"edges\":{},\"dominant_term\":{},\"observed_operations\":{},\"tie_break_policy\":{},\"decision_path_root\":{},\"result_root\":{},\"resource_receipt_root\":{}}}",
                json_quote(w.algorithm),
                json_quote(w.authority_class),
                w.vertices,
                w.edges,
                json_quote(w.dominant_term),
                w.observed_operations,
                json_quote(w.tie_break_policy),
                json_quote(&w.decision_path_root),
                json_quote(&w.result_root),
                json_quote(&w.resource_receipt_root),
            );
        }
        out.push_str("]}");
        out
    }
}

/// Deterministic builder collecting labelled nodes and deduplicated positive-capacity edges.
struct LabelledGraphAccumulator {
    directed: bool,
    limits: GraphLimits,
    key_to_id: BTreeMap<(String, String), GraphNodeId>,
    nodes: Vec<GraphViewNode>,
    edges: BTreeMap<(GraphNodeId, GraphNodeId), (u64, String)>,
}

impl LabelledGraphAccumulator {
    const fn new(directed: bool, limits: GraphLimits) -> Self {
        Self {
            directed,
            limits,
            key_to_id: BTreeMap::new(),
            nodes: Vec::new(),
            edges: BTreeMap::new(),
        }
    }

    fn ensure_node(&mut self, kind: &str, label: &str) -> Result<GraphNodeId, GraphViewRefusal> {
        let key = (kind.to_owned(), label.to_owned());
        if let Some(&existing) = self.key_to_id.get(&key) {
            return Ok(existing);
        }
        let observed = self.nodes.len() as u64 + 1;
        let limit = u64::from(self.limits.nodes);
        if observed > limit {
            return Err(GraphViewRefusal::ResourceLimit {
                resource: "graph_nodes",
                observed,
                limit,
            });
        }
        let id = GraphNodeId::new(observed);
        self.key_to_id.insert(key, id);
        self.nodes.push(GraphViewNode {
            id,
            kind: kind.to_owned(),
            label: label.to_owned(),
        });
        Ok(id)
    }

    fn add_edge(
        &mut self,
        from: GraphNodeId,
        to: GraphNodeId,
        weight: u64,
        relation: &str,
    ) -> Result<(), GraphViewRefusal> {
        let weight = weight.max(1);
        let endpoints = if self.directed || from <= to {
            (from, to)
        } else {
            (to, from)
        };
        if !self.directed && endpoints.0 == endpoints.1 {
            return Ok(());
        }
        if let Some((cap, _)) = self.edges.get_mut(&endpoints) {
            *cap = cap.saturating_add(weight);
            return Ok(());
        }
        let observed = self.edges.len() as u64 + 1;
        let limit = u64::from(self.limits.edges);
        if observed > limit {
            return Err(GraphViewRefusal::ResourceLimit {
                resource: "graph_edges",
                observed,
                limit,
            });
        }
        self.edges.insert(endpoints, (weight, relation.to_owned()));
        Ok(())
    }

    fn freeze(
        self,
        view: GraphViewKind,
        source_rcr_id: RepositoryCommitId,
        source_forge_position_root: Digest,
        evidence_seed: &[u8],
    ) -> Result<(GraphSnapshot, Vec<GraphViewNode>, Vec<GraphViewEdge>), GraphViewRefusal> {
        let node_ids: Vec<GraphNodeId> = self.nodes.iter().map(|n| n.id).collect();
        let graph_edges: Vec<GraphEdge> = self
            .edges
            .iter()
            .map(|(&(from, to), (cap, _))| GraphEdge::new(from, to, *cap))
            .collect();
        let view_edges: Vec<GraphViewEdge> = self
            .edges
            .into_iter()
            .map(|((from, to), (capacity, relation))| GraphViewEdge {
                from,
                to,
                capacity,
                relation,
            })
            .collect();

        let vertices_root = digest_nodes(&self.nodes);
        let edges_root = digest_edges(&view_edges);
        let index_manifest_root = sha256_digest_type(
            b"fgit/graph-view/manifest/v1\0",
            &[
                view.slug().as_bytes(),
                vertices_root.bytes().as_bytes(),
                edges_root.bytes().as_bytes(),
            ],
        );
        let evidence_root = sha256_digest_type(
            b"fgit/graph-view/evidence/v1\0",
            &[view.registry_id().as_bytes(), evidence_seed],
        );
        let parser_model_root = sha256_digest_type(
            b"fgit/graph-view/profile/v1\0",
            &[
                view.builder_profile(),
                view.authority_class_label().as_bytes(),
            ],
        );

        let view_id = GraphViewId::try_new(view.slug().as_bytes())
            .map_err(|_| GraphViewRefusal::InvalidRequest("graph view id"))?;
        let builder_profile = BuilderProfileId::try_new(view.builder_profile())
            .map_err(|_| GraphViewRefusal::InvalidRequest("builder profile id"))?;
        let generation_body = GraphGenerationBody::new(
            view_id,
            view.schema_id(),
            view.authority_class(),
            GraphSourceStamp {
                source_rcr_id,
                source_forge_position_root,
                builder_profile,
                parser_model_root,
            },
            vertices_root,
            edges_root,
            index_manifest_root,
            evidence_root,
            None,
        );
        let snapshot = GraphBuilder::new(generation_body, self.limits)
            .build(self.directed, &node_ids, &graph_edges)
            .map_err(|err| match err {
                fgit_graph::GraphBuilderError::Graph(g) => GraphViewRefusal::Graph(g),
                other => GraphViewRefusal::AuthorityUnavailable(format!(
                    "graph generation build failed: {other:?}"
                )),
            })?;
        Ok((snapshot, self.nodes, view_edges))
    }
}

impl OneNode {
    /// Materialize and analyze one typed graph view (`GRAPH-002`, `GRAPH-006..009`)
    /// pinned to the current authenticated `RepositoryAuthorityHead`, enforcing
    /// pre-disclosure repository authorization and hidden-ref visibility BEFORE
    /// reading or disclosing any graph data.
    pub async fn read_graph_view_in(
        &self,
        request: &NodeRequestContext,
        query: &GraphViewRequest,
    ) -> Result<GraphViewReport, GraphViewRefusal> {
        admits_read(self.cell_state(), ReadMode::Current).map_err(GraphViewRefusal::Cell)?;
        check_live(request)?;
        if query.limits.nodes == 0
            || query.limits.nodes > HARD_GRAPH_VIEW_MAX_NODES
            || query.limits.edges == 0
            || query.limits.edges > HARD_GRAPH_VIEW_MAX_EDGES
        {
            return Err(GraphViewRefusal::InvalidRequest(
                "graph limits must be within 1..4096 nodes and 1..65536 edges",
            ));
        }
        phase7::validate_changed_paths(&query.changed_paths)?;

        // 1. Pre-disclosure canonical authorization check BEFORE reading refs,
        //    objects, workflows, segments, or forge events.
        self.enforce_graph_read_access_in(request, query.principal)
            .await?;
        check_live(request)?;

        // 2. Materialize ONE immutable authenticated authority basis & closure.
        let selected = self
            .materialize_admission_in(request)
            .await
            .map_err(|err| map_materialization_err(&err))?;
        check_live(request)?;

        let basis = selected.basis();
        let authority_head = basis.id();
        if let Some(expected) = query.expected_head
            && expected != authority_head
        {
            return Err(GraphViewRefusal::StaleAuthorityHead {
                expected,
                current: authority_head,
            });
        }
        let head_generation = basis.body().generation.get();
        let source_rcr_id = match selected.selected_closure().source() {
            ClosureSelectionSource::RepositoryCommit(rcr)
            | ClosureSelectionSource::CumulativeHistory { latest: rcr, .. }
            | ClosureSelectionSource::CapsuleCheckpoint {
                latest: Some(rcr), ..
            } => Some(rcr),
            ClosureSelectionSource::EmptyGenesis
            | ClosureSelectionSource::CapsuleCheckpoint { latest: None, .. } => None,
        };
        let stamp_rcr_id = source_rcr_id.unwrap_or_else(|| synthetic_genesis_rcr(authority_head));
        let forge_root = basis.body().forge_position_root;
        let resource_receipt_root = sha256_digest_type(
            b"fgit/graph-view/resource-receipt/v1\0",
            &[
                authority_head.as_internal_object_id().digest().as_bytes(),
                query.view.registry_id().as_bytes(),
                &query.limits.nodes.to_be_bytes(),
                &query.limits.edges.to_be_bytes(),
            ],
        );

        let canonical_hidden = &selected.snapshot().hidden_refs;
        let ref_visible = |name: &RefName| -> bool {
            !canonical_hidden.hides(name.as_bytes()) && !query.visibility.hides(name.as_bytes())
        };

        let (snapshot, nodes, edges, analysis, witnesses) = match query.view {
            GraphViewKind::ObjectClosure => self.build_graph_002_object_closure(
                request,
                &selected,
                &ref_visible,
                query.limits,
                stamp_rcr_id,
                forge_root,
                resource_receipt_root,
            )?,
            GraphViewKind::DecisionLineage => {
                self.build_graph_003_decision_lineage(
                    request,
                    query.limits,
                    stamp_rcr_id,
                    forge_root,
                    resource_receipt_root,
                )
                .await?
            }
            GraphViewKind::SymbolImpact => self.build_graph_004_symbol_impact(
                request,
                &selected,
                &ref_visible,
                &query.changed_paths,
                phase7::Phase7BuildStamp {
                    limits: query.limits,
                    stamp_rcr_id,
                    forge_root,
                    resource_receipt_root,
                },
            )?,
            GraphViewKind::ReviewOwnership => {
                Box::pin(self.build_graph_005_review_ownership(
                    request,
                    &selected,
                    basis,
                    &ref_visible,
                    &query.changed_paths,
                    phase7::Phase7BuildStamp {
                        limits: query.limits,
                        stamp_rcr_id,
                        forge_root,
                        resource_receipt_root,
                    },
                ))
                .await?
            }
            GraphViewKind::BuildProvenance => {
                self.build_graph_006_build_provenance(
                    request,
                    basis,
                    &ref_visible,
                    query.limits,
                    stamp_rcr_id,
                    forge_root,
                    resource_receipt_root,
                )
                .await?
            }
            GraphViewKind::AgentCoordination => {
                self.build_graph_007_agent_coordination(
                    request,
                    &selected,
                    basis,
                    query,
                    head_generation,
                    &ref_visible,
                    stamp_rcr_id,
                    forge_root,
                    resource_receipt_root,
                )
                .await?
            }
            GraphViewKind::PlacementRepair => self.build_graph_008_placement_repair(
                request,
                &selected,
                &ref_visible,
                query.limits,
                stamp_rcr_id,
                forge_root,
                resource_receipt_root,
            )?,
            GraphViewKind::ChangeRisk => self.build_graph_009_change_risk(
                request,
                &selected,
                &ref_visible,
                query.limits,
                stamp_rcr_id,
                forge_root,
                resource_receipt_root,
            )?,
        };

        Ok(GraphViewReport {
            view: query.view,
            authority_head,
            head_generation,
            source_rcr_id,
            graph_generation_id: snapshot.generation_id(),
            advisory_only: query.view.advisory_only(),
            authority_grant_forbidden: true,
            directed: query.view.directed(),
            nodes,
            edges,
            analysis,
            witnesses,
        })
    }

    /// Enforce CURRENT canonical repository read authorization for `actor`
    /// before disclosing historical snapshot state (`fg at --actor`, FG-038c).
    ///
    /// Revoked collaborators, non-members of private repositories, deleted owner
    /// accounts, and deprovisioned principals are refused fail-closed even for
    /// historical decisions where they previously held access.
    pub async fn check_historical_snapshot_read_access_in(
        &self,
        request: &NodeRequestContext,
        actor: PrincipalId,
    ) -> Result<(), fgit_forge::snapshot::SnapshotRefusal> {
        admits_read(self.cell_state(), ReadMode::Current).map_err(|error| {
            fgit_forge::snapshot::SnapshotRefusal::ConsistencyMismatch {
                detail: format!("cell state refused historical read authorization: {error}"),
            }
        })?;
        check_live(request).map_err(|error| {
            fgit_forge::snapshot::SnapshotRefusal::ConsistencyMismatch {
                detail: format!("historical read authorization cancelled: {error}"),
            }
        })?;
        match self
            .enforce_graph_read_access_in(request, Some(actor))
            .await
        {
            Ok(()) => Ok(()),
            Err(GraphViewRefusal::Unauthorized) => {
                Err(fgit_forge::snapshot::SnapshotRefusal::AccessDenied {
                    reason: "current repository access is revoked or principal is deprovisioned; historical state cannot be disclosed",
                })
            }
            Err(other) => Err(fgit_forge::snapshot::SnapshotRefusal::ConsistencyMismatch {
                detail: format!("canonical historical access evaluation failed: {other}"),
            }),
        }
    }

    pub(crate) async fn enforce_graph_read_access_in(
        &self,
        request: &NodeRequestContext,
        principal: Option<PrincipalId>,
    ) -> Result<(), GraphViewRefusal> {
        if let Some(id_cfg) = self.service_config.identity_authority() {
            if id_cfg.tenant_id != self.tenant_id {
                return Err(GraphViewRefusal::AuthorityUnavailable(
                    "identity authority tenant mismatch".to_owned(),
                ));
            }
            let id_node_cfg = id_cfg.to_node_config();
            let id_db_path = crate::authority_database_path(&id_cfg.storage_root)
                .map_err(|err| GraphViewRefusal::AuthorityUnavailable(err.to_string()))?;
            let id_head_key = crate::head_key(id_cfg.repository_id)
                .map_err(|err| GraphViewRefusal::AuthorityUnavailable(err.to_string()))?;
            let mut id_store = FsqliteAuthorityStore::open(
                request.authority(),
                id_db_path,
                id_node_cfg.store_instance,
                id_node_cfg.authority_limits,
            )
            .await
            .map_err(|err| GraphViewRefusal::AuthorityUnavailable(err.to_string()))?;
            let outcome = async {
                let HeadRead::Present(receipt) =
                    AsyncAuthorityStore::read_head(&id_store, request.authority(), &id_head_key)
                        .await
                        .map_err(|err| GraphViewRefusal::AuthorityUnavailable(err.to_string()))?
                else {
                    return Err(GraphViewRefusal::AuthorityUnavailable(
                        "identity authority head absent".to_owned(),
                    ));
                };
                let current = AsyncAuthorityStore::authenticate_head_receipt(
                    &id_store,
                    request.authority(),
                    &receipt,
                )
                .await
                .map_err(|err| GraphViewRefusal::AuthorityUnavailable(err.to_string()))?;
                let body = current
                    .body()
                    .map_err(|err| GraphViewRefusal::AuthorityUnavailable(err.to_string()))?;
                let head_id = authority_head_identity(&body)
                    .map_err(|err| GraphViewRefusal::AuthorityUnavailable(err.to_string()))?;
                let id_basis = PublicationBasis::new(head_id, body);
                evaluate_graph_access_on_store(
                    &id_store,
                    request,
                    &id_basis,
                    self.repository_id,
                    principal,
                )
                .await
            }
            .await;
            let _ = id_store.close(request.authority()).await;
            outcome
        } else {
            let basis = self
                .select_head_basis_in(request, None)
                .await
                .map_err(|err| GraphViewRefusal::AuthorityUnavailable(err.to_string()))?;
            evaluate_graph_access_on_store(
                &self.authority,
                request,
                &basis,
                self.repository_id,
                principal,
            )
            .await
        }
    }

    fn build_graph_002_object_closure(
        &self,
        request: &NodeRequestContext,
        selected: &crate::MaterializedAdmission,
        ref_visible: &impl Fn(&RefName) -> bool,
        limits: GraphLimits,
        stamp_rcr_id: RepositoryCommitId,
        forge_root: Digest,
        resource_receipt_root: Digest,
    ) -> Result<BuiltGraphView, GraphViewRefusal> {
        let mut acc = LabelledGraphAccumulator::new(true, limits);
        let closure_objects = selected.selected_closure().closure().objects();
        let parse_limits = parse_limits_for(self.object_format, self.max_object_bytes);

        let mut visible_roots: Vec<(String, GraphNodeId)> = Vec::new();
        let mut queue: VecDeque<GitOid> = VecDeque::new();
        let mut expanded: BTreeSet<GitOid> = BTreeSet::new();
        let mut object_nodes: BTreeMap<GitOid, GraphNodeId> = BTreeMap::new();

        for (ref_name, oid) in &selected.snapshot().refs {
            check_live(request)?;
            if !ref_visible(ref_name) {
                continue;
            }
            if oid.is_zero() || !closure_objects.contains(oid) {
                continue;
            }
            let ref_label = String::from_utf8_lossy(ref_name.as_bytes()).into_owned();
            let root_id = acc.ensure_node("ref", &ref_label)?;
            let target_kind = self.verified_object_kind_label(*oid)?;
            let target_id = ensure_object_node(&mut acc, &mut object_nodes, target_kind, *oid)?;
            acc.add_edge(root_id, target_id, 1, "ref_target")?;
            visible_roots.push((ref_label, root_id));
            if expanded.insert(*oid) {
                queue.push_back(*oid);
            }
        }

        while let Some(oid) = queue.pop_front() {
            check_live(request)?;
            let Some(&from_id) = object_nodes.get(&oid) else {
                continue;
            };
            let verified = self.read_git_object(oid).map_err(|err| {
                GraphViewRefusal::AuthorityUnavailable(format!("cannot read object {oid}: {err}"))
            })?;
            let kind = to_object_type(verified.envelope().object_kind())?;
            let recomputed =
                git_object_id(self.object_format, to_git_kind(kind), verified.payload());
            if recomputed != oid {
                return Err(GraphViewRefusal::AuthorityUnavailable(format!(
                    "object digest mismatch for {oid}"
                )));
            }
            match kind {
                ObjectType::Commit => {
                    let commit = parse_commit(
                        verified.payload(),
                        AcceptanceProfile::GitCompatibleImport,
                        &parse_limits,
                    )
                    .map_err(|err| {
                        GraphViewRefusal::AuthorityUnavailable(format!(
                            "commit parse failed for {oid}: {err}"
                        ))
                    })?;
                    if let Some(tree_hex) = commit.tree_reference()
                        && let Some(tree_oid) = parse_oid_hex(self.object_format, tree_hex)
                        && closure_objects.contains(&tree_oid)
                    {
                        let to_id =
                            ensure_object_node(&mut acc, &mut object_nodes, "tree", tree_oid)?;
                        acc.add_edge(from_id, to_id, 1, "commit_tree")?;
                        if expanded.insert(tree_oid) {
                            queue.push_back(tree_oid);
                        }
                    }
                    for parent_hex in commit.parent_references() {
                        if let Some(parent_oid) = parse_oid_hex(self.object_format, parent_hex)
                            && closure_objects.contains(&parent_oid)
                        {
                            let to_id = ensure_object_node(
                                &mut acc,
                                &mut object_nodes,
                                "commit",
                                parent_oid,
                            )?;
                            acc.add_edge(from_id, to_id, 1, "commit_parent")?;
                            if expanded.insert(parent_oid) {
                                queue.push_back(parent_oid);
                            }
                        }
                    }
                }
                ObjectType::Tree => {
                    let entries = parse_tree(
                        verified.payload(),
                        AcceptanceProfile::GitCompatibleImport,
                        &parse_limits,
                    )
                    .map_err(|err| {
                        GraphViewRefusal::AuthorityUnavailable(format!(
                            "tree parse failed for {oid}: {err}"
                        ))
                    })?;
                    for entry in entries {
                        let Some(child_oid) = parse_oid_raw(self.object_format, &entry.object_id)
                        else {
                            continue;
                        };
                        if !closure_objects.contains(&child_oid) {
                            continue;
                        }
                        let child_kind = if entry.is_tree() { "tree" } else { "blob" };
                        let to_id =
                            ensure_object_node(&mut acc, &mut object_nodes, child_kind, child_oid)?;
                        acc.add_edge(from_id, to_id, 1, "tree_entry")?;
                        if expanded.insert(child_oid) {
                            queue.push_back(child_oid);
                        }
                    }
                }
                ObjectType::Tag => {
                    let parsed = parse_annotated_tag(
                        verified.payload(),
                        self.object_format,
                        AcceptanceProfile::GitCompatibleImport,
                        &parse_limits,
                    )
                    .map_err(|err| {
                        GraphViewRefusal::AuthorityUnavailable(format!(
                            "tag parse failed for {oid}: {err}"
                        ))
                    })?;
                    if let Some(target_oid) =
                        parse_oid_raw(self.object_format, parsed.target().oid.as_bytes())
                        && closure_objects.contains(&target_oid)
                    {
                        let target_kind = self.verified_object_kind_label(target_oid)?;
                        let to_id = ensure_object_node(
                            &mut acc,
                            &mut object_nodes,
                            target_kind,
                            target_oid,
                        )?;
                        acc.add_edge(from_id, to_id, 1, "tag_target")?;
                        if expanded.insert(target_oid) {
                            queue.push_back(target_oid);
                        }
                    }
                }
                ObjectType::Blob => {}
            }
        }

        let evidence_seed = format!(
            "roots={}:objects={}",
            visible_roots.len(),
            object_nodes.len(),
        );
        let (snapshot, nodes, edges) = acc.freeze(
            GraphViewKind::ObjectClosure,
            stamp_rcr_id,
            forge_root,
            evidence_seed.as_bytes(),
        )?;
        // Prove exact canonical authority class before emitting closure witnesses.
        let _exact_proof = snapshot.require_exact().map_err(|err| {
            GraphViewRefusal::AuthorityUnavailable(format!("GRAPH-002 exact proof failed: {err:?}"))
        })?;
        let graph_query = snapshot.query(
            GraphViewKind::ObjectClosure.view_policy(),
            resource_receipt_root,
            DEFAULT_OPERATION_LIMIT,
        );

        let mut witnesses = Vec::new();
        let mut per_root_reachable = Vec::with_capacity(visible_roots.len());
        let mut reachable_union: BTreeSet<GraphNodeId> = BTreeSet::new();
        for (ref_label, root_id) in &visible_roots {
            let reach = snapshot
                .reachability(&graph_query, *root_id)
                .map_err(GraphViewRefusal::Graph)?;
            let obj_count = reach.value.nodes.len().saturating_sub(1);
            for &nid in &reach.value.nodes {
                if nid != *root_id {
                    reachable_union.insert(nid);
                }
            }
            per_root_reachable.push((ref_label.clone(), obj_count));
            witnesses.push(GraphWitnessSummary::from_witness(&reach.witness));
        }

        let dominator_entries = if visible_roots.is_empty() {
            0
        } else {
            let root_ids: Vec<GraphNodeId> = visible_roots.iter().map(|(_, id)| *id).collect();
            let dom = snapshot
                .dominators(&graph_query, &root_ids)
                .map_err(GraphViewRefusal::Graph)?;
            let count = dom.value.len();
            witnesses.push(GraphWitnessSummary::from_witness(&dom.witness));
            count
        };

        Ok((
            snapshot,
            nodes,
            edges,
            GraphViewAnalysis::ObjectClosure {
                visible_ref_roots: visible_roots.len(),
                reachable_objects: reachable_union.len(),
                per_root_reachable,
                dominator_entries,
            },
            witnesses,
        ))
    }

    async fn build_graph_006_build_provenance(
        &self,
        request: &NodeRequestContext,
        basis: &PublicationBasis,
        ref_visible: &(impl Fn(&RefName) -> bool + Sync),
        limits: GraphLimits,
        stamp_rcr_id: RepositoryCommitId,
        forge_root: Digest,
        resource_receipt_root: Digest,
    ) -> Result<BuiltGraphView, GraphViewRefusal> {
        let mut acc = LabelledGraphAccumulator::new(true, limits);
        let cancelled = || check_live(request).is_err();

        let positions = load_forge_positions(&self.authority, request.authority(), basis)
            .await
            .map_err(|err| GraphViewRefusal::AuthorityUnavailable(err.to_string()))?;

        let mut check_ids: Vec<WorkflowCheckId> = Vec::new();
        for entry in positions.entries() {
            check_live(request)?;
            if let Some(id) = WorkflowCheckId::from_label(entry.stream().as_str()) {
                check_ids.push(id);
            }
        }
        check_ids.sort();

        let mut workflow_checks_count = 0_usize;
        for id in check_ids {
            check_live(request)?;
            let Some(obs) = workflow_checks::read_at(
                &self.authority,
                request.authority(),
                basis,
                id,
                &cancelled,
            )
            .await
            .map_err(|err| GraphViewRefusal::AuthorityUnavailable(err.to_string()))?
            else {
                continue;
            };
            if !ref_visible(&obs.record.source_ref) {
                continue;
            }
            workflow_checks_count += 1;
            let ref_label = String::from_utf8_lossy(obs.record.source_ref.as_bytes()).into_owned();
            let commit_label = obs.record.source_commit.to_string();
            let run_label = format!("run:{}", hex_slice(&obs.record.run_id));
            let check_label = format!(
                "{}:{}:{}",
                id,
                obs.record.job,
                conclusion_label(obs.record.conclusion)
            );
            let evidence_label = format!(
                "evidence:{}",
                hex_slice(&sha256_digest(&obs.record.evidence))
            );

            let ref_node = acc.ensure_node("ref", &ref_label)?;
            let commit_node = acc.ensure_node("commit", &commit_label)?;
            let run_node = acc.ensure_node("workflow_run", &run_label)?;
            let check_node = acc.ensure_node("workflow_check", &check_label)?;
            let ev_node = acc.ensure_node("build_evidence", &evidence_label)?;

            acc.add_edge(ref_node, commit_node, 1, "ref_commit")?;
            acc.add_edge(commit_node, run_node, 1, "triggers_run")?;
            acc.add_edge(run_node, check_node, 1, "executes_job")?;
            acc.add_edge(
                check_node,
                ev_node,
                (obs.record.evidence.len() as u64).max(1),
                "emits_evidence",
            )?;
        }

        let all_releases =
            releases::read_all_at(&self.authority, request.authority(), basis, &cancelled)
                .await
                .map_err(|err| GraphViewRefusal::AuthorityUnavailable(err.to_string()))?;
        let mut releases_count = 0_usize;
        for rel in &all_releases {
            check_live(request)?;
            if !rel.is_live() || !ref_visible(&rel.tag_name) {
                continue;
            }
            releases_count += 1;
            let tag_label = String::from_utf8_lossy(rel.tag_name.as_bytes()).into_owned();
            let rel_label = format!("release:{}:{}", rel.number.get(), rel.name);
            let tag_node = acc.ensure_node("ref", &tag_label)?;
            let rel_node = acc.ensure_node("release", &rel_label)?;
            acc.add_edge(tag_node, rel_node, 1, "publishes_release")?;
            for asset in &rel.assets {
                let asset_label = format!("asset:{}:{}", asset.name, hex_slice(&asset.sha256));
                let asset_node = acc.ensure_node("release_asset", &asset_label)?;
                acc.add_edge(
                    rel_node,
                    asset_node,
                    asset.byte_length.max(1),
                    "includes_asset",
                )?;
            }
        }

        let all_attachments =
            attachments::read_all_at(&self.authority, request.authority(), basis, &cancelled)
                .await
                .map_err(|err| GraphViewRefusal::AuthorityUnavailable(err.to_string()))?;
        let pr_visible = |source: &RefName, target: &RefName| -> bool {
            ref_visible(source) && ref_visible(target)
        };
        let mut pr_vis_cache: BTreeMap<PullRequestNumber, bool> = BTreeMap::new();
        let mut attachments_count = 0_usize;
        for att in &all_attachments {
            check_live(request)?;
            if !att.is_live() {
                continue;
            }
            let target_pr = match att.target {
                AttachmentTarget::PullRequest(n)
                | AttachmentTarget::PullRequestComment {
                    pull_request: n, ..
                } => Some(n),
                AttachmentTarget::Issue(_) | AttachmentTarget::IssueComment { .. } => None,
            };
            if let Some(pr_num) = target_pr
                && !self
                    .is_pull_request_visible_at(
                        request,
                        basis,
                        pr_num,
                        &pr_visible,
                        &mut pr_vis_cache,
                    )
                    .await?
            {
                continue;
            }
            attachments_count += 1;
            let att_label = format!(
                "attachment:{}:{}:{}",
                att.number.get(),
                att.filename,
                hex_slice(&att.sha256)
            );
            let actor_label = format!("principal:{}", att.created_by);
            let actor_node = acc.ensure_node("principal", &actor_label)?;
            let att_node = acc.ensure_node("attachment", &att_label)?;
            acc.add_edge(actor_node, att_node, att.byte_length.max(1), "attached_by")?;
        }

        let seed = format!(
            "checks={workflow_checks_count}:releases={releases_count}:attachments={attachments_count}"
        );
        let (snapshot, nodes, edges) = acc.freeze(
            GraphViewKind::BuildProvenance,
            stamp_rcr_id,
            forge_root,
            seed.as_bytes(),
        )?;
        let graph_query = snapshot.query(
            GraphViewKind::BuildProvenance.view_policy(),
            resource_receipt_root,
            DEFAULT_OPERATION_LIMIT,
        );

        let mut witnesses = Vec::new();
        let scc = snapshot
            .strongly_connected_components(&graph_query)
            .map_err(GraphViewRefusal::Graph)?;
        let scc_count = scc.value.components.len();
        witnesses.push(GraphWitnessSummary::from_witness(&scc.witness));

        let (acyclic, topological_order, critical_path_duration, critical_path) =
            match snapshot.topological_order(&graph_query) {
                Ok(topo) => {
                    witnesses.push(GraphWitnessSummary::from_witness(&topo.witness));
                    let cp = snapshot
                        .critical_path(&graph_query)
                        .map_err(GraphViewRefusal::Graph)?;
                    witnesses.push(GraphWitnessSummary::from_witness(&cp.witness));
                    (true, topo.value.nodes, cp.value.duration, cp.value.path)
                }
                Err(GraphRefusal::CycleDetected) => (false, Vec::new(), 0, Vec::new()),
                Err(other) => return Err(GraphViewRefusal::Graph(other)),
            };

        Ok((
            snapshot,
            nodes,
            edges,
            GraphViewAnalysis::BuildProvenance {
                workflow_checks: workflow_checks_count,
                releases: releases_count,
                attachments: attachments_count,
                acyclic,
                topological_order,
                critical_path_duration,
                critical_path,
                strongly_connected_components: scc_count,
            },
            witnesses,
        ))
    }

    async fn build_graph_007_agent_coordination(
        &self,
        request: &NodeRequestContext,
        selected: &crate::MaterializedAdmission,
        basis: &PublicationBasis,
        query: &GraphViewRequest,
        head_generation: u64,
        ref_visible: &(impl Fn(&RefName) -> bool + Sync),
        stamp_rcr_id: RepositoryCommitId,
        forge_root: Digest,
        resource_receipt_root: Digest,
    ) -> Result<BuiltGraphView, GraphViewRefusal> {
        if query.agent_task_dirs.len() > MAX_AGENT_COORDINATION_DIRS
            || query.agent_journal_dirs.len() > MAX_AGENT_COORDINATION_DIRS
        {
            return Err(GraphViewRefusal::InvalidRequest(
                "GRAPH-007 agent_task_dirs and agent_journal_dirs each cap at 64 entries",
            ));
        }
        let limits = query.limits;
        let mut acc = LabelledGraphAccumulator::new(true, limits);
        let cancelled = || check_live(request).is_err();

        // Pre-traversal principal scoping for agent coordination sources:
        // trusted-local admin (`principal: None`) or canonical repository owner
        // observes all repository coordination entities; non-owner principals
        // observe ONLY credentials, IntentRuns, NativeTaskStore leases, and
        // EffectJournals belonging to their own principal — unauthorized items
        // are filtered BEFORE node/edge insertion or count increments.
        let scoped_principal: Option<PrincipalId> = match query.principal {
            None => None,
            Some(caller) => {
                let owner_snap = repository_ownership::read_snapshot_at(
                    &self.authority,
                    request.authority(),
                    basis,
                    self.repository_id,
                    &cancelled,
                )
                .await
                .map_err(|err| GraphViewRefusal::AuthorityUnavailable(err.to_string()))?;
                let all_accounts =
                    accounts::read_all_at(&self.authority, request.authority(), basis, &cancelled)
                        .await
                        .map_err(|err| GraphViewRefusal::AuthorityUnavailable(err.to_string()))?;
                let is_repo_owner = owner_snap.as_ref().is_some_and(|owner| {
                    all_accounts
                        .iter()
                        .any(|acct| acct.number == owner.owner_account && acct.principal == caller)
                });
                if is_repo_owner { None } else { Some(caller) }
            }
        };

        let creds =
            agent_credentials::read_all_at(&self.authority, request.authority(), basis, &cancelled)
                .await
                .map_err(|err| GraphViewRefusal::AuthorityUnavailable(err.to_string()))?;
        let mut active_credentials = 0_usize;
        let mut revoked_credentials = 0_usize;
        for cred in &creds {
            check_live(request)?;
            if let Some(caller) = scoped_principal
                && cred.grant.sponsor != caller
                && cred.grant.agent != caller
            {
                continue;
            }
            if cred.revoked {
                revoked_credentials += 1;
                continue;
            }
            active_credentials += 1;
            // Use uniform `principal` vertex kind so sponsor/agent principals connect
            // cleanly with issues, pull requests, IntentRuns, task leases, and effects.
            let sponsor_node =
                acc.ensure_node("principal", &format!("principal:{}", cred.grant.sponsor))?;
            let agent_node =
                acc.ensure_node("principal", &format!("principal:{}", cred.grant.agent))?;
            let cred_node = acc.ensure_node(
                "agent_credential",
                &format!("cred:{}", hex_slice(cred.id.as_bytes())),
            )?;
            acc.add_edge(sponsor_node, cred_node, 1, "sponsors_credential")?;
            acc.add_edge(cred_node, agent_node, 1, "grants_agent")?;
            if cred.source_scope.is_some() {
                let scope_label = format!("scope:{}", hex_slice(cred.id.as_bytes()));
                let scope_node = acc.ensure_node("effect_scope", &scope_label)?;
                acc.add_edge(agent_node, scope_node, 1, "bounded_effect_scope")?;
            }
        }

        let mut omissions: Vec<String> = Vec::new();
        let mut intent_runs = 0_usize;
        let mut task_leases = 0_usize;
        let mut effect_records = 0_usize;

        // Real NativeTaskStore tasks & leases (`registries/graph_views.tsv` GRAPH-007 source).
        if query.agent_task_dirs.is_empty() {
            omissions.push("native_task_stores_not_bound".to_owned());
        } else {
            let clock = || {
                if check_live(request).is_err() {
                    Err(fgit_agent::native_tasks::NativeTaskRefusal::Cancelled)
                } else {
                    Ok(fgit_agent::LogicalTime::new(1))
                }
            };
            for dir in &query.agent_task_dirs {
                check_live(request)?;
                let Ok(summary) = fgit_agent::native_tasks::NativeTaskStore::inspect_readonly(
                    dir,
                    self.repository_id,
                    scoped_principal,
                    &clock,
                ) else {
                    continue;
                };
                let task_label = format!("task:{}", summary.task_name);
                let task_node = acc.ensure_node("task", &task_label)?;
                let sponsor_node =
                    acc.ensure_node("principal", &format!("principal:{}", summary.sponsor))?;
                acc.add_edge(sponsor_node, task_node, 1, "sponsors_task")?;
                if let Some(assignee_run) = summary.lease_assignee {
                    task_leases = task_leases.saturating_add(1);
                    let lease_node = acc.ensure_node(
                        "task_lease",
                        &format!("lease:{}:run:{}", summary.task_name, assignee_run.value()),
                    )?;
                    let run_node =
                        acc.ensure_node("intent_run", &format!("run:{}", assignee_run.value()))?;
                    acc.add_edge(task_node, lease_node, 1, "active_lease")?;
                    acc.add_edge(run_node, lease_node, 1, "holds_lease")?;
                    acc.add_edge(sponsor_node, run_node, 1, "sponsors_run")?;
                }
            }
        }

        // Real IntentRuns & EffectJournals (`registries/graph_views.tsv` GRAPH-007 source).
        if query.agent_journal_dirs.is_empty() {
            omissions.push("effect_journals_not_bound".to_owned());
        } else {
            for dir in &query.agent_journal_dirs {
                check_live(request)?;
                let env_path = dir.join(crate::agent_execution::EXECUTION_ENVELOPE_FILENAME);
                let Ok(meta) = fs::symlink_metadata(&env_path) else {
                    continue;
                };
                if !meta.file_type().is_file() || meta.len() > MAX_AGENT_COORDINATION_FILE_BYTES {
                    continue;
                }
                let Ok(raw) = fs::read(&env_path) else {
                    continue;
                };
                let Ok(envelope) = crate::agent_execution::decode_execution_envelope(&raw) else {
                    continue;
                };
                if envelope.tenant_id != self.tenant_id
                    || envelope.repository_id != self.repository_id
                    || envelope.incarnation_id != self.repository_incarnation_id()
                {
                    continue;
                }
                // Pre-traversal principal authorization BEFORE inserting nodes/edges or counts.
                if let Some(caller) = scoped_principal
                    && envelope.principal != caller
                {
                    continue;
                }
                intent_runs = intent_runs.saturating_add(1);
                let principal_node =
                    acc.ensure_node("principal", &format!("principal:{}", envelope.principal))?;
                let run_node =
                    acc.ensure_node("intent_run", &format!("run:{}", envelope.run_id.value()))?;
                let effect_node =
                    acc.ensure_node("effect", &format!("effect:{:032x}", envelope.effect_id))?;
                acc.add_edge(principal_node, run_node, 1, "executes_run")?;
                acc.add_edge(run_node, effect_node, 1, "binds_effect")?;
                if let Ok(target_ref) = RefName::try_new(&envelope.target_ref)
                    && ref_visible(&target_ref)
                {
                    let ref_label = String::from_utf8_lossy(target_ref.as_bytes()).into_owned();
                    let ref_node = acc.ensure_node("ref", &ref_label)?;
                    acc.add_edge(effect_node, ref_node, 1, "targets_ref")?;
                }
                let entries_count = usize::try_from(envelope.effect_journal_tail.entries)
                    .unwrap_or(0)
                    .max(1);
                effect_records = effect_records.saturating_add(entries_count);
            }
        }

        let pr_visible = |source: &RefName, target: &RefName| -> bool {
            ref_visible(source) && ref_visible(target)
        };
        let mut pr_vis_cache: BTreeMap<PullRequestNumber, bool> = BTreeMap::new();
        let mut visible_objects: Option<BTreeSet<GitOid>> = None;

        let issue_page = issues::read_page_at(
            &self.authority,
            request.authority(),
            basis,
            0,
            100,
            &cancelled,
        )
        .await
        .map_err(|err| GraphViewRefusal::AuthorityUnavailable(err.to_string()))?;
        let issue_count = issue_page.issues.len();
        for issue in &issue_page.issues {
            check_live(request)?;
            let issue_node = acc.ensure_node("issue", &format!("issue:{}", issue.number.get()))?;
            let opener_node =
                acc.ensure_node("principal", &format!("principal:{}", issue.opened_by))?;
            acc.add_edge(opener_node, issue_node, 1, "opened_issue")?;
            for assignee in &issue.assignees {
                let assignee_node =
                    acc.ensure_node("principal", &format!("principal:{assignee}"))?;
                acc.add_edge(issue_node, assignee_node, 1, "assigned_to")?;
            }
            for xref in &issue.cross_references {
                let target_node = match &xref.target {
                    CrossReferenceTarget::Issue(n) => {
                        acc.ensure_node("issue", &format!("issue:{}", n.get()))?
                    }
                    CrossReferenceTarget::PullRequest(n) => {
                        if !self
                            .is_pull_request_visible_at(
                                request,
                                basis,
                                *n,
                                &pr_visible,
                                &mut pr_vis_cache,
                            )
                            .await?
                        {
                            continue;
                        }
                        acc.ensure_node("pull_request", &format!("pr:{}", n.get()))?
                    }
                    CrossReferenceTarget::Discussion(n) => {
                        acc.ensure_node("discussion", &format!("discussion:{}", n.get()))?
                    }
                    CrossReferenceTarget::Commit(oid) => {
                        let visible = match &visible_objects {
                            Some(set) => set,
                            None => {
                                let computed =
                                    self.collect_visible_objects(request, selected, ref_visible)?;
                                visible_objects.insert(computed)
                            }
                        };
                        if !visible.contains(oid) {
                            continue;
                        }
                        acc.ensure_node("commit", &oid.to_string())?
                    }
                };
                acc.add_edge(issue_node, target_node, 1, "cross_references")?;
            }
        }

        let pr_page = pull_request::read_page_at(
            &self.authority,
            request.authority(),
            basis,
            0,
            100,
            &pr_visible,
            &cancelled,
        )
        .await
        .map_err(|err| GraphViewRefusal::AuthorityUnavailable(err.to_string()))?;
        let pr_count = pr_page.pull_requests.len();
        for pr in &pr_page.pull_requests {
            check_live(request)?;
            let pr_node = acc.ensure_node("pull_request", &format!("pr:{}", pr.number.get()))?;
            if let Some(opener) = pr.opened_by {
                let opener_node = acc.ensure_node("principal", &format!("principal:{opener}"))?;
                acc.add_edge(opener_node, pr_node, 1, "opened_pr")?;
            }
            if let Some(data) = &pr.data {
                let target_label = String::from_utf8_lossy(data.target_ref.as_bytes()).into_owned();
                let target_node = acc.ensure_node("ref", &target_label)?;
                acc.add_edge(pr_node, target_node, 1, "targets_ref")?;
            }
        }

        let label_lookup: BTreeMap<GraphNodeId, String> =
            acc.nodes.iter().map(|n| (n.id, n.label.clone())).collect();
        let seed = format!(
            "active_creds={active_credentials}:revoked_creds={revoked_credentials}:intent_runs={intent_runs}:task_leases={task_leases}:effects={effect_records}:issues={issue_count}:prs={pr_count}"
        );
        let (snapshot, nodes, edges) = acc.freeze(
            GraphViewKind::AgentCoordination,
            stamp_rcr_id,
            forge_root,
            seed.as_bytes(),
        )?;
        let graph_query = snapshot.query(
            GraphViewKind::AgentCoordination.view_policy(),
            resource_receipt_root,
            DEFAULT_OPERATION_LIMIT,
        );

        let mut witnesses = Vec::new();
        let scc = snapshot
            .strongly_connected_components(&graph_query)
            .map_err(GraphViewRefusal::Graph)?;
        let self_loops: BTreeSet<GraphNodeId> = edges
            .iter()
            .filter(|e| e.from == e.to)
            .map(|e| e.from)
            .collect();
        let deadlock_cycles: Vec<Vec<GraphNodeId>> = scc
            .value
            .components
            .into_iter()
            .filter(|comp| comp.len() > 1 || comp.iter().any(|n| self_loops.contains(n)))
            .collect();
        witnesses.push(GraphWitnessSummary::from_witness(&scc.witness));

        let (acyclic, topological_order) = match snapshot.topological_order(&graph_query) {
            Ok(topo) => {
                witnesses.push(GraphWitnessSummary::from_witness(&topo.witness));
                (true, topo.value.nodes)
            }
            Err(GraphRefusal::CycleDetected) => (false, Vec::new()),
            Err(other) => return Err(GraphViewRefusal::Graph(other)),
        };

        let betweenness = snapshot
            .betweenness_centrality(&graph_query)
            .map_err(GraphViewRefusal::Graph)?;
        witnesses.push(GraphWitnessSummary::from_witness(&betweenness.witness));
        let bottleneck_betweenness =
            format_rational_entries(&betweenness.value.scores, &label_lookup);

        let authority_ranks = if nodes.is_empty() {
            Vec::new()
        } else {
            let hits = snapshot
                .hits(&graph_query, HitsConfig::new(8))
                .map_err(GraphViewRefusal::Graph)?;
            witnesses.push(GraphWitnessSummary::from_witness(&hits.witness));
            hits.value
                .authorities
                .ranks
                .into_iter()
                .map(|(node, score)| GraphRankEntry {
                    label: label_lookup
                        .get(&node)
                        .cloned()
                        .unwrap_or_else(|| format!("node:{}", node.get())),
                    node,
                    score,
                })
                .collect()
        };

        let min_epoch_guard = fgit_policy::PolicyQueryExpr::And(vec![
            fgit_policy::PolicyQueryExpr::FilterPushdown {
                relation: "graph_007".to_owned(),
                predicate: Box::new(fgit_policy::PolicyQueryExpr::EpochAtLeast(head_generation)),
            },
            fgit_policy::PolicyQueryExpr::FilterPushdown {
                relation: "graph_007".to_owned(),
                predicate: Box::new(fgit_policy::PolicyQueryExpr::EpochAtLeast(1)),
            },
        ]);
        let certified_epoch_filter =
            crate::policy_bridge::CertifiedLeapfrogFilter::from_policy_expr(
                &min_epoch_guard,
                query.certified_rewrites,
                fgit_policy::SaturationConfig::default(),
                &cancelled,
                |_values, prov| fgit_policy::PolicyEvalEnv {
                    auth_epoch: prov.effective_min_auth_epoch(),
                    ..fgit_policy::PolicyEvalEnv::default()
                },
            )
            .map_err(|_| {
                GraphViewRefusal::InvalidRequest("certified GRAPH-007 epoch guard invalid")
            })?;

        let coordination_joins = evaluate_graph_007_coordination_joins(
            &nodes,
            &edges,
            head_generation,
            snapshot.generation_id(),
            query.join_engine,
            query.join_budgets,
            &certified_epoch_filter,
            &cancelled,
        )?;

        Ok((
            snapshot,
            nodes,
            edges,
            GraphViewAnalysis::AgentCoordination {
                active_credentials,
                revoked_credentials,
                intent_runs,
                task_leases,
                effect_records,
                omissions,
                issues: issue_count,
                pull_requests: pr_count,
                acyclic,
                deadlock_cycles,
                topological_order,
                bottleneck_betweenness,
                authority_ranks,
                coordination_joins,
            },
            witnesses,
        ))
    }

    fn build_graph_008_placement_repair(
        &self,
        request: &NodeRequestContext,
        selected: &crate::MaterializedAdmission,
        ref_visible: &impl Fn(&RefName) -> bool,
        limits: GraphLimits,
        stamp_rcr_id: RepositoryCommitId,
        forge_root: Digest,
        resource_receipt_root: Digest,
    ) -> Result<BuiltGraphView, GraphViewRefusal> {
        let mut acc = LabelledGraphAccumulator::new(false, limits);
        // Restrict object vertices strictly to objects reachable from visible refs so
        // hidden-ref OIDs are never disclosed through GRAPH-008 placement nodes.
        let visible_objects = self.collect_visible_objects(request, selected, ref_visible)?;
        let closure_objects = &visible_objects;

        let mut verified_manifests = 0_usize;
        let mut verified_raptorq_bundles = 0_usize;
        let mut unverified_placements_excluded = 0_usize;
        let mut covered_objects: BTreeSet<GitOid> = BTreeSet::new();
        let mut manifest_nodes: BTreeMap<String, GraphNodeId> = BTreeMap::new();
        let mut hidden_only_manifests: BTreeSet<String> = BTreeSet::new();

        let manifest_limits = ManifestLimits {
            max_namespace_bytes: 256,
            max_entries: 65_536,
            max_placements: 256,
        };
        let manifests_dir = self.storage_root.join("manifests");
        if manifests_dir.is_dir() {
            let mut filenames = sorted_regular_filenames(&manifests_dir, MAX_CUSTODY_SCAN_ENTRIES)?;
            filenames.sort();
            for name in filenames {
                check_live(request)?;
                let Some(hex_digest) = name.rsplit('-').next() else {
                    unverified_placements_excluded += 1;
                    continue;
                };
                let Ok(manifest_id) = parse_manifest_id_hex(hex_digest) else {
                    unverified_placements_excluded += 1;
                    continue;
                };
                match self.fabric.read_manifest_bounded(
                    manifest_id,
                    MAX_MANIFEST_BYTES,
                    &manifest_limits,
                ) {
                    Ok(manifest) => {
                        let visible_entries: Vec<GitOid> = manifest
                            .entries()
                            .iter()
                            .map(|entry| entry.object_identity())
                            .filter(|oid| closure_objects.contains(oid))
                            .collect();
                        if visible_entries.is_empty() {
                            // Never disclose existence or failure-domain placement of
                            // segments containing exclusively hidden-ref objects.
                            hidden_only_manifests.insert(hex_digest.to_owned());
                            continue;
                        }
                        verified_manifests += 1;
                        let seg_node =
                            acc.ensure_node("segment_manifest", &format!("segment:{hex_digest}"))?;
                        manifest_nodes.insert(hex_digest.to_owned(), seg_node);
                        for placement in manifest.placements() {
                            let domain =
                                String::from_utf8_lossy(placement.failure_domain().as_bytes())
                                    .into_owned();
                            let dom_node =
                                acc.ensure_node("failure_domain", &format!("domain:{domain}"))?;
                            acc.add_edge(seg_node, dom_node, 1, "placed_in_domain")?;
                        }
                        for oid in visible_entries {
                            covered_objects.insert(oid);
                            let obj_node = acc.ensure_node("object", &format!("object:{oid}"))?;
                            acc.add_edge(seg_node, obj_node, 1, "segment_contains_object")?;
                        }
                    }
                    Err(_) => {
                        // Never accept an unverified or corrupt placement manifest.
                        unverified_placements_excluded += 1;
                    }
                }
            }
        }

        let rq_dir = self.maintenance_root().join("raptorq");
        if rq_dir.is_dir() {
            let filenames = sorted_regular_filenames(&rq_dir, MAX_CUSTODY_SCAN_ENTRIES)?;
            for name in filenames {
                check_live(request)?;
                let Some(hex_digest) = name.strip_suffix(".rq") else {
                    continue;
                };
                if hidden_only_manifests.contains(hex_digest) {
                    continue;
                }
                if parse_manifest_id_hex(hex_digest).is_err() {
                    unverified_placements_excluded += 1;
                    continue;
                }
                let path = rq_dir.join(&name);
                match read_and_verify_raptorq_bundle(&path) {
                    Ok(bundle) => {
                        let Some(&seg_node) = manifest_nodes.get(hex_digest) else {
                            // Never disclose verified parity bundles whose manifest is
                            // not part of the caller's visible manifest set.
                            continue;
                        };
                        verified_raptorq_bundles += 1;
                        let parity_node =
                            acc.ensure_node("raptorq_parity", &format!("raptorq:{hex_digest}"))?;
                        let rq_domain =
                            acc.ensure_node("failure_domain", "domain:raptorq-repair-custody")?;
                        let repair_weight = (bundle.symbols().len() as u64).max(1);
                        acc.add_edge(parity_node, rq_domain, repair_weight, "raptorq_custody")?;
                        acc.add_edge(seg_node, parity_node, repair_weight, "protected_by_raptorq")?;
                    }
                    Err(()) => {
                        unverified_placements_excluded += 1;
                    }
                }
            }
        }

        let mut loose_only_objects = 0_usize;
        let loose_domain_node = if closure_objects.iter().any(|o| !covered_objects.contains(o)) {
            Some(acc.ensure_node("failure_domain", "domain:node-local-loose-primary")?)
        } else {
            None
        };
        if let Some(dom_node) = loose_domain_node {
            for &oid in closure_objects {
                check_live(request)?;
                if covered_objects.contains(&oid) {
                    continue;
                }
                loose_only_objects += 1;
                let obj_node = acc.ensure_node("object", &format!("object:{oid}"))?;
                acc.add_edge(dom_node, obj_node, 1, "loose_placement")?;
            }
        }

        let seed = format!(
            "manifests={verified_manifests}:raptorq={verified_raptorq_bundles}:excluded={unverified_placements_excluded}:loose={loose_only_objects}"
        );
        let (snapshot, nodes, edges) = acc.freeze(
            GraphViewKind::PlacementRepair,
            stamp_rcr_id,
            forge_root,
            seed.as_bytes(),
        )?;
        let graph_query = snapshot.query(
            GraphViewKind::PlacementRepair.view_policy(),
            resource_receipt_root,
            DEFAULT_OPERATION_LIMIT,
        );

        let mut witnesses = Vec::new();
        let ab = snapshot
            .articulation_bridges(&graph_query)
            .map_err(GraphViewRefusal::Graph)?;
        witnesses.push(GraphWitnessSummary::from_witness(&ab.witness));
        let articulation_nodes = ab.value.articulations;
        let bridge_edges: Vec<(GraphNodeId, GraphNodeId)> = ab
            .value
            .bridges
            .into_iter()
            .map(|e| (e.from, e.to))
            .collect();

        let (minimum_cut_capacity, minimum_cut_side) = if nodes.len() >= 2 {
            let cut = snapshot
                .minimum_cut(&graph_query)
                .map_err(GraphViewRefusal::Graph)?;
            witnesses.push(GraphWitnessSummary::from_witness(&cut.witness));
            (Some(cut.value.capacity), cut.value.side)
        } else {
            (None, Vec::new())
        };

        Ok((
            snapshot,
            nodes,
            edges,
            GraphViewAnalysis::PlacementRepair {
                verified_manifests,
                verified_raptorq_bundles,
                unverified_placements_excluded,
                loose_only_objects,
                articulation_nodes,
                bridge_edges,
                minimum_cut_capacity,
                minimum_cut_side,
            },
            witnesses,
        ))
    }

    fn build_graph_009_change_risk(
        &self,
        request: &NodeRequestContext,
        selected: &crate::MaterializedAdmission,
        ref_visible: &impl Fn(&RefName) -> bool,
        limits: GraphLimits,
        stamp_rcr_id: RepositoryCommitId,
        forge_root: Digest,
        resource_receipt_root: Digest,
    ) -> Result<BuiltGraphView, GraphViewRefusal> {
        let mut acc = LabelledGraphAccumulator::new(false, limits);
        let closure_objects = selected.selected_closure().closure().objects();
        let parse_limits = parse_limits_for(self.object_format, self.max_object_bytes);

        let mut commit_queue: VecDeque<GitOid> = VecDeque::new();
        let mut seen_commits: BTreeSet<GitOid> = BTreeSet::new();
        for (ref_name, &oid) in &selected.snapshot().refs {
            check_live(request)?;
            if !ref_visible(ref_name) || oid.is_zero() || !closure_objects.contains(&oid) {
                continue;
            }
            if let Some(commit_oid) = self.peel_to_commit(oid, closure_objects, &parse_limits)
                && seen_commits.insert(commit_oid)
            {
                commit_queue.push_back(commit_oid);
            }
        }

        let mut window_commits = 0_usize;
        let mut path_churn: BTreeMap<String, u64> = BTreeMap::new();
        let mut cochange_pairs: BTreeMap<(String, String), u64> = BTreeMap::new();

        while let Some(commit_oid) = commit_queue.pop_front() {
            check_live(request)?;
            if window_commits >= MAX_RISK_WINDOW_COMMITS {
                break;
            }
            let Ok(verified) = self.read_git_object(commit_oid) else {
                continue;
            };
            let Ok(ObjectType::Commit) = to_object_type(verified.envelope().object_kind()) else {
                continue;
            };
            let Ok(commit) = parse_commit(
                verified.payload(),
                AcceptanceProfile::GitCompatibleImport,
                &parse_limits,
            ) else {
                continue;
            };
            window_commits += 1;

            let mut parents = Vec::new();
            for p_hex in commit.parent_references() {
                if let Some(p_oid) = parse_oid_hex(self.object_format, p_hex)
                    && closure_objects.contains(&p_oid)
                {
                    parents.push(p_oid);
                    if seen_commits.len() < MAX_RISK_WINDOW_COMMITS * 4
                        && seen_commits.insert(p_oid)
                    {
                        commit_queue.push_back(p_oid);
                    }
                }
            }

            let cur_files = commit
                .tree_reference()
                .and_then(|hex| parse_oid_hex(self.object_format, hex))
                .map(|tree| self.collect_tree_paths(request, tree, closure_objects, &parse_limits))
                .transpose()?
                .unwrap_or_default();
            let parent_files = if let Some(&first_parent) = parents.first() {
                self.read_commit_tree_paths(request, first_parent, closure_objects, &parse_limits)?
            } else {
                BTreeMap::new()
            };

            let mut changed_paths: Vec<String> = Vec::new();
            for (path, oid) in &cur_files {
                if parent_files.get(path) != Some(oid) {
                    changed_paths.push(path.clone());
                }
            }
            for path in parent_files.keys() {
                if !cur_files.contains_key(path) {
                    changed_paths.push(path.clone());
                }
            }
            changed_paths.sort();
            changed_paths.dedup();
            // Cap per-commit pair expansion to bound work deterministically.
            if changed_paths.len() > 64 {
                changed_paths.truncate(64);
            }
            for path in &changed_paths {
                *path_churn.entry(path.clone()).or_insert(0) += 1;
            }
            for (i, left) in changed_paths.iter().enumerate() {
                for right in changed_paths.iter().skip(i + 1) {
                    *cochange_pairs
                        .entry((left.clone(), right.clone()))
                        .or_insert(0) += 1;
                }
            }
        }

        let mut path_nodes: BTreeMap<String, GraphNodeId> = BTreeMap::new();
        for path in path_churn.keys() {
            let nid = acc.ensure_node("path", path)?;
            path_nodes.insert(path.clone(), nid);
        }
        for ((left, right), count) in &cochange_pairs {
            if let (Some(&l_id), Some(&r_id)) = (path_nodes.get(left), path_nodes.get(right)) {
                acc.add_edge(l_id, r_id, *count, "co_changed")?;
            }
        }

        let label_lookup: BTreeMap<GraphNodeId, String> =
            acc.nodes.iter().map(|n| (n.id, n.label.clone())).collect();
        let seed = format!(
            "window_commits={window_commits}:paths={}:pairs={}",
            path_churn.len(),
            cochange_pairs.len()
        );
        let (snapshot, nodes, edges) = acc.freeze(
            GraphViewKind::ChangeRisk,
            stamp_rcr_id,
            forge_root,
            seed.as_bytes(),
        )?;
        let graph_query = snapshot.query(
            GraphViewKind::ChangeRisk.view_policy(),
            resource_receipt_root,
            DEFAULT_OPERATION_LIMIT,
        );

        let deterministic_fallback = window_commits < MIN_RISK_SUPPORT_COMMITS || edges.len() < 2;
        let regime = if deterministic_fallback {
            "deterministic_fallback_insufficient_support"
        } else {
            "calibrated_pagerank_betweenness_v1"
        };

        let mut witnesses = Vec::new();
        let betweenness_paths = if nodes.is_empty() {
            Vec::new()
        } else {
            let bc = snapshot
                .betweenness_centrality(&graph_query)
                .map_err(GraphViewRefusal::Graph)?;
            witnesses.push(GraphWitnessSummary::from_witness(&bc.witness));
            format_rational_entries(&bc.value.scores, &label_lookup)
        };

        let ranked_paths = if nodes.is_empty() {
            Vec::new()
        } else if deterministic_fallback {
            // Still record bounded graph witness while emitting deterministic churn fallback order.
            let pr = snapshot
                .page_rank(&graph_query, PageRankConfig::new(8, 850_000))
                .map_err(GraphViewRefusal::Graph)?;
            witnesses.push(GraphWitnessSummary::from_witness(&pr.witness));
            let mut fallback: Vec<GraphRankEntry> = path_nodes
                .iter()
                .map(|(path, &node)| GraphRankEntry {
                    node,
                    label: path.clone(),
                    score: *path_churn.get(path).unwrap_or(&0),
                })
                .collect();
            fallback.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.node.cmp(&b.node)));
            fallback
        } else {
            let pr = snapshot
                .page_rank(&graph_query, PageRankConfig::new(12, 850_000))
                .map_err(GraphViewRefusal::Graph)?;
            witnesses.push(GraphWitnessSummary::from_witness(&pr.witness));
            pr.value
                .ranks
                .into_iter()
                .map(|(node, score)| GraphRankEntry {
                    label: label_lookup
                        .get(&node)
                        .cloned()
                        .unwrap_or_else(|| format!("node:{}", node.get())),
                    node,
                    score,
                })
                .collect()
        };

        let population = format!(
            "visible_refs_commits_window(max={MAX_RISK_WINDOW_COMMITS},observed={window_commits})"
        );
        let implementation_fingerprint = format!(
            "fgit-graph/graph-009-v1:hash={}",
            match self.object_format {
                GitHashAlgorithm::Sha1 => "sha1",
                GitHashAlgorithm::Sha256 => "sha256",
            }
        );

        Ok((
            snapshot,
            nodes,
            edges,
            GraphViewAnalysis::ChangeRisk {
                population,
                window_commits,
                min_support_commits: MIN_RISK_SUPPORT_COMMITS,
                regime,
                deterministic_fallback,
                implementation_fingerprint,
                ranked_paths,
                betweenness_paths,
            },
            witnesses,
        ))
    }

    fn read_commit_tree_paths(
        &self,
        request: &NodeRequestContext,
        commit_oid: GitOid,
        closure: &BTreeSet<GitOid>,
        parse_limits: &ParseLimits,
    ) -> Result<BTreeMap<String, GitOid>, GraphViewRefusal> {
        let Ok(verified) = self.read_git_object(commit_oid) else {
            return Ok(BTreeMap::new());
        };
        let Ok(ObjectType::Commit) = to_object_type(verified.envelope().object_kind()) else {
            return Ok(BTreeMap::new());
        };
        let Ok(commit) = parse_commit(
            verified.payload(),
            AcceptanceProfile::GitCompatibleImport,
            parse_limits,
        ) else {
            return Ok(BTreeMap::new());
        };
        let Some(tree_oid) = commit
            .tree_reference()
            .and_then(|hex| parse_oid_hex(self.object_format, hex))
        else {
            return Ok(BTreeMap::new());
        };
        self.collect_tree_paths(request, tree_oid, closure, parse_limits)
    }

    fn collect_tree_paths(
        &self,
        request: &NodeRequestContext,
        root_tree: GitOid,
        closure: &BTreeSet<GitOid>,
        parse_limits: &ParseLimits,
    ) -> Result<BTreeMap<String, GitOid>, GraphViewRefusal> {
        let mut out = BTreeMap::new();
        let mut stack = vec![(root_tree, String::new(), 0_usize)];
        while let Some((tree_oid, prefix, depth)) = stack.pop() {
            check_live(request)?;
            if depth >= MAX_TREE_DEPTH || out.len() >= 1_024 || !closure.contains(&tree_oid) {
                continue;
            }
            let Ok(verified) = self.read_git_object(tree_oid) else {
                continue;
            };
            let Ok(ObjectType::Tree) = to_object_type(verified.envelope().object_kind()) else {
                continue;
            };
            let Ok(entries) = parse_tree(
                verified.payload(),
                AcceptanceProfile::GitCompatibleImport,
                parse_limits,
            ) else {
                continue;
            };
            for entry in entries {
                if out.len() >= 1_024 {
                    break;
                }
                let Some(child_oid) = parse_oid_raw(self.object_format, &entry.object_id) else {
                    continue;
                };
                let name = String::from_utf8_lossy(&entry.name);
                let full_path = if prefix.is_empty() {
                    name.into_owned()
                } else {
                    format!("{prefix}/{name}")
                };
                if entry.is_tree() {
                    stack.push((child_oid, full_path, depth + 1));
                } else {
                    out.insert(full_path, child_oid);
                }
            }
        }
        Ok(out)
    }

    fn verified_object_kind_label(&self, oid: GitOid) -> Result<&'static str, GraphViewRefusal> {
        let verified = self.read_git_object(oid).map_err(|err| {
            GraphViewRefusal::AuthorityUnavailable(format!("cannot read object {oid}: {err}"))
        })?;
        Ok(match to_object_type(verified.envelope().object_kind())? {
            ObjectType::Blob => "blob",
            ObjectType::Tree => "tree",
            ObjectType::Commit => "commit",
            ObjectType::Tag => "tag",
        })
    }

    fn peel_to_commit(
        &self,
        start: GitOid,
        closure: &BTreeSet<GitOid>,
        parse_limits: &ParseLimits,
    ) -> Option<GitOid> {
        let mut current = start;
        for _ in 0..8 {
            if !closure.contains(&current) {
                return None;
            }
            let verified = self.read_git_object(current).ok()?;
            match to_object_type(verified.envelope().object_kind()).ok()? {
                ObjectType::Commit => return Some(current),
                ObjectType::Tag => {
                    let parsed = parse_annotated_tag(
                        verified.payload(),
                        self.object_format,
                        AcceptanceProfile::GitCompatibleImport,
                        parse_limits,
                    )
                    .ok()?;
                    current = parse_oid_raw(self.object_format, parsed.target().oid.as_bytes())?;
                }
                ObjectType::Tree | ObjectType::Blob => return None,
            }
        }
        None
    }

    async fn is_pull_request_visible_at(
        &self,
        request: &NodeRequestContext,
        basis: &PublicationBasis,
        number: PullRequestNumber,
        pr_visible: &(impl Fn(&RefName, &RefName) -> bool + Sync),
        cache: &mut BTreeMap<PullRequestNumber, bool>,
    ) -> Result<bool, GraphViewRefusal> {
        if let Some(&cached) = cache.get(&number) {
            return Ok(cached);
        }
        let cancelled = || check_live(request).is_err();
        let page = pull_request::read_page_at(
            &self.authority,
            request.authority(),
            basis,
            number.get().saturating_sub(1),
            1,
            pr_visible,
            &cancelled,
        )
        .await
        .map_err(|err| GraphViewRefusal::AuthorityUnavailable(err.to_string()))?;
        let visible = page
            .pull_requests
            .first()
            .is_some_and(|view| view.number == number);
        cache.insert(number, visible);
        Ok(visible)
    }

    fn collect_visible_objects(
        &self,
        request: &NodeRequestContext,
        selected: &crate::MaterializedAdmission,
        ref_visible: &impl Fn(&RefName) -> bool,
    ) -> Result<BTreeSet<GitOid>, GraphViewRefusal> {
        let closure_objects = selected.selected_closure().closure().objects();
        let parse_limits = parse_limits_for(self.object_format, self.max_object_bytes);
        let mut visible = BTreeSet::new();
        let mut queue = VecDeque::new();
        for (ref_name, &oid) in &selected.snapshot().refs {
            check_live(request)?;
            if ref_visible(ref_name)
                && !oid.is_zero()
                && closure_objects.contains(&oid)
                && visible.insert(oid)
            {
                queue.push_back(oid);
            }
        }
        while let Some(oid) = queue.pop_front() {
            check_live(request)?;
            let Ok(verified) = self.read_git_object(oid) else {
                continue;
            };
            let Ok(kind) = to_object_type(verified.envelope().object_kind()) else {
                continue;
            };
            match kind {
                ObjectType::Commit => {
                    if let Ok(commit) = parse_commit(
                        verified.payload(),
                        AcceptanceProfile::GitCompatibleImport,
                        &parse_limits,
                    ) {
                        if let Some(tree_hex) = commit.tree_reference()
                            && let Some(tree_oid) = parse_oid_hex(self.object_format, tree_hex)
                            && closure_objects.contains(&tree_oid)
                            && visible.insert(tree_oid)
                        {
                            queue.push_back(tree_oid);
                        }
                        for p_hex in commit.parent_references() {
                            if let Some(p_oid) = parse_oid_hex(self.object_format, p_hex)
                                && closure_objects.contains(&p_oid)
                                && visible.insert(p_oid)
                            {
                                queue.push_back(p_oid);
                            }
                        }
                    }
                }
                ObjectType::Tree => {
                    if let Ok(entries) = parse_tree(
                        verified.payload(),
                        AcceptanceProfile::GitCompatibleImport,
                        &parse_limits,
                    ) {
                        for entry in entries {
                            if let Some(child_oid) =
                                parse_oid_raw(self.object_format, &entry.object_id)
                                && closure_objects.contains(&child_oid)
                                && visible.insert(child_oid)
                                && entry.is_tree()
                            {
                                queue.push_back(child_oid);
                            }
                        }
                    }
                }
                ObjectType::Tag => {
                    if let Ok(parsed) = parse_annotated_tag(
                        verified.payload(),
                        self.object_format,
                        AcceptanceProfile::GitCompatibleImport,
                        &parse_limits,
                    ) && let Some(target_oid) =
                        parse_oid_raw(self.object_format, parsed.target().oid.as_bytes())
                        && closure_objects.contains(&target_oid)
                        && visible.insert(target_oid)
                    {
                        queue.push_back(target_oid);
                    }
                }
                ObjectType::Blob => {}
            }
        }
        Ok(visible)
    }
}

type BuiltGraphView = (
    GraphSnapshot,
    Vec<GraphViewNode>,
    Vec<GraphViewEdge>,
    GraphViewAnalysis,
    Vec<GraphWitnessSummary>,
);

async fn evaluate_graph_access_on_store(
    store: &FsqliteAuthorityStore,
    request: &NodeRequestContext,
    basis: &PublicationBasis,
    repository_id: fgit_types::RepositoryId,
    principal: Option<PrincipalId>,
) -> Result<(), GraphViewRefusal> {
    let cancelled = || check_live(request).is_err();
    let owner = repository_ownership::read_snapshot_at(
        store,
        request.authority(),
        basis,
        repository_id,
        &cancelled,
    )
    .await
    .map_err(|err| GraphViewRefusal::AuthorityUnavailable(err.to_string()))?;
    let access = repository_access::read_snapshot_at(
        store,
        request.authority(),
        basis,
        repository_id,
        &cancelled,
    )
    .await
    .map_err(|err| GraphViewRefusal::AuthorityUnavailable(err.to_string()))?;

    let caller_accounts = if let Some(caller) = principal {
        let deprovisioned = principal_lifecycle::read_snapshot_at(
            store,
            request.authority(),
            basis,
            caller,
            &cancelled,
        )
        .await
        .map_err(|err| GraphViewRefusal::AuthorityUnavailable(err.to_string()))?
        .is_some_and(|snap| snap.status == PrincipalLifecycleStatus::Deprovisioned);
        if deprovisioned {
            return Err(GraphViewRefusal::Unauthorized);
        }
        let all_accounts = accounts::read_all_at(store, request.authority(), basis, &cancelled)
            .await
            .map_err(|err| GraphViewRefusal::AuthorityUnavailable(err.to_string()))?;
        if all_accounts
            .iter()
            .any(|acc| acc.principal == caller && acc.lifecycle.is_deleted())
        {
            return Err(GraphViewRefusal::Unauthorized);
        }
        Some(all_accounts)
    } else {
        None
    };

    if owner.is_none() && access.is_none() {
        // Standalone uncontrolled repository: surface-level launch/transport
        // read grant governs.
        return Ok(());
    }

    let owner_account = if let Some(ref own) = owner {
        if let Some(all_accounts) = caller_accounts {
            all_accounts
                .into_iter()
                .find(|acc| acc.number == own.owner_account)
        } else {
            accounts::read_snapshot_at(
                store,
                request.authority(),
                basis,
                own.owner_account,
                &cancelled,
            )
            .await
            .map_err(|err| GraphViewRefusal::AuthorityUnavailable(err.to_string()))?
        }
    } else {
        None
    };
    if owner_account
        .as_ref()
        .is_some_and(|acc| acc.lifecycle.is_deleted())
    {
        return Err(GraphViewRefusal::Unauthorized);
    }

    let all_orgs = if owner_account
        .as_ref()
        .is_some_and(|acc| acc.kind == AccountKind::Organisation)
    {
        organisations::read_all_at(store, request.authority(), basis, &cancelled)
            .await
            .map_err(|err| GraphViewRefusal::AuthorityUnavailable(err.to_string()))?
    } else {
        Vec::new()
    };
    let owner_org = match owner_account.as_ref() {
        Some(owner_acc) => crate::account_records::resolve_owner_organisation(owner_acc, &all_orgs)
            .map_err(|_| GraphViewRefusal::Unauthorized)?,
        None => None,
    };

    match crate::account_records::evaluate_repository_access_with_org(
        owner.as_ref(),
        access.as_ref(),
        owner_org,
        principal,
        AccessRequirement::Read,
    ) {
        AccessDecision::AllowOwner
        | AccessDecision::AllowCollaborator(_)
        | AccessDecision::AllowPublicRead
        | AccessDecision::Uncontrolled => Ok(()),
        AccessDecision::DenyPrivate
        | AccessDecision::DenyUnauthenticated
        | AccessDecision::DenyInsufficientPermission => Err(GraphViewRefusal::Unauthorized),
    }
}

fn check_live(request: &NodeRequestContext) -> Result<(), GraphViewRefusal> {
    match checkpoint_pack_context(request.authority()) {
        PackContextCheckpoint::Live => Ok(()),
        PackContextCheckpoint::Stopped { .. } => Err(GraphViewRefusal::Cancelled),
    }
}

fn map_materialization_err(err: &AdmissionMaterializationRefusal) -> GraphViewRefusal {
    GraphViewRefusal::AuthorityUnavailable(err.to_string())
}

fn ensure_object_node(
    acc: &mut LabelledGraphAccumulator,
    map: &mut BTreeMap<GitOid, GraphNodeId>,
    kind: &str,
    oid: GitOid,
) -> Result<GraphNodeId, GraphViewRefusal> {
    if let Some(&existing) = map.get(&oid) {
        return Ok(existing);
    }
    let id = acc.ensure_node(kind, &format!("{kind}:{oid}"))?;
    map.insert(oid, id);
    Ok(id)
}

fn parse_limits_for(format: GitHashAlgorithm, max_object_bytes: u64) -> ParseLimits {
    let mut limits = ParseLimits::default();
    limits.tree_reference_bytes = match format {
        GitHashAlgorithm::Sha1 => 20,
        GitHashAlgorithm::Sha256 => 32,
    };
    limits.max_object_bytes = usize::try_from(max_object_bytes).unwrap_or(usize::MAX);
    limits
}

fn to_object_type(kind: fgit_object_fabric::ObjectKind) -> Result<ObjectType, GraphViewRefusal> {
    match kind {
        fgit_object_fabric::ObjectKind::Blob => Ok(ObjectType::Blob),
        fgit_object_fabric::ObjectKind::Tree => Ok(ObjectType::Tree),
        fgit_object_fabric::ObjectKind::Commit => Ok(ObjectType::Commit),
        fgit_object_fabric::ObjectKind::Tag => Ok(ObjectType::Tag),
        other => Err(GraphViewRefusal::AuthorityUnavailable(format!(
            "unsupported non-Git object kind {other:?}"
        ))),
    }
}

const fn to_git_kind(kind: ObjectType) -> GitObjectKind {
    match kind {
        ObjectType::Blob => GitObjectKind::Blob,
        ObjectType::Tree => GitObjectKind::Tree,
        ObjectType::Commit => GitObjectKind::Commit,
        ObjectType::Tag => GitObjectKind::Tag,
    }
}

fn parse_oid_hex(format: GitHashAlgorithm, raw_hex: &[u8]) -> Option<GitOid> {
    crate::loose_import::graph::parse_commit_oid_hex(format, raw_hex)
}

fn parse_oid_raw(format: GitHashAlgorithm, raw_bytes: &[u8]) -> Option<GitOid> {
    GitOid::from_hex(format, &hex_slice(raw_bytes)).ok()
}

/// Parse an exact `RepositoryAuthorityHeadId` from `alg:<code_point>:<64hex>`,
/// canonical Display form `<domain>/<codec>/<alg>/<64hex>`, or raw 64-char SHA-256 hex.
pub fn parse_graph_head_id(raw: &str) -> Result<RepositoryAuthorityHeadId, &'static str> {
    let (alg_code, hex_str) = if let Some(rest) = raw.strip_prefix("alg:") {
        let Some((code_str, hex_part)) = rest.split_once(':') else {
            return Err("invalid snapshot token");
        };
        let code: u16 = code_str.parse().map_err(|_| "invalid digest algorithm")?;
        (code, hex_part)
    } else if let Some(rest) = raw
        .strip_prefix(RepositoryAuthorityHeadId::DOMAIN_TAG.as_str())
        .and_then(|s| s.strip_prefix('/'))
    {
        let mut parts = rest.split('/');
        let codec = parts.next().ok_or("invalid head codec")?;
        let alg_part = parts.next().ok_or("invalid head algorithm")?;
        let hex_part = parts.next().ok_or("invalid head digest")?;
        if parts.next().is_some() || codec != fgit_types::CANONICAL_CODEC_VERSION.to_string() {
            return Err("invalid canonical authority head id");
        }
        let code: u16 = alg_part
            .strip_prefix("alg:")
            .unwrap_or(alg_part)
            .parse()
            .map_err(|_| "invalid head algorithm")?;
        (code, hex_part)
    } else {
        (2_u16, raw)
    };
    if hex_str.len() != 64 || !hex_str.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid authority head hex");
    }
    let mut bytes = [0_u8; 32];
    for (idx, chunk) in hex_str.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(chunk[0]).ok_or("invalid authority head hex")?;
        let lo = hex_nibble(chunk[1]).ok_or("invalid authority head hex")?;
        bytes[idx] = (hi << 4) | lo;
    }
    let alg = DigestAlgorithmId::try_new(alg_code).map_err(|_| "unsupported digest algorithm")?;
    let internal = fgit_types::InternalObjectId::new(
        alg,
        RepositoryAuthorityHeadId::DOMAIN_TAG,
        fgit_types::CANONICAL_CODEC_VERSION,
        DigestBytes::try_new(&bytes).map_err(|_| "invalid digest bytes")?,
    );
    RepositoryAuthorityHeadId::from_internal_object_id(internal)
        .map_err(|_| "invalid authority head id")
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn sorted_regular_filenames(dir: &Path, limit: usize) -> Result<Vec<String>, GraphViewRefusal> {
    let rd = fs::read_dir(dir)
        .map_err(|err| GraphViewRefusal::AuthorityUnavailable(format!("read_dir failed: {err}")))?;
    let mut names = Vec::new();
    for entry in rd {
        let entry = entry.map_err(|err| {
            GraphViewRefusal::AuthorityUnavailable(format!("dir entry read failed: {err}"))
        })?;
        let meta = entry.file_type().map_err(|err| {
            GraphViewRefusal::AuthorityUnavailable(format!("dir entry stat failed: {err}"))
        })?;
        if !meta.is_file() {
            continue;
        }
        if let Some(name) = entry.file_name().to_str() {
            names.push(name.to_owned());
        }
        if names.len() >= limit {
            break;
        }
    }
    names.sort();
    Ok(names)
}

fn read_and_verify_raptorq_bundle(path: &Path) -> Result<ProtectedMicrosegment, ()> {
    let meta = fs::symlink_metadata(path).map_err(|_| ())?;
    if !meta.is_file() || meta.len() < 33 || meta.len() > (MAX_PROTECTED_WIRE_BYTES as u64 + 32) {
        return Err(());
    }
    let bytes = fs::read(path).map_err(|_| ())?;
    if bytes.len() < 33 {
        return Err(());
    }
    let split = bytes.len() - 32;
    if sha256_digest(&bytes[..split]) != bytes[split..] {
        return Err(());
    }
    ProtectedMicrosegment::decode_wire_v2(&bytes[..split])
        .map(|(seg, _meta)| seg)
        .map_err(|_| ())
}

fn format_rational_entries(
    scores: &[(GraphNodeId, RationalScore)],
    labels: &BTreeMap<GraphNodeId, String>,
) -> Vec<GraphRationalEntry> {
    let mut entries: Vec<GraphRationalEntry> = scores
        .iter()
        .map(|&(node, score)| GraphRationalEntry {
            node,
            label: labels
                .get(&node)
                .cloned()
                .unwrap_or_else(|| format!("node:{}", node.get())),
            numerator: score.numerator(),
            denominator: score.denominator(),
        })
        .collect();
    // Deterministic descending rational order (cross-multiplied in u128), ascending node ID tie-break.
    entries.sort_by(|a, b| {
        let lhs = u128::from(a.numerator) * u128::from(b.denominator);
        let rhs = u128::from(b.numerator) * u128::from(a.denominator);
        rhs.cmp(&lhs).then_with(|| a.node.cmp(&b.node))
    });
    entries
}

fn synthetic_genesis_rcr(head: RepositoryAuthorityHeadId) -> RepositoryCommitId {
    let hash = sha256_digest_type(
        b"fgit/graph-view/genesis-rcr/v1\0",
        &[head.as_internal_object_id().digest().as_bytes()],
    );
    let internal = fgit_types::InternalObjectId::new(
        DigestAlgorithmId::try_new(2).expect("SHA-256"),
        RepositoryCommitId::DOMAIN_TAG,
        fgit_types::CANONICAL_CODEC_VERSION,
        *hash.bytes(),
    );
    RepositoryCommitId::from_internal_object_id(internal).expect("valid genesis RCR identity")
}

fn sha256_digest_type(domain: &[u8], parts: &[&[u8]]) -> Digest {
    let mut hasher = Sha256Hasher::new();
    DigestHasher::update(&mut hasher, domain);
    for part in parts {
        DigestHasher::update(&mut hasher, &(part.len() as u64).to_be_bytes());
        DigestHasher::update(&mut hasher, part);
    }
    let bytes = hasher.finish();
    Digest::new(
        DigestAlgorithmId::try_new(2).expect("SHA-256"),
        DigestBytes::try_new(&bytes).expect("32-byte digest"),
    )
}

fn digest_nodes(nodes: &[GraphViewNode]) -> Digest {
    let mut hasher = Sha256Hasher::new();
    DigestHasher::update(&mut hasher, b"fgit/graph-view/nodes/v1\0");
    DigestHasher::update(&mut hasher, &(nodes.len() as u64).to_be_bytes());
    for n in nodes {
        DigestHasher::update(&mut hasher, &n.id.get().to_be_bytes());
        DigestHasher::update(&mut hasher, &(n.kind.len() as u64).to_be_bytes());
        DigestHasher::update(&mut hasher, n.kind.as_bytes());
        DigestHasher::update(&mut hasher, &(n.label.len() as u64).to_be_bytes());
        DigestHasher::update(&mut hasher, n.label.as_bytes());
    }
    Digest::new(
        DigestAlgorithmId::try_new(2).expect("SHA-256"),
        DigestBytes::try_new(&hasher.finish()).expect("32-byte digest"),
    )
}

fn digest_edges(edges: &[GraphViewEdge]) -> Digest {
    let mut hasher = Sha256Hasher::new();
    DigestHasher::update(&mut hasher, b"fgit/graph-view/edges/v1\0");
    DigestHasher::update(&mut hasher, &(edges.len() as u64).to_be_bytes());
    for e in edges {
        DigestHasher::update(&mut hasher, &e.from.get().to_be_bytes());
        DigestHasher::update(&mut hasher, &e.to.get().to_be_bytes());
        DigestHasher::update(&mut hasher, &e.capacity.to_be_bytes());
        DigestHasher::update(&mut hasher, &(e.relation.len() as u64).to_be_bytes());
        DigestHasher::update(&mut hasher, e.relation.as_bytes());
    }
    Digest::new(
        DigestAlgorithmId::try_new(2).expect("SHA-256"),
        DigestBytes::try_new(&hasher.finish()).expect("32-byte digest"),
    )
}

fn hex_slice(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn hex_digest(digest: &Digest) -> String {
    hex_slice(digest.bytes().as_bytes())
}

const fn conclusion_label(c: WorkflowCheckConclusion) -> &'static str {
    match c {
        WorkflowCheckConclusion::ActionRequired => "action_required",
        WorkflowCheckConclusion::Success => "success",
        WorkflowCheckConclusion::Failure => "failure",
        WorkflowCheckConclusion::Cancelled => "cancelled",
        WorkflowCheckConclusion::TimedOut => "timed_out",
    }
}

const fn authority_class_str(c: GraphAuthorityClass) -> &'static str {
    match c {
        GraphAuthorityClass::Exact => "canonical_exact",
        GraphAuthorityClass::DeterministicDerived => "deterministic_derived",
        GraphAuthorityClass::Statistical => "statistical_inferred",
    }
}

const fn algorithm_label(alg: GraphAlgorithm) -> &'static str {
    match alg {
        GraphAlgorithm::ReachabilityV1 => "reachability-v1",
        GraphAlgorithm::StronglyConnectedComponentsV1 => "scc-v1",
        GraphAlgorithm::DominatorsV1 => "dominators-v1",
        GraphAlgorithm::ArticulationBridgesV1 => "articulation-bridges-v1",
        GraphAlgorithm::MinimumCutV1 => "minimum-cut-v1",
        GraphAlgorithm::BipartiteMatchingV1 => "bipartite-matching-v1",
        GraphAlgorithm::TopologicalOrderV1 => "topological-order-v1",
        GraphAlgorithm::CriticalPathV1 => "critical-path-v1",
        GraphAlgorithm::MinCostFlowV1 => "min-cost-flow-v1",
        GraphAlgorithm::KShortestPathsV1 => "k-shortest-paths-v1",
        GraphAlgorithm::BetweennessCentralityV1 => "betweenness-centrality-v1",
        GraphAlgorithm::PageRankV1 => "page-rank-v1",
        GraphAlgorithm::HitsV1 => "hits-v1",
        GraphAlgorithm::PersonalizedPageRankV1 => "personalized-page-rank-v1",
        GraphAlgorithm::SteinerTreeGreedyV1 => "steiner-tree-greedy-v1",
        GraphAlgorithm::SetCoverGreedyV1 => "set-cover-greedy-v1",
    }
}

const fn complexity_label(term: ComplexityTerm) -> &'static str {
    match term {
        ComplexityTerm::LinearVerticesEdges => "O(V + E)",
        ComplexityTerm::VertexTimesVerticesEdges => "O(V * (V + E))",
        ComplexityTerm::CubicVertices => "O(V^3)",
        ComplexityTerm::VertexTimesEdges => "O(V * E)",
        ComplexityTerm::FlowTimesVerticesEdges => "O(F * V * E)",
        ComplexityTerm::OperationBoundedPathEnumeration => "operation_bounded_path_enumeration",
        ComplexityTerm::RemovalSweepsSquared => "Theta((V + E)^2)",
        ComplexityTerm::ContractionPassesTimesVerticesEdges => "O(P * V * E)",
    }
}

fn write_node_id_list(out: &mut String, ids: &[GraphNodeId]) {
    out.push('[');
    for (idx, id) in ids.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "{}", id.get());
    }
    out.push(']');
}

fn write_rational_list(out: &mut String, items: &[GraphRationalEntry]) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"node\":{},\"label\":{},\"numerator\":{},\"denominator\":{}}}",
            item.node.get(),
            json_quote(&item.label),
            item.numerator,
            item.denominator,
        );
    }
    out.push(']');
}

fn write_rank_list(out: &mut String, items: &[GraphRankEntry]) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"node\":{},\"label\":{},\"score\":{}}}",
            item.node.get(),
            json_quote(&item.label),
            item.score,
        );
    }
    out.push(']');
}

fn write_analysis_json(out: &mut String, analysis: &GraphViewAnalysis, join_witnesses: bool) {
    match analysis {
        GraphViewAnalysis::ObjectClosure {
            visible_ref_roots,
            reachable_objects,
            per_root_reachable,
            dominator_entries,
        } => {
            let _ = write!(
                out,
                "{{\"kind\":\"object_closure\",\"visible_ref_roots\":{visible_ref_roots},\"reachable_objects\":{reachable_objects},\"dominator_entries\":{dominator_entries},\"per_root_reachable\":["
            );
            for (idx, (root, count)) in per_root_reachable.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let _ = write!(
                    out,
                    "{{\"root\":{},\"reachable_objects\":{count}}}",
                    json_quote(root)
                );
            }
            out.push_str("]}");
        }
        GraphViewAnalysis::DecisionLineage {
            batches,
            decisions,
            committed_rcrs,
            latest_decision_sequence,
            reachable_nodes,
            acyclic,
            topological_order,
            dominator_entries,
        } => {
            let _ = write!(
                out,
                "{{\"kind\":\"decision_lineage\",\"batches\":{batches},\"decisions\":{decisions},\"committed_rcrs\":{committed_rcrs},\"latest_decision_sequence\":{},\"reachable_nodes\":{reachable_nodes},\"acyclic\":{acyclic},\"dominator_entries\":{dominator_entries},\"topological_order\":",
                latest_decision_sequence.map_or_else(|| "null".to_owned(), |s| s.to_string()),
            );
            write_node_id_list(out, topological_order);
            out.push('}');
        }
        GraphViewAnalysis::SymbolImpact {
            files_scanned,
            symbols_extracted,
            seed_changed_paths,
            impact_set,
            affected_symbols,
            acyclic,
            strongly_connected_components,
            topological_order,
            bottleneck_modules,
        } => {
            let _ = write!(
                out,
                "{{\"kind\":\"symbol_impact\",\"files_scanned\":{files_scanned},\"symbols_extracted\":{symbols_extracted},\"acyclic\":{acyclic},\"strongly_connected_components\":{strongly_connected_components},\"seed_changed_paths\":["
            );
            for (idx, p) in seed_changed_paths.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&json_quote(p));
            }
            out.push_str("],\"impact_set\":[");
            for (idx, entry) in impact_set.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let _ = write!(
                    out,
                    "{{\"node\":{},\"path\":{},\"distance\":{},\"defining_symbols\":[",
                    entry.node.get(),
                    json_quote(&entry.path),
                    entry.distance,
                );
                for (sidx, sym) in entry.defining_symbols.iter().enumerate() {
                    if sidx > 0 {
                        out.push(',');
                    }
                    out.push_str(&json_quote(sym));
                }
                out.push_str("]}");
            }
            out.push_str("],\"affected_symbols\":[");
            for (idx, sym) in affected_symbols.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&json_quote(sym));
            }
            out.push_str("],\"topological_order\":");
            write_node_id_list(out, topological_order);
            out.push_str(",\"bottleneck_modules\":");
            write_rational_list(out, bottleneck_modules);
            out.push('}');
        }
        GraphViewAnalysis::ReviewOwnership {
            seed_changed_paths,
            protection_rules_matched,
            reviews_inspected,
            commits_scanned,
            regime,
            deterministic_fallback,
            reviewer_candidates,
            betweenness,
        } => {
            let _ = write!(
                out,
                "{{\"kind\":\"review_ownership\",\"protection_rules_matched\":{protection_rules_matched},\"reviews_inspected\":{reviews_inspected},\"commits_scanned\":{commits_scanned},\"regime\":{},\"deterministic_fallback\":{deterministic_fallback},\"seed_changed_paths\":[",
                json_quote(regime),
            );
            for (idx, p) in seed_changed_paths.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&json_quote(p));
            }
            out.push_str("],\"reviewer_candidates\":[");
            for (idx, cand) in reviewer_candidates.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let _ = write!(
                    out,
                    "{{\"node\":{},\"candidate_id\":{},\"principal\":{},\"score\":{},\"reasons\":[",
                    cand.node.get(),
                    json_quote(&cand.candidate_id),
                    cand.principal
                        .as_deref()
                        .map_or_else(|| "null".to_owned(), json_quote),
                    cand.score,
                );
                for (ridx, reason) in cand.reasons.iter().enumerate() {
                    if ridx > 0 {
                        out.push(',');
                    }
                    out.push_str(&json_quote(reason));
                }
                out.push_str("]}");
            }
            out.push_str("],\"betweenness\":");
            write_rational_list(out, betweenness);
            out.push('}');
        }
        GraphViewAnalysis::BuildProvenance {
            workflow_checks,
            releases,
            attachments,
            acyclic,
            topological_order,
            critical_path_duration,
            critical_path,
            strongly_connected_components,
        } => {
            let _ = write!(
                out,
                "{{\"kind\":\"build_provenance\",\"workflow_checks\":{workflow_checks},\"releases\":{releases},\"attachments\":{attachments},\"acyclic\":{acyclic},\"strongly_connected_components\":{strongly_connected_components},\"critical_path_duration\":{critical_path_duration},\"topological_order\":"
            );
            write_node_id_list(out, topological_order);
            out.push_str(",\"critical_path\":");
            write_node_id_list(out, critical_path);
            out.push('}');
        }
        GraphViewAnalysis::AgentCoordination {
            active_credentials,
            revoked_credentials,
            intent_runs,
            task_leases,
            effect_records,
            omissions,
            issues,
            pull_requests,
            acyclic,
            deadlock_cycles,
            topological_order,
            bottleneck_betweenness,
            authority_ranks,
            coordination_joins,
        } => {
            let _ = write!(
                out,
                "{{\"kind\":\"agent_coordination\",\"active_credentials\":{active_credentials},\"revoked_credentials\":{revoked_credentials},\"intent_runs\":{intent_runs},\"task_leases\":{task_leases},\"effect_records\":{effect_records},\"omissions\":["
            );
            for (idx, omission) in omissions.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&json_quote(omission));
            }
            let _ = write!(
                out,
                "],\"issues\":{issues},\"pull_requests\":{pull_requests},\"acyclic\":{acyclic},\"deadlock_cycles\":["
            );
            for (idx, cycle) in deadlock_cycles.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_node_id_list(out, cycle);
            }
            out.push_str("],\"topological_order\":");
            write_node_id_list(out, topological_order);
            out.push_str(",\"bottleneck_betweenness\":");
            write_rational_list(out, bottleneck_betweenness);
            out.push_str(",\"authority_ranks\":");
            write_rank_list(out, authority_ranks);
            out.push_str(",\"coordination_joins\":");
            write_coordination_joins_json(out, coordination_joins, join_witnesses);
            out.push('}');
        }
        GraphViewAnalysis::PlacementRepair {
            verified_manifests,
            verified_raptorq_bundles,
            unverified_placements_excluded,
            loose_only_objects,
            articulation_nodes,
            bridge_edges,
            minimum_cut_capacity,
            minimum_cut_side,
        } => {
            let _ = write!(
                out,
                "{{\"kind\":\"placement_repair\",\"verified_manifests\":{verified_manifests},\"verified_raptorq_bundles\":{verified_raptorq_bundles},\"unverified_placements_excluded\":{unverified_placements_excluded},\"loose_only_objects\":{loose_only_objects},\"articulation_nodes\":"
            );
            write_node_id_list(out, articulation_nodes);
            out.push_str(",\"bridge_edges\":[");
            for (idx, (from, to)) in bridge_edges.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let _ = write!(out, "{{\"from\":{},\"to\":{}}}", from.get(), to.get());
            }
            let _ = write!(
                out,
                "],\"minimum_cut_capacity\":{},\"minimum_cut_side\":",
                minimum_cut_capacity.map_or_else(|| "null".to_owned(), |c| c.to_string())
            );
            write_node_id_list(out, minimum_cut_side);
            out.push('}');
        }
        GraphViewAnalysis::ChangeRisk {
            population,
            window_commits,
            min_support_commits,
            regime,
            deterministic_fallback,
            implementation_fingerprint,
            ranked_paths,
            betweenness_paths,
        } => {
            let _ = write!(
                out,
                "{{\"kind\":\"change_risk\",\"population\":{},\"window_commits\":{window_commits},\"min_support_commits\":{min_support_commits},\"regime\":{},\"deterministic_fallback\":{deterministic_fallback},\"implementation_fingerprint\":{},\"ranked_paths\":",
                json_quote(population),
                json_quote(regime),
                json_quote(implementation_fingerprint),
            );
            write_rank_list(out, ranked_paths);
            out.push_str(",\"betweenness_paths\":");
            write_rational_list(out, betweenness_paths);
            out.push('}');
        }
    }
}

/// One matched cyclic coordination or deadlock witness emitted by the
/// Leapfrog Triejoin / Provenance Semiring engine on `GRAPH-007` (`frankengit-ltnen`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CoordinationJoinMatch {
    /// Pattern identifier (`"coordination_cycle_6way"` or `"deadlock_triangle_3way"`).
    pub pattern: &'static str,
    /// Ordered node IDs participating in this cycle.
    pub nodes: Vec<GraphNodeId>,
    /// Human-readable canonical labels corresponding 1:1 with `nodes`.
    pub labels: Vec<String>,
    /// Commutative why-provenance polynomial witnessing the contributing edges,
    /// effective `min_auth_epoch`, and `GraphGenerationId`.
    pub provenance: ProvenancePolynomial,
}

/// Result of running AGM-optimal Leapfrog Triejoin (or explicit
/// `PairwiseReference` oracle) over `GRAPH-007` pre-authorized coordination entities.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CoordinationJoinReport {
    pub join_engine: JoinEngineMode,
    pub matches: Vec<CoordinationJoinMatch>,
    pub telemetry: JoinTelemetryReceipt,
}

fn graph_generation_tag_u64(gen_id: GraphGenerationId) -> u64 {
    let bytes = gen_id.as_internal_object_id().digest().as_bytes();
    u64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ])
}

fn edge_witness_id(domain: &[u8], from: u32, to: u32, relation: &str) -> ProvenanceWitnessId {
    let mut hasher = Sha256Hasher::new();
    DigestHasher::update(&mut hasher, domain);
    DigestHasher::update(&mut hasher, &from.to_be_bytes());
    DigestHasher::update(&mut hasher, &to.to_be_bytes());
    DigestHasher::update(&mut hasher, relation.as_bytes());
    let b = hasher.finish();
    ProvenanceWitnessId::new(u64::from_be_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

fn map_leapfrog_refusal(err: LeapfrogRefusal) -> GraphViewRefusal {
    match err {
        LeapfrogRefusal::InvalidQuery(msg) => GraphViewRefusal::InvalidRequest(msg),
        LeapfrogRefusal::GraphQueryBudgetExceeded {
            metric,
            observed,
            limit,
        } => GraphViewRefusal::ResourceLimit {
            resource: metric,
            observed,
            limit,
        },
        LeapfrogRefusal::Cancelled => GraphViewRefusal::Cancelled,
    }
}

/// Evaluates `GRAPH-007` cyclic agent coordination patterns (6-way
/// `Principal -> Task -> Lease <- IntentRun -> Effect -> Ref <- PR <- Principal`
/// cycle and 3-way directed deadlock triangles `a -> b -> c -> a`) using
/// Leapfrog Triejoin (or `PairwiseReference` oracle) with commutative
/// why-provenance semiring tags (`frankengit-ltnen`).
///
/// Precondition: `nodes` and `edges` are ALREADY pre-traversal filtered by
/// canonical repository/principal authorization and hidden-ref visibility.
pub fn evaluate_graph_007_coordination_joins(
    nodes: &[GraphViewNode],
    edges: &[GraphViewEdge],
    auth_epoch: u64,
    generation_id: GraphGenerationId,
    mode: JoinEngineMode,
    budgets: JoinBudgets,
    residual_filter: &dyn TriePredicateFilter,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<CoordinationJoinReport, GraphViewRefusal> {
    let gen_tag = graph_generation_tag_u64(generation_id);
    let node_by_u32: BTreeMap<u32, (&str, &str)> = nodes
        .iter()
        .filter_map(|n| {
            u32::try_from(n.id.get())
                .ok()
                .map(|id| (id, (n.kind.as_str(), n.label.as_str())))
        })
        .collect();

    let mut all_edges_rows: Vec<AnnotatedRow> = Vec::with_capacity(edges.len());
    let mut sponsors_task_rows: Vec<AnnotatedRow> = Vec::new();
    let mut active_lease_rows: Vec<AnnotatedRow> = Vec::new();
    let mut holds_lease_rows: Vec<AnnotatedRow> = Vec::new();
    let mut binds_effect_rows: Vec<AnnotatedRow> = Vec::new();
    let mut effect_ref_rows: Vec<AnnotatedRow> = Vec::new();
    let mut pr_ref_rows: Vec<AnnotatedRow> = Vec::new();
    let mut opened_pr_rows: Vec<AnnotatedRow> = Vec::new();

    for e in edges {
        let (Ok(u), Ok(v)) = (u32::try_from(e.from.get()), u32::try_from(e.to.get())) else {
            continue;
        };
        let wid = edge_witness_id(b"fgit-graph007-edge-v1\0", u, v, &e.relation);
        let prov = ProvenancePolynomial::singleton(wid, auth_epoch, gen_tag);
        all_edges_rows.push(AnnotatedRow::new(vec![u, v], prov.clone()));

        let from_kind = node_by_u32.get(&u).map(|(k, _)| *k).unwrap_or("");
        match e.relation.as_str() {
            "sponsors_task" => sponsors_task_rows.push(AnnotatedRow::new(vec![u, v], prov)),
            "active_lease" => active_lease_rows.push(AnnotatedRow::new(vec![u, v], prov)),
            "holds_lease" => holds_lease_rows.push(AnnotatedRow::new(vec![u, v], prov)),
            "binds_effect" => binds_effect_rows.push(AnnotatedRow::new(vec![u, v], prov)),
            "targets_ref" if from_kind == "effect" => {
                effect_ref_rows.push(AnnotatedRow::new(vec![u, v], prov));
            }
            "targets_ref" if from_kind == "pull_request" => {
                pr_ref_rows.push(AnnotatedRow::new(vec![u, v], prov));
            }
            "opened_pr" => opened_pr_rows.push(AnnotatedRow::new(vec![u, v], prov)),
            _ => {}
        }
    }

    // Query 1: 6-entity cyclic coordination loop closing through shared Ref:
    //   var 0 = Principal, 1 = Task, 2 = Lease, 3 = IntentRun, 4 = Effect, 5 = Ref, 6 = PR
    let cycle6_query = ConjunctiveQuery {
        num_variables: 7,
        output_variables: vec![0, 1, 2, 3, 4, 5, 6],
        relations: vec![
            QueryRelation {
                name: "sponsors_task".to_owned(),
                var_columns: vec![0, 1],
                rows: sponsors_task_rows,
            },
            QueryRelation {
                name: "active_lease".to_owned(),
                var_columns: vec![1, 2],
                rows: active_lease_rows,
            },
            QueryRelation {
                name: "holds_lease".to_owned(),
                var_columns: vec![3, 2],
                rows: holds_lease_rows,
            },
            QueryRelation {
                name: "binds_effect".to_owned(),
                var_columns: vec![3, 4],
                rows: binds_effect_rows,
            },
            QueryRelation {
                name: "effect_targets_ref".to_owned(),
                var_columns: vec![4, 5],
                rows: effect_ref_rows,
            },
            QueryRelation {
                name: "pr_targets_ref".to_owned(),
                var_columns: vec![6, 5],
                rows: pr_ref_rows,
            },
            QueryRelation {
                name: "opened_pr".to_owned(),
                var_columns: vec![0, 6],
                rows: opened_pr_rows,
            },
        ],
    };

    let res_cycle6 = execute_conjunctive_join(
        &cycle6_query,
        mode,
        budgets,
        &AllowAllPredicate,
        residual_filter,
        is_cancelled,
    )
    .map_err(map_leapfrog_refusal)?;

    // The two patterns share one report. Zero remaining slots still permits
    // an empty triangle result, but the first new tuple must refuse.
    let budgets_tri = JoinBudgets {
        max_seeks: budgets.max_seeks.saturating_sub(res_cycle6.telemetry.seeks),
        max_output_tuples: budgets
            .max_output_tuples
            .saturating_sub(res_cycle6.tuples.len()),
        ..budgets
    };

    // Query 2: Canonical 3-way directed deadlock triangles `E(a,b) ⋈ E(b,c) ⋈ E(c,a)`.
    let tri_query = ConjunctiveQuery {
        num_variables: 3,
        output_variables: vec![0, 1, 2],
        relations: vec![
            QueryRelation {
                name: "edge_ab".to_owned(),
                var_columns: vec![0, 1],
                rows: all_edges_rows.clone(),
            },
            QueryRelation {
                name: "edge_bc".to_owned(),
                var_columns: vec![1, 2],
                rows: all_edges_rows.clone(),
            },
            QueryRelation {
                name: "edge_ca".to_owned(),
                var_columns: vec![2, 0],
                rows: all_edges_rows,
            },
        ],
    };

    struct CanonicalTriangleFilter<'a> {
        inner: &'a dyn TriePredicateFilter,
    }
    impl TriePredicateFilter for CanonicalTriangleFilter<'_> {
        fn permits_tuple(&self, values: &[u32], provenance: &ProvenancePolynomial) -> bool {
            values.len() == 3
                && values[0] < values[1]
                && values[0] < values[2]
                && values[1] != values[2]
                && self.inner.permits_tuple(values, provenance)
        }
    }

    let tri_filter = CanonicalTriangleFilter {
        inner: residual_filter,
    };
    let res_tri = execute_conjunctive_join(
        &tri_query,
        mode,
        budgets_tri,
        &AllowAllPredicate,
        &tri_filter,
        is_cancelled,
    )
    .map_err(map_leapfrog_refusal)?;

    let resolve_labels = |tuple: &[u32]| -> (Vec<GraphNodeId>, Vec<String>) {
        let mut ids = Vec::with_capacity(tuple.len());
        let mut labels = Vec::with_capacity(tuple.len());
        for &raw in tuple {
            ids.push(GraphNodeId::new(u64::from(raw)));
            let label = node_by_u32
                .get(&raw)
                .map(|(_, l)| (*l).to_owned())
                .unwrap_or_else(|| format!("node:{raw}"));
            labels.push(label);
        }
        (ids, labels)
    };

    let mut matches: Vec<CoordinationJoinMatch> =
        Vec::with_capacity(res_cycle6.tuples.len() + res_tri.tuples.len());
    for (tuple, prov) in res_cycle6.tuples {
        let (ids, labels) = resolve_labels(&tuple);
        matches.push(CoordinationJoinMatch {
            pattern: "coordination_cycle_6way",
            nodes: ids,
            labels,
            provenance: prov,
        });
    }
    for (tuple, prov) in res_tri.tuples {
        let (ids, labels) = resolve_labels(&tuple);
        matches.push(CoordinationJoinMatch {
            pattern: "deadlock_triangle_3way",
            nodes: ids,
            labels,
            provenance: prov,
        });
    }

    let why_witness_count = matches
        .iter()
        .map(|m| m.provenance.distinct_witness_count())
        .sum();
    let telemetry = JoinTelemetryReceipt {
        join_engine: mode,
        seeks: res_cycle6
            .telemetry
            .seeks
            .saturating_add(res_tri.telemetry.seeks),
        output_tuples: matches.len(),
        why_witness_count,
        elapsed_us: res_cycle6
            .telemetry
            .elapsed_us
            .saturating_add(res_tri.telemetry.elapsed_us),
        variable_order: res_cycle6.telemetry.variable_order,
        fallback_activated: res_cycle6.telemetry.fallback_activated
            || res_tri.telemetry.fallback_activated,
    };

    Ok(CoordinationJoinReport {
        join_engine: mode,
        matches,
        telemetry,
    })
}

impl OneNode {
    /// Executes `GRAPH-007` with an explicit caller-provided residual
    /// [`TriePredicateFilter`] (e.g., certified `fgit-policy` predicates from
    /// `A13` at layer `L4`, keeping `fgit-graph` strictly acyclic at `L2`).
    pub async fn query_graph_007_coordination_joins_with_filter_in(
        &self,
        request: &NodeRequestContext,
        query: &GraphViewRequest,
        residual_filter: &dyn TriePredicateFilter,
    ) -> Result<CoordinationJoinReport, GraphViewRefusal> {
        if query.view != GraphViewKind::AgentCoordination {
            return Err(GraphViewRefusal::InvalidRequest(
                "query_graph_007_coordination_joins_with_filter_in requires GraphViewKind::AgentCoordination",
            ));
        }
        let report = self.read_graph_view_in(request, query).await?;
        let cancelled = || check_live(request).is_err();
        evaluate_graph_007_coordination_joins(
            &report.nodes,
            &report.edges,
            report.head_generation,
            report.graph_generation_id,
            query.join_engine,
            query.join_budgets,
            residual_filter,
            &cancelled,
        )
    }
}

/// Append one JSON value for a pre-authorized join match. Each inner list
/// is one sufficient set of edges unless truncation is reported. Use hex
/// strings so JavaScript readers preserve all 64 bits of each local ID.
pub fn write_join_witness_json(out: &mut String, provenance: &ProvenancePolynomial) {
    let terms = provenance.monomials();
    let truncated = provenance.is_truncated() || terms.iter().any(|term| term.truncated);
    let _ = write!(out, "{{\"truncated\":{truncated},\"derivations\":[");
    for (idx, term) in terms.iter().enumerate() {
        if idx != 0 {
            out.push(',');
        }
        out.push('[');
        for (pos, id) in term.witness_ids.iter().enumerate() {
            if pos != 0 {
                out.push(',');
            }
            let _ = write!(out, "\"{:016x}\"", id.0);
        }
        out.push(']');
    }
    out.push_str("]}");
}

fn write_coordination_joins_json(
    out: &mut String,
    report: &CoordinationJoinReport,
    join_witnesses: bool,
) {
    let _ = write!(
        out,
        "{{\"join_engine\":{},\"match_count\":{},\"seeks\":{},\"why_witness_count\":{},\"fallback_activated\":{},\"matches\":[",
        json_quote(report.join_engine.as_str()),
        report.matches.len(),
        report.telemetry.seeks,
        report.telemetry.why_witness_count,
        report.telemetry.fallback_activated,
    );
    for (idx, m) in report.matches.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "{{\"pattern\":{},\"nodes\":", json_quote(m.pattern));
        write_node_id_list(out, &m.nodes);
        out.push_str(",\"labels\":[");
        for (lidx, lbl) in m.labels.iter().enumerate() {
            if lidx > 0 {
                out.push(',');
            }
            out.push_str(&json_quote(lbl));
        }
        let _ = write!(
            out,
            "],\"min_auth_epoch\":{},\"witness_count\":{}",
            m.provenance.effective_min_auth_epoch(),
            m.provenance.distinct_witness_count(),
        );
        if join_witnesses {
            out.push_str(",\"why_witness\":");
            write_join_witness_json(out, &m.provenance);
        }
        out.push('}');
    }
    out.push_str("]}");
}

#[cfg(test)]
mod join_witness_tests {
    use super::*;

    #[test]
    fn why_witness_keeps_alternatives_separate_and_marks_incomplete_sets() {
        let edge = |id| ProvenancePolynomial::singleton(ProvenanceWitnessId::new(id), 4, 2);
        let alternatives = edge(1).mul(&edge(3)).add(&edge(u64::MAX));
        let mut json = String::new();
        write_join_witness_json(&mut json, &alternatives);
        assert_eq!(
            json,
            r#"{"truncated":false,"derivations":[["ffffffffffffffff"],["0000000000000001","0000000000000003"]]}"#
        );
        let many = (1..=100).fold(edge(0), |p, id| p.add(&edge(id)));
        let large = (1..=100).fold(edge(0), |p, id| p.mul(&edge(id)));
        for incomplete in [many, large] {
            json.clear();
            write_join_witness_json(&mut json, &incomplete);
            assert!(json.starts_with(r#"{"truncated":true,"derivations":[["#));
        }
    }
}
