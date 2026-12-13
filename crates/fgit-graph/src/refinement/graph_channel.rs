//! FG-031 immutable graph refinement channel with cryptographic generation
//! root verification, pre-authorized subgraph projection, single-generation
//! parity, and `GraphDecisionWitness`.

use std::collections::{BTreeMap, BTreeSet};

use fgit_codec::{CodecRefusal, Encoder};
use fgit_types::Digest;

use crate::algorithms::{
    GraphBuilder, GraphDecision, GraphDecisionWitness, GraphEdge, GraphLimits, GraphNodeId,
    GraphViewPolicy, PageRankConfig,
};
use crate::generation::GraphGenerationBody;

use super::authorization::CandidateAuthorizer;
use super::{
    BudgetDimension, CancellationPoint, InitialCandidate, RefinementBudget,
    RefinementFailureReason, SCORE_SCALE_Q16, SearchGenerationVector, TenantAuthorizationScope,
    refinement_digest,
};

/// Scale factor used internally by `fgit_graph::algorithms::wave_two` PPR
/// (`RANK_SCALE = 1_000_000_000`).
const GRAPH_PPR_SCALE: u64 = 1_000_000_000;

/// Fixed structural DoS ceiling on raw unprojected graph items scanned before
/// authorization filtering. Kept independent of caller-supplied `max_work_units`
/// so unauthorized vertex/edge counts never leak through caller work accounting.
const HARD_MAX_RAW_GRAPH_ITEMS: usize = 262_144;

/// Conservative memory charge per authorized graph vertex (adjacency maps + PPR state).
const MEMORY_BYTES_PER_GRAPH_NODE: usize = 64;
/// Conservative memory charge per authorized graph edge (outbound + inbound arcs).
const MEMORY_BYTES_PER_GRAPH_EDGE: usize = 96;

/// Computes the canonical `vertices_root` digest committing a generation's
/// vertex set (sorted, duplicate-free `GraphNodeId`s).
pub fn canonical_vertices_root(nodes: &[GraphNodeId]) -> Result<Digest, CodecRefusal> {
    let unique: BTreeSet<GraphNodeId> = nodes.iter().copied().collect();
    let ordered: Vec<GraphNodeId> = unique.into_iter().collect();
    let mut encoder = Encoder::new();
    encoder.write_sequence("graph.vertices", &ordered, |out, node| {
        out.write_scalar(node.get());
        Ok(())
    })?;
    refinement_digest(b"graph-generation-vertices-v1", encoder.as_bytes())
}

/// Computes the canonical `edges_root` digest committing a generation's edge
/// set (canonicalizing undirected endpoints `(min, max)` and deduplicating).
pub fn canonical_edges_root(directed: bool, edges: &[GraphEdge]) -> Result<Digest, CodecRefusal> {
    let mut unique = BTreeSet::new();
    for &edge in edges {
        let canonical = if directed || edge.from <= edge.to {
            edge
        } else {
            GraphEdge::new(edge.to, edge.from, edge.capacity)
        };
        unique.insert(canonical);
    }
    let ordered: Vec<GraphEdge> = unique.into_iter().collect();
    let mut encoder = Encoder::new();
    encoder.write_bool(directed);
    encoder.write_sequence("graph.edges", &ordered, |out, edge| {
        out.write_scalar(edge.from.get());
        out.write_scalar(edge.to.get());
        out.write_scalar(edge.capacity);
        Ok(())
    })?;
    refinement_digest(b"graph-generation-edges-v1", encoder.as_bytes())
}

fn canonical_authorized_view_digest(
    directed: bool,
    ordered_nodes: &[GraphNodeId],
    authorized_edges: &[GraphEdge],
) -> Result<Digest, CodecRefusal> {
    let mut encoder = Encoder::new();
    encoder.write_bool(directed);
    encoder.write_sequence("auth_graph.vertices", ordered_nodes, |out, node| {
        out.write_scalar(node.get());
        Ok(())
    })?;
    encoder.write_sequence("auth_graph.edges", authorized_edges, |out, edge| {
        out.write_scalar(edge.from.get());
        out.write_scalar(edge.to.get());
        out.write_scalar(edge.capacity);
        Ok(())
    })?;
    refinement_digest(b"graph-authorized-view-v1", encoder.as_bytes())
}

/// Weight applied when converting a fixed-point PPR rank into a Q16 boost.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GraphRefinementWeight {
    /// Multiplier applied to normalized PPR mass in Q16 units (e.g. `1` = up to
    /// `+65_536`, `2` = up to `+131_072`). Bounded to prevent overflow.
    pub multiplier: u32,
}

impl Default for GraphRefinementWeight {
    fn default() -> Self {
        Self { multiplier: 2 }
    }
}

/// Immutable FG-031 graph input pinned to one declared generation body.
///
/// Vertices and edges are verified against `generation.vertices_root()` and
/// `generation.edges_root()`, then projected into an **authorized-only
/// subgraph** BEFORE cache lookup, [`crate::GraphSnapshot`] construction, or
/// `personalized_page_rank`. Unauthorized nodes and edges therefore never enter
/// the adjacency list, cache key, work accounting, or witness (`AGENTS.md` §8).
#[derive(Clone, Debug)]
pub struct GraphRefinementInput {
    /// Immutable generation body declaring exact source RCR, forge root,
    /// `vertices_root`, `edges_root`, and authority class.
    pub generation: GraphGenerationBody,
    /// Whether graph edges are directed.
    pub directed: bool,
    /// Complete vertex set materialized from this generation.
    pub nodes: Vec<GraphNodeId>,
    /// Complete edge set materialized from this generation.
    pub edges: Vec<GraphEdge>,
    /// Bounded deterministic PersonalizedPageRank parameters.
    pub pagerank: PageRankConfig,
    /// Resource receipt digest carried into `GraphDecisionWitness`.
    pub resource_receipt_root: Digest,
    /// Advisory boost scaling weight.
    pub weight: GraphRefinementWeight,
}

/// Post-authorization, generation-root-verified subgraph projected before cache
/// lookup so cache keys commit to the exact authorized vertices and edges.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ProjectedAuthorizedGraph {
    pub(crate) ordered_nodes: Vec<GraphNodeId>,
    pub(crate) authorized_edges: Vec<GraphEdge>,
    pub(crate) authorized_view_digest: Digest,
    pub(crate) projection_work_units: u64,
    pub(crate) projected_memory_bytes: usize,
}

/// Deterministic output from the FG-031 graph refinement channel.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GraphChannelOutput {
    /// Per-node `(boost_q16, raw_ppr_score)` for authorized graph nodes.
    pub node_scores: BTreeMap<GraphNodeId, (u64, u64)>,
    /// Recomputable complexity and decision-path witness from `fgit-graph`.
    pub witness: GraphDecisionWitness,
    /// Work units consumed during subgraph projection + PPR execution.
    pub work_units: u64,
    /// Working memory bytes accounted for the authorized subgraph.
    pub memory_bytes: usize,
}

/// Verifies generation-vector parity and cryptographic `vertices_root` /
/// `edges_root` membership, then projects the caller's authorized-only
/// subgraph within `budget` and cancellation checkpoints.
pub(crate) fn project_authorized_graph(
    generation_vector: &SearchGenerationVector,
    scope: &TenantAuthorizationScope,
    budget: &RefinementBudget,
    memory_already_used: usize,
    input: &GraphRefinementInput,
    authorizer: &dyn CandidateAuthorizer,
    cancelled_at: &mut impl FnMut(CancellationPoint) -> bool,
) -> Result<ProjectedAuthorizedGraph, RefinementFailureReason> {
    // 1. Single immutable generation vector check (no mixed-generation reads).
    let expected_graph_gen = generation_vector.graph_generation.ok_or_else(|| {
        RefinementFailureReason::MixedGeneration {
            channel: "graph",
            detail: "graph channel supplied without pinned graph_generation in vector".into(),
        }
    })?;
    let actual_graph_gen = input.generation.generation_id().map_err(|err| {
        RefinementFailureReason::GraphChannelRefused {
            detail: format!("graph generation id failed: {err:?}"),
        }
    })?;
    if actual_graph_gen != expected_graph_gen {
        return Err(RefinementFailureReason::MixedGeneration {
            channel: "graph",
            detail: "graph generation id does not match pinned SearchGenerationVector".into(),
        });
    }
    let stamp = input.generation.source();
    if stamp.source_rcr_id != generation_vector.source_rcr_id {
        return Err(RefinementFailureReason::MixedGeneration {
            channel: "graph",
            detail: "graph source_rcr_id differs from Initial generation vector".into(),
        });
    }
    if stamp.source_forge_position_root != generation_vector.source_forge_position_root {
        return Err(RefinementFailureReason::MixedGeneration {
            channel: "graph",
            detail: "graph source_forge_position_root differs from Initial generation vector"
                .into(),
        });
    }

    // 2. Enforce structural scan ceiling before verifying roots or projecting.
    let raw_items = input.nodes.len().saturating_add(input.edges.len());
    if raw_items > HARD_MAX_RAW_GRAPH_ITEMS {
        return Err(RefinementFailureReason::GraphChannelRefused {
            detail: format!(
                "raw graph input exceeds structural scan ceiling ({raw_items} > {HARD_MAX_RAW_GRAPH_ITEMS})"
            ),
        });
    }

    // 3. Check cancellation BEFORE O(V+E) root hashing, then cryptographically
    //    verify supplied nodes and edges against `GraphGenerationBody.vertices_root()`
    //    and `edges_root()` so arbitrary or substituted graph content can never
    //    pass under a valid id.
    if cancelled_at(CancellationPoint::BeforeGraphChannel) {
        return Err(RefinementFailureReason::Cancelled {
            at: CancellationPoint::BeforeGraphChannel,
        });
    }
    let actual_vertices_root = canonical_vertices_root(&input.nodes).map_err(|err| {
        RefinementFailureReason::CodecFailure {
            detail: format!("graph vertices_root encoding failed: {err:?}"),
        }
    })?;
    if actual_vertices_root != *input.generation.vertices_root() {
        return Err(RefinementFailureReason::MixedGeneration {
            channel: "graph",
            detail: "supplied graph vertices do not match generation body vertices_root".into(),
        });
    }
    let actual_edges_root = canonical_edges_root(input.directed, &input.edges).map_err(|err| {
        RefinementFailureReason::CodecFailure {
            detail: format!("graph edges_root encoding failed: {err:?}"),
        }
    })?;
    if actual_edges_root != *input.generation.edges_root() {
        return Err(RefinementFailureReason::MixedGeneration {
            channel: "graph",
            detail: "supplied graph edges do not match generation body edges_root".into(),
        });
    }

    // 4. Authorization BEFORE graph traversal, adjacency build, cache key, or
    //    counts. Account work and memory strictly over **authorized** nodes and
    //    authorized deduplicated edges (`AGENTS.md` §8).
    let mut work_units: u64 = 0;
    let mut projected_memory_bytes: usize = 0;
    let mut authorized_nodes = BTreeSet::new();
    for &node in &input.nodes {
        if cancelled_at(CancellationPoint::BeforeGraphChannel) {
            return Err(RefinementFailureReason::Cancelled {
                at: CancellationPoint::BeforeGraphChannel,
            });
        }
        if !authorizer.authorizes_graph_node(scope, node) {
            continue;
        }
        if authorized_nodes.insert(node) {
            work_units = work_units.saturating_add(1);
            if work_units > budget.max_work_units {
                return Err(RefinementFailureReason::BudgetExceeded {
                    dimension: BudgetDimension::WorkUnits,
                    limit: budget.max_work_units,
                    observed: work_units,
                });
            }
            if authorized_nodes.len() > budget.max_graph_nodes as usize {
                return Err(RefinementFailureReason::BudgetExceeded {
                    dimension: BudgetDimension::GraphNodes,
                    limit: u64::from(budget.max_graph_nodes),
                    observed: authorized_nodes.len() as u64,
                });
            }
            projected_memory_bytes =
                projected_memory_bytes.saturating_add(MEMORY_BYTES_PER_GRAPH_NODE);
            let total_mem = memory_already_used.saturating_add(projected_memory_bytes);
            if total_mem > budget.max_memory_bytes {
                return Err(RefinementFailureReason::BudgetExceeded {
                    dimension: BudgetDimension::MemoryBytes,
                    limit: budget.max_memory_bytes as u64,
                    observed: total_mem as u64,
                });
            }
        }
    }

    // Filter edges strictly to pairs of authorized vertices, canonicalizing
    // undirected endpoints `(min, max)` and deduplicating before enforcing
    // per-node fan-out, edge, work, and memory bounds.
    let mut unique_edges = BTreeSet::new();
    for &edge in &input.edges {
        if cancelled_at(CancellationPoint::BeforeGraphChannel) {
            return Err(RefinementFailureReason::Cancelled {
                at: CancellationPoint::BeforeGraphChannel,
            });
        }
        if !authorized_nodes.contains(&edge.from) || !authorized_nodes.contains(&edge.to) {
            continue;
        }
        let canonical = if input.directed || edge.from <= edge.to {
            edge
        } else {
            GraphEdge::new(edge.to, edge.from, edge.capacity)
        };
        if unique_edges.insert(canonical) {
            work_units = work_units.saturating_add(1);
            if work_units > budget.max_work_units {
                return Err(RefinementFailureReason::BudgetExceeded {
                    dimension: BudgetDimension::WorkUnits,
                    limit: budget.max_work_units,
                    observed: work_units,
                });
            }
            if unique_edges.len() > budget.max_graph_edges as usize {
                return Err(RefinementFailureReason::BudgetExceeded {
                    dimension: BudgetDimension::GraphEdges,
                    limit: u64::from(budget.max_graph_edges),
                    observed: unique_edges.len() as u64,
                });
            }
            projected_memory_bytes =
                projected_memory_bytes.saturating_add(MEMORY_BYTES_PER_GRAPH_EDGE);
            let total_mem = memory_already_used.saturating_add(projected_memory_bytes);
            if total_mem > budget.max_memory_bytes {
                return Err(RefinementFailureReason::BudgetExceeded {
                    dimension: BudgetDimension::MemoryBytes,
                    limit: budget.max_memory_bytes as u64,
                    observed: total_mem as u64,
                });
            }
        }
    }

    let mut out_degree: BTreeMap<GraphNodeId, usize> = BTreeMap::new();
    let mut authorized_edges = Vec::with_capacity(unique_edges.len());
    for edge in unique_edges {
        let degree = out_degree.entry(edge.from).or_insert(0);
        *degree = degree.saturating_add(1);
        if *degree > budget.max_graph_fanout {
            return Err(RefinementFailureReason::BudgetExceeded {
                dimension: BudgetDimension::GraphFanout,
                limit: budget.max_graph_fanout as u64,
                observed: *degree as u64,
            });
        }
        if !input.directed && edge.from != edge.to {
            let reverse_degree = out_degree.entry(edge.to).or_insert(0);
            *reverse_degree = reverse_degree.saturating_add(1);
            if *reverse_degree > budget.max_graph_fanout {
                return Err(RefinementFailureReason::BudgetExceeded {
                    dimension: BudgetDimension::GraphFanout,
                    limit: budget.max_graph_fanout as u64,
                    observed: *reverse_degree as u64,
                });
            }
        }
        authorized_edges.push(edge);
    }
    let ordered_nodes: Vec<GraphNodeId> = authorized_nodes.into_iter().collect();
    let authorized_view_digest =
        canonical_authorized_view_digest(input.directed, &ordered_nodes, &authorized_edges)
            .map_err(|err| RefinementFailureReason::CodecFailure {
                detail: format!("authorized graph view digest failed: {err:?}"),
            })?;

    Ok(ProjectedAuthorizedGraph {
        ordered_nodes,
        authorized_edges,
        authorized_view_digest,
        projection_work_units: work_units,
        projected_memory_bytes,
    })
}

/// Executes deterministic `PersonalizedPageRank` over an already-verified and
/// authorized [`ProjectedAuthorizedGraph`], returning Q16 boosts plus the exact
/// [`GraphDecisionWitness`].
pub(crate) fn execute_projected_graph_refinement(
    budget: &RefinementBudget,
    authorized_candidates: &[InitialCandidate],
    input: &GraphRefinementInput,
    projected: &ProjectedAuthorizedGraph,
) -> Result<GraphChannelOutput, RefinementFailureReason> {
    let authorized_nodes: BTreeSet<GraphNodeId> = projected.ordered_nodes.iter().copied().collect();

    // Build deterministic seed weights strictly from authorized Initial
    // candidates mapped onto authorized graph nodes.
    let mut seed_weights: BTreeMap<GraphNodeId, u64> = BTreeMap::new();
    for candidate in authorized_candidates {
        if let Some(node) = candidate.graph_node
            && authorized_nodes.contains(&node)
        {
            let weight = candidate.initial_score_q16.max(1);
            let entry = seed_weights.entry(node).or_insert(0);
            *entry = entry.saturating_add(weight);
        }
    }
    let seeds: Vec<(GraphNodeId, u64)> = seed_weights.into_iter().collect();

    // Refuse cleanly when no authorized vertices or no authorized candidate
    // seeds map into the pinned graph view — never fabricate synthetic seeds.
    if projected.ordered_nodes.is_empty() {
        return Err(RefinementFailureReason::GraphChannelRefused {
            detail: "no authorized vertices available in pinned graph generation".into(),
        });
    }
    if seeds.is_empty() {
        return Err(RefinementFailureReason::GraphChannelRefused {
            detail: "no authorized initial candidates map to authorized graph vertices".into(),
        });
    }

    // Construct the generation-pinned authorized GraphSnapshot and run PPR.
    let limits = GraphLimits {
        nodes: budget.max_graph_nodes,
        edges: budget.max_graph_edges,
    };
    let snapshot = GraphBuilder::new(input.generation.clone(), limits)
        .build(
            input.directed,
            &projected.ordered_nodes,
            &projected.authorized_edges,
        )
        .map_err(|err| RefinementFailureReason::GraphChannelRefused {
            detail: format!("graph build failed: {err:?}"),
        })?;
    let query = snapshot.query(
        GraphViewPolicy::new([GraphDecision::PersonalizedPageRank]),
        input.resource_receipt_root,
        budget.max_graph_operations,
    );
    let result = snapshot.personalized_page_rank(&query, input.pagerank, &seeds)?;
    let work_units = projected
        .projection_work_units
        .saturating_add(result.witness.observed_operations);
    if work_units > budget.max_work_units {
        return Err(RefinementFailureReason::BudgetExceeded {
            dimension: BudgetDimension::WorkUnits,
            limit: budget.max_work_units,
            observed: work_units,
        });
    }

    // Convert exact fixed-point PPR rank scores into Q16 integer boosts.
    // `boost_q16 = floor(raw_ppr * multiplier * SCORE_SCALE_Q16 / GRAPH_PPR_SCALE)`.
    let multiplier = u128::from(input.weight.multiplier);
    let mut node_scores = BTreeMap::new();
    for (node, raw_ppr) in result.value.ranking.ranks {
        let scaled = u128::from(raw_ppr)
            .checked_mul(multiplier)
            .and_then(|v| v.checked_mul(u128::from(SCORE_SCALE_Q16)))
            .map(|v| v / u128::from(GRAPH_PPR_SCALE))
            .ok_or(RefinementFailureReason::ScoreOverflow)?;
        let boost_q16 =
            u64::try_from(scaled).map_err(|_| RefinementFailureReason::ScoreOverflow)?;
        node_scores.insert(node, (boost_q16, raw_ppr));
    }

    Ok(GraphChannelOutput {
        node_scores,
        witness: result.witness,
        work_units,
        memory_bytes: projected.projected_memory_bytes,
    })
}

/// Validates generation-vector parity and generation roots, projects an
/// authorized-only subgraph within `budget`, executes deterministic
/// `PersonalizedPageRank`, and returns Q16 boosts plus the exact
/// [`GraphDecisionWitness`].
pub fn run_graph_refinement(
    generation_vector: &SearchGenerationVector,
    scope: &TenantAuthorizationScope,
    budget: &RefinementBudget,
    authorized_candidates: &[InitialCandidate],
    input: &GraphRefinementInput,
    authorizer: &dyn CandidateAuthorizer,
) -> Result<GraphChannelOutput, RefinementFailureReason> {
    let projected = project_authorized_graph(
        generation_vector,
        scope,
        budget,
        0,
        input,
        authorizer,
        &mut |_| false,
    )?;
    execute_projected_graph_refinement(budget, authorized_candidates, input, &projected)
}
