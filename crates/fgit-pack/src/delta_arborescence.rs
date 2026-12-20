#![forbid(unsafe_code)]
//! Depth-Bounded Chu-Liu/Edmonds Optimal Delta-Base Selection Arborescence
//! (`frankengit-szl7`, zero-overlap complement to `6tv6` Winnowing & `yjtl`
//! Roaring Reachability).
//!
//! Stock linear sliding-window delta selection only inspects the preceding
//! `delta_window` entries in fixed linear order, frequently missing 15-40%
//! shorter cross-branch or out-of-window bases on multi-branch and agent-fork
//! histories. This module builds a bounded sparse directed candidate similarity
//! graph over deterministic Robust Winnowing sketches, solves the exact minimum
//! spanning arborescence rooted at `ROOT` via recursive Chu-Liu/Edmonds
//! contraction/expansion with total canonical `(weight, tie_key, src, id)`
//! tie-breaks (zero `HashMap` iteration nondeterminism), enforces a hard chain
//! depth ceiling `max_delta_depth <= 50` via minimum-cost pivot promotion, and
//! emits entries in topological base-before-target order so every `OFS_DELTA`
//! base precedes its target in the Git pack v2 stream.
//!
//! # Resource Bounds & Rollback
//!
//! - Workspace scratch (sketches, posting index, winnowed base indexes,
//!   candidate delta programs, and contraction state) is strictly capped at
//!   [`MAX_ARBORESCENCE_WORKSPACE_BYTES`] (`16 MiB`); exceeding the cap returns
//!   [`ArborescenceClusterPlan::FallbackLinear`] cleanly with zero partial
//!   artifacts.
//! - Operators select `--delta-base-mode linear` (default rollback) or
//!   `--delta-base-mode arborescence`.

use core::fmt;
use std::collections::BTreeMap;
use std::error::Error;

use crate::writer::{
    CanonicalPackObject, PackWriteError, build_winnowed_index_for_arborescence,
    compute_winnowed_delta_for_arborescence, winnowed_sketch_hashes,
};
use crate::{Deadline, ObjectId, PackLimits, checkpoint};

/// Hard maximum OFS-delta chain depth permitted under arborescence selection
/// (matching upstream Git's safe read-amplification bound of 50).
pub const MAX_ARBORESCENCE_DELTA_DEPTH: usize = 50;

/// Hard upper bound on arborescence planning scratch memory (`16 MiB`).
/// Clusters exceeding this bound transparently fall back to `linear` mode.
pub const MAX_ARBORESCENCE_WORKSPACE_BYTES: usize = 16 * 1024 * 1024;

/// Default maximum candidate base neighbors (`K`) evaluated per target object.
pub const DEFAULT_ARBORESCENCE_OUT_DEGREE: usize = 8;

/// Number of bottom-`S` distinct 32-bit winnowing fingerprints retained per object
/// sketch (`32 * 4 = 128 B` per object).
pub const ARBORESCENCE_SKETCH_SIZE: usize = 32;

/// Maximum objects posted to one single fingerprint bucket so repetitive
/// boilerplate never triggers quadratic neighbor generation.
const MAX_POSTING_BUCKET_LEN: usize = 64;

/// Maximum nodes admitted into one single Chu-Liu/Edmonds cluster before
/// falling back cleanly to `linear` mode.
const MAX_ARBORESCENCE_CLUSTER_NODES: usize = 4_096;

/// Candidate delta programs at or below this byte length are cached directly
/// during Pass 1; larger candidate programs record only their exact `weight: u64`
/// during Chu-Liu/Edmonds so rejected non-tree deltas never exhaust the 16 MiB
/// workspace cap, and are recomputed on Pass 2 only if selected in the winning
/// spanning forest.
const MAX_CACHED_CANDIDATE_DELTA_BYTES: usize = 4_096;

/// Explicit operator selector for delta-base topology selection (`frankengit-szl7`).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum DeltaBaseMode {
    /// Frozen linear sliding-window base selection (default & instant rollback).
    #[default]
    Linear,
    /// Depth-bounded (`<= 50`) Chu-Liu/Edmonds minimum spanning arborescence
    /// over shift-invariant winnowed candidate similarity graphs.
    Arborescence,
}

impl DeltaBaseMode {
    /// Canonical lowercase CLI/config token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Linear => "linear",
            Self::Arborescence => "arborescence",
        }
    }

    /// Parses `--delta-base-mode`, failing closed on any unknown value.
    pub fn parse(raw: &str) -> Result<Self, ArborescenceRefusal> {
        match raw {
            "linear" => Ok(Self::Linear),
            "arborescence" => Ok(Self::Arborescence),
            other => Err(ArborescenceRefusal::UnknownDeltaBaseMode(other.to_owned())),
        }
    }
}

impl fmt::Display for DeltaBaseMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Configuration bounds for depth-bounded Chu-Liu/Edmonds delta selection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArborescenceConfig {
    /// Maximum candidate incoming bases (`K`) evaluated per target (`1..=32`, default `8`).
    pub out_degree: usize,
    /// Hard maximum delta chain depth (`1..=50`, default `50`).
    pub max_delta_depth: usize,
    /// Hard workspace RAM cap in bytes (`<= 16 MiB`, default `16 MiB`).
    pub max_workspace_bytes: usize,
}

impl Default for ArborescenceConfig {
    fn default() -> Self {
        Self {
            out_degree: DEFAULT_ARBORESCENCE_OUT_DEGREE,
            max_delta_depth: MAX_ARBORESCENCE_DELTA_DEPTH,
            max_workspace_bytes: MAX_ARBORESCENCE_WORKSPACE_BYTES,
        }
    }
}

impl ArborescenceConfig {
    /// Validates configuration ceilings before allocating any scratch state.
    pub const fn validate(self) -> Result<(), ArborescenceRefusal> {
        if self.out_degree == 0 || self.out_degree > 32 {
            return Err(ArborescenceRefusal::InvalidOutDegree {
                offered: self.out_degree,
                maximum: 32,
            });
        }
        if self.max_delta_depth == 0 {
            return Err(ArborescenceRefusal::InvalidDepthLimit {
                offered: self.max_delta_depth,
                maximum: MAX_ARBORESCENCE_DELTA_DEPTH,
            });
        }
        if self.max_delta_depth > MAX_ARBORESCENCE_DELTA_DEPTH {
            return Err(ArborescenceRefusal::DepthLimitExceeded {
                observed: self.max_delta_depth,
                limit: MAX_ARBORESCENCE_DELTA_DEPTH,
            });
        }
        if self.max_workspace_bytes == 0
            || self.max_workspace_bytes > MAX_ARBORESCENCE_WORKSPACE_BYTES
        {
            return Err(ArborescenceRefusal::InvalidWorkspaceBudget {
                offered: self.max_workspace_bytes,
                maximum: MAX_ARBORESCENCE_WORKSPACE_BYTES,
            });
        }
        Ok(())
    }
}

/// Typed fail-closed refusal for arborescence configuration, graph solving,
/// and adversarial delta-chain validation (`frankengit-szl7`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ArborescenceRefusal {
    /// Unknown `--delta-base-mode` flag value.
    UnknownDeltaBaseMode(String),
    /// Configured `out_degree` was zero or above the hard ceiling.
    InvalidOutDegree { offered: usize, maximum: usize },
    /// Configured `max_delta_depth` was zero.
    InvalidDepthLimit { offered: usize, maximum: usize },
    /// Delta chain depth or requested depth limit exceeded `max_delta_depth` (`<= 50`).
    DepthLimitExceeded { observed: usize, limit: usize },
    /// Configured `max_workspace_bytes` was zero or exceeded `16 MiB`.
    InvalidWorkspaceBudget { offered: usize, maximum: usize },
    /// Root index was outside `0..num_nodes`.
    InvalidRootNode { root: usize, num_nodes: usize },
    /// Directed graph edge referenced an out-of-range vertex.
    VertexOutOfRange { vertex: usize, num_nodes: usize },
    /// Directed self-loop `(u -> u)` is forbidden.
    SelfLoopNotAllowed { vertex: usize },
    /// Two directed edges shared the same stable `id`.
    DuplicateEdgeId { id: usize },
    /// A non-root node had no valid path from `root`.
    UnreachableNode { node: usize },
    /// A proposed delta-base parent graph contained a directed cycle.
    CycleDetected { node: usize },
    /// A candidate delta byte length was zero, exceeded/equaled target length,
    /// or disagreed with the serialized delta program length.
    CorruptedCandidateLength {
        node: usize,
        delta_len: usize,
        target_len: usize,
    },
    /// Cooperative deadline cancellation interrupted solving.
    Cancelled,
}

impl fmt::Display for ArborescenceRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownDeltaBaseMode(v) => write!(
                f,
                "invalid --delta-base-mode {v:?}: expected \"linear\" or \"arborescence\""
            ),
            Self::InvalidOutDegree { offered, maximum } => {
                write!(f, "arborescence out_degree {offered} outside 1..={maximum}")
            }
            Self::InvalidDepthLimit { offered, maximum } => write!(
                f,
                "arborescence max_delta_depth {offered} outside 1..={maximum}"
            ),
            Self::DepthLimitExceeded { observed, limit } => {
                write!(f, "delta chain depth {observed} exceeds limit {limit}")
            }
            Self::InvalidWorkspaceBudget { offered, maximum } => write!(
                f,
                "arborescence workspace budget {offered} outside 1..={maximum}"
            ),
            Self::InvalidRootNode { root, num_nodes } => {
                write!(f, "root node {root} outside 0..{num_nodes}")
            }
            Self::VertexOutOfRange { vertex, num_nodes } => {
                write!(f, "vertex {vertex} outside 0..{num_nodes}")
            }
            Self::SelfLoopNotAllowed { vertex } => {
                write!(f, "self-loop at vertex {vertex} is forbidden")
            }
            Self::DuplicateEdgeId { id } => write!(f, "duplicate directed edge id {id}"),
            Self::UnreachableNode { node } => {
                write!(f, "node {node} is unreachable from arborescence root")
            }
            Self::CycleDetected { node } => {
                write!(
                    f,
                    "directed delta-base cycle detected involving node {node}"
                )
            }
            Self::CorruptedCandidateLength {
                node,
                delta_len,
                target_len,
            } => write!(
                f,
                "corrupted delta candidate length {delta_len} for node {node} (target_len={target_len})"
            ),
            Self::Cancelled => f.write_str("delta arborescence computation cancelled"),
        }
    }
}

impl Error for ArborescenceRefusal {}

/// Why a cluster gracefully fell back to `linear` delta selection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArborescenceFallbackReason {
    /// Estimated or observed scratch memory exceeded `max_workspace_bytes` (`<= 16 MiB`).
    MemoryBudgetExceeded,
    /// Cluster exceeded `MAX_ARBORESCENCE_CLUSTER_NODES` (`4,096`).
    ClusterNodeLimitExceeded,
}

/// One weighted directed edge in the Chu-Liu/Edmonds minimum spanning
/// arborescence solver.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DirectedGraphEdge {
    /// Stable caller-assigned edge identifier (returned in [`ArborescenceSolution`]).
    pub id: usize,
    /// Source (base) vertex index (`0..num_nodes`).
    pub src: usize,
    /// Destination (target) vertex index (`0..num_nodes`, `dst != src`).
    pub dst: usize,
    /// Exact integer byte cost (OFS/REF delta length, or full object length for root edges).
    pub weight: u64,
    /// Canonical tie-break digest (e.g. 32-byte zero-padded native Git OID) ensuring
    /// platform-independent deterministic selection without `HashMap` ordering.
    pub tie_key: [u8; 32],
}

/// Exact output of [`chu_liu_edmonds_arborescence`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArborescenceSolution {
    /// Exact minimum total weight across all `num_nodes - 1` chosen edges.
    pub total_weight: u64,
    /// For each vertex `v in 0..num_nodes`: `None` for `root`, `Some(edge)` for `v != root`.
    pub incoming: Vec<Option<DirectedGraphEdge>>,
}

/// Solves the exact minimum spanning arborescence rooted at `root` on a
/// directed weighted graph `(0..num_nodes, edges)` via deterministic recursive
/// Chu-Liu (1965) / Edmonds (1967) contraction and expansion.
///
/// Guarantees:
/// - Exact minimum total weight matching exhaustive brute-force enumeration;
/// - Zero directed cycles; every `v != root` has a unique directed path from `root`;
/// - Total canonical tie-breaking by `(weight, tie_key, src, id)` (zero `HashMap`).
pub fn chu_liu_edmonds_arborescence(
    num_nodes: usize,
    root: usize,
    edges: &[DirectedGraphEdge],
    deadline: &mut impl Deadline,
) -> Result<ArborescenceSolution, ArborescenceRefusal> {
    if num_nodes == 0 || root >= num_nodes {
        return Err(ArborescenceRefusal::InvalidRootNode { root, num_nodes });
    }
    if num_nodes == 1 {
        return Ok(ArborescenceSolution {
            total_weight: 0,
            incoming: vec![None],
        });
    }

    let mut seen_ids = std::collections::BTreeSet::new();
    let mut filtered = Vec::with_capacity(edges.len());
    for (idx, &edge) in edges.iter().enumerate() {
        if idx % 256 == 0 && !deadline.checkpoint() {
            return Err(ArborescenceRefusal::Cancelled);
        }
        if edge.src >= num_nodes {
            return Err(ArborescenceRefusal::VertexOutOfRange {
                vertex: edge.src,
                num_nodes,
            });
        }
        if edge.dst >= num_nodes {
            return Err(ArborescenceRefusal::VertexOutOfRange {
                vertex: edge.dst,
                num_nodes,
            });
        }
        if edge.src == edge.dst {
            return Err(ArborescenceRefusal::SelfLoopNotAllowed { vertex: edge.src });
        }
        if !seen_ids.insert(edge.id) {
            return Err(ArborescenceRefusal::DuplicateEdgeId { id: edge.id });
        }
        if edge.dst != root {
            filtered.push(InternalEdge {
                orig_idx: idx,
                src: edge.src,
                dst: edge.dst,
                weight: edge.weight,
                tie_key: edge.tie_key,
                edge_id: edge.id,
            });
        }
    }

    let chosen_indices = solve_edmonds_recursive(num_nodes, root, &filtered, deadline)?;
    let mut incoming: Vec<Option<DirectedGraphEdge>> = vec![None; num_nodes];
    let mut total_weight = 0_u64;
    for orig_idx in chosen_indices {
        let e = edges[orig_idx];
        incoming[e.dst] = Some(e);
        total_weight = total_weight.saturating_add(e.weight);
    }
    for (v, slot) in incoming.iter().enumerate() {
        if v != root && slot.is_none() {
            return Err(ArborescenceRefusal::UnreachableNode { node: v });
        }
    }
    Ok(ArborescenceSolution {
        total_weight,
        incoming,
    })
}

#[derive(Clone, Copy, Debug)]
struct InternalEdge {
    /// Index into the parent level's edge slice (at top level, index into `edges`).
    orig_idx: usize,
    src: usize,
    dst: usize,
    weight: u64,
    tie_key: [u8; 32],
    edge_id: usize,
}

impl InternalEdge {
    fn sort_key(self) -> (u64, [u8; 32], usize, usize) {
        (self.weight, self.tie_key, self.src, self.edge_id)
    }
}

fn solve_edmonds_recursive(
    num_nodes: usize,
    root: usize,
    edges: &[InternalEdge],
    deadline: &mut impl Deadline,
) -> Result<Vec<usize>, ArborescenceRefusal> {
    if !deadline.checkpoint() {
        return Err(ArborescenceRefusal::Cancelled);
    }

    // 1. Pick the minimum incoming edge for every node `v != root`.
    let mut best_in: Vec<Option<usize>> = vec![None; num_nodes];
    for (edge_pos, &edge) in edges.iter().enumerate() {
        if edge.dst == root {
            continue;
        }
        let replace = match best_in[edge.dst] {
            None => true,
            Some(prev_pos) => edge.sort_key() < edges[prev_pos].sort_key(),
        };
        if replace {
            best_in[edge.dst] = Some(edge_pos);
        }
    }

    for v in 0..num_nodes {
        if v != root && best_in[v].is_none() {
            return Err(ArborescenceRefusal::UnreachableNode { node: v });
        }
    }

    // 2. Detect directed cycles in the chosen parent pointers.
    let mut cycle_id: Vec<Option<usize>> = vec![None; num_nodes];
    let mut visit_stamp: Vec<usize> = vec![0; num_nodes];
    let mut current_stamp = 0_usize;
    let mut num_cycles = 0_usize;

    for start in 0..num_nodes {
        if start == root || visit_stamp[start] != 0 {
            continue;
        }
        current_stamp += 1;
        let mut cursor = start;
        while cursor != root && visit_stamp[cursor] == 0 {
            visit_stamp[cursor] = current_stamp;
            let e_pos = best_in[cursor].expect("checked reachable");
            cursor = edges[e_pos].src;
        }
        if cursor != root && visit_stamp[cursor] == current_stamp {
            // Found a directed cycle containing `cursor`!
            let cid = num_cycles;
            num_cycles += 1;
            let mut member = cursor;
            loop {
                cycle_id[member] = Some(cid);
                let e_pos = best_in[member].expect("checked reachable");
                member = edges[e_pos].src;
                if member == cursor {
                    break;
                }
            }
        }
    }

    // 3. Base case: acyclic -> exact minimum spanning arborescence!
    if num_cycles == 0 {
        let mut out = Vec::with_capacity(num_nodes.saturating_sub(1));
        for v in 0..num_nodes {
            if v != root {
                let e_pos = best_in[v].expect("checked reachable");
                out.push(edges[e_pos].orig_idx);
            }
        }
        return Ok(out);
    }

    // 4. Contract each cycle into one supernode and re-weight incoming cycle edges.
    let mut contracted_id = vec![0_usize; num_nodes];
    let mut next_node = num_cycles;
    for v in 0..num_nodes {
        contracted_id[v] = match cycle_id[v] {
            Some(cid) => cid,
            None => {
                let assigned = next_node;
                next_node += 1;
                assigned
            }
        };
    }
    let contracted_nodes = next_node;
    let contracted_root = contracted_id[root];

    let mut contracted_edges: Vec<InternalEdge> = Vec::with_capacity(edges.len());
    for (edge_pos, &edge) in edges.iter().enumerate() {
        let u_new = contracted_id[edge.src];
        let v_new = contracted_id[edge.dst];
        if u_new == v_new || v_new == contracted_root {
            continue;
        }
        let reduced_weight = if cycle_id[edge.dst].is_some() {
            let min_pos = best_in[edge.dst].expect("cycle member has best_in");
            edge.weight
                .checked_sub(edges[min_pos].weight)
                .expect("best_in[dst] is minimum incoming edge")
        } else {
            edge.weight
        };
        contracted_edges.push(InternalEdge {
            orig_idx: edge_pos,
            src: u_new,
            dst: v_new,
            weight: reduced_weight,
            tie_key: edge.tie_key,
            edge_id: edge.edge_id,
        });
    }

    // 5. Recursively solve the contracted graph.
    let chosen_contracted = solve_edmonds_recursive(
        contracted_nodes,
        contracted_root,
        &contracted_edges,
        deadline,
    )?;

    // 6. Expand cycles: each supernode `cid` receives exactly one entering edge
    //    targeting a specific cycle vertex `v_enter`; replace `best_in[v_enter]`
    //    with that entering edge and retain all other cycle edges.
    let mut replaced_vertex_in_cycle: Vec<Option<usize>> = vec![None; num_cycles];
    let mut expanded_positions = Vec::with_capacity(num_nodes.saturating_sub(1));

    for edge_pos in chosen_contracted {
        let e = edges[edge_pos];
        if let Some(cid) = cycle_id[e.dst] {
            replaced_vertex_in_cycle[cid] = Some(e.dst);
        }
        expanded_positions.push(edge_pos);
    }

    for v in 0..num_nodes {
        if let Some(cid) = cycle_id[v]
            && replaced_vertex_in_cycle[cid] != Some(v)
        {
            expanded_positions.push(best_in[v].expect("cycle member has best_in"));
        }
    }

    Ok(expanded_positions
        .into_iter()
        .map(|pos| edges[pos].orig_idx)
        .collect())
}

/// Result of post-contraction bounded depth-splitting (`enforce_max_delta_depth`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DepthBoundedArborescence {
    /// For each object `v in 0..num_objects`: `None` if promoted/rooted directly
    /// at `ROOT` (emitted as full base, depth `0`), or `Some(parent_obj_idx)`
    /// (emitted as `OFS_DELTA` against `parent_obj_idx`).
    pub parents: Vec<Option<usize>>,
    /// Exact delta chain depth of each object (`0` for base objects, `<= max_delta_depth`).
    pub depths: Vec<usize>,
    /// Maximum observed delta depth across all objects (`<= max_delta_depth <= 50`).
    pub max_depth_observed: usize,
    /// Number of interior chain nodes promoted to `ROOT` to satisfy `max_delta_depth`.
    pub nodes_promoted: usize,
    /// Total byte weight after depth splitting.
    pub total_weight: u64,
}

/// Enforces `depth(v) <= max_delta_depth <= 50` on a rooted arborescence over
/// `num_objects` (`0..num_objects`, virtual `ROOT = num_objects`) by repeatedly
/// finding the shallowest violating node at depth `max_delta_depth + 1` and
/// promoting the minimum-cost pivot node on its ancestor path to `ROOT` (`depth = 0`).
///
/// Also validates zero cycles and fails closed on invalid depth limits.
pub fn enforce_max_delta_depth(
    num_objects: usize,
    solution: &ArborescenceSolution,
    root_weights: &[u64],
    tie_keys: &[[u8; 32]],
    max_delta_depth: usize,
    deadline: &mut impl Deadline,
) -> Result<DepthBoundedArborescence, ArborescenceRefusal> {
    if max_delta_depth == 0 {
        return Err(ArborescenceRefusal::InvalidDepthLimit {
            offered: max_delta_depth,
            maximum: MAX_ARBORESCENCE_DELTA_DEPTH,
        });
    }
    if max_delta_depth > MAX_ARBORESCENCE_DELTA_DEPTH {
        return Err(ArborescenceRefusal::DepthLimitExceeded {
            observed: max_delta_depth,
            limit: MAX_ARBORESCENCE_DELTA_DEPTH,
        });
    }
    let root = num_objects;
    if solution.incoming.len() != num_objects + 1
        || root_weights.len() != num_objects
        || tie_keys.len() != num_objects
    {
        return Err(ArborescenceRefusal::InvalidRootNode {
            root,
            num_nodes: solution.incoming.len(),
        });
    }

    let mut parents: Vec<Option<usize>> = Vec::with_capacity(num_objects);
    let mut edge_weights: Vec<u64> = Vec::with_capacity(num_objects);
    for v in 0..num_objects {
        let Some(edge) = solution.incoming[v] else {
            return Err(ArborescenceRefusal::UnreachableNode { node: v });
        };
        if edge.src == root {
            parents.push(None);
        } else {
            parents.push(Some(edge.src));
        }
        edge_weights.push(edge.weight);
    }

    let mut nodes_promoted = 0_usize;
    loop {
        if !deadline.checkpoint() {
            return Err(ArborescenceRefusal::Cancelled);
        }
        let depths = compute_depths_checked(&parents)?;
        // Find canonical node at exact depth `max_delta_depth + 1` (if any).
        let mut target: Option<usize> = None;
        for v in 0..num_objects {
            if depths[v] == max_delta_depth + 1 {
                let replace = match target {
                    None => true,
                    Some(prev) => (tie_keys[v], v) < (tie_keys[prev], prev),
                };
                if replace {
                    target = Some(v);
                }
            }
        }
        let Some(violating) = target else {
            let max_depth_observed = depths.iter().copied().max().unwrap_or(0);
            let total_weight = edge_weights
                .iter()
                .copied()
                .fold(0_u64, u64::saturating_add);
            return Ok(DepthBoundedArborescence {
                parents,
                depths,
                max_depth_observed,
                nodes_promoted,
                total_weight,
            });
        };

        // Walk up ancestors from `violating` (depth = max_delta_depth + 1) down to depth 1.
        // Promoting ANY node on this path breaks the violation; pick the node minimizing
        // `(promotion_penalty, reverse_depth, tie_key, node_idx)`.
        let mut best_pivot = violating;
        let mut best_key = (
            root_weights[violating].saturating_sub(edge_weights[violating]),
            usize::MAX - depths[violating],
            tie_keys[violating],
            violating,
        );
        let mut cursor = violating;
        while let Some(p) = parents[cursor] {
            if depths[p] == 0 {
                break; // Depth 0 is already a root base; promoting it is a no-op.
            }
            let penalty = root_weights[p].saturating_sub(edge_weights[p]);
            let key = (penalty, usize::MAX - depths[p], tie_keys[p], p);
            if key < best_key {
                best_key = key;
                best_pivot = p;
            }
            cursor = p;
        }

        // Promote `best_pivot` directly to ROOT (depth 0, full object cost).
        parents[best_pivot] = None;
        edge_weights[best_pivot] = root_weights[best_pivot];
        nodes_promoted += 1;
    }
}

/// Fail-closed validator checking an explicit delta-base parent forest and
/// candidate lengths against cycle freedom, `depth <= max_delta_depth <= 50`,
/// and strict `0 < delta_len < target_len` soundness (`frankengit-szl7`).
pub fn validate_arborescence_plan(
    parents: &[Option<usize>],
    delta_lens: &[Option<usize>],
    target_lens: &[usize],
    max_delta_depth: usize,
) -> Result<Vec<usize>, ArborescenceRefusal> {
    if max_delta_depth == 0 {
        return Err(ArborescenceRefusal::InvalidDepthLimit {
            offered: max_delta_depth,
            maximum: MAX_ARBORESCENCE_DELTA_DEPTH,
        });
    }
    if max_delta_depth > MAX_ARBORESCENCE_DELTA_DEPTH {
        return Err(ArborescenceRefusal::DepthLimitExceeded {
            observed: max_delta_depth,
            limit: MAX_ARBORESCENCE_DELTA_DEPTH,
        });
    }
    if parents.len() != delta_lens.len() || parents.len() != target_lens.len() {
        return Err(ArborescenceRefusal::CorruptedCandidateLength {
            node: 0,
            delta_len: delta_lens.len(),
            target_len: target_lens.len(),
        });
    }
    for (v, &parent_opt) in parents.iter().enumerate() {
        if let Some(p) = parent_opt {
            if p >= parents.len() {
                return Err(ArborescenceRefusal::VertexOutOfRange {
                    vertex: p,
                    num_nodes: parents.len(),
                });
            }
            if p == v {
                return Err(ArborescenceRefusal::SelfLoopNotAllowed { vertex: v });
            }
            let Some(dlen) = delta_lens[v] else {
                return Err(ArborescenceRefusal::CorruptedCandidateLength {
                    node: v,
                    delta_len: 0,
                    target_len: target_lens[v],
                });
            };
            if dlen == 0 || dlen >= target_lens[v] {
                return Err(ArborescenceRefusal::CorruptedCandidateLength {
                    node: v,
                    delta_len: dlen,
                    target_len: target_lens[v],
                });
            }
        }
    }
    let depths = compute_depths_checked(parents)?;
    for &d in &depths {
        if d > max_delta_depth {
            return Err(ArborescenceRefusal::DepthLimitExceeded {
                observed: d,
                limit: max_delta_depth,
            });
        }
    }
    Ok(depths)
}

fn compute_depths_checked(parents: &[Option<usize>]) -> Result<Vec<usize>, ArborescenceRefusal> {
    let n = parents.len();
    let mut depths: Vec<Option<usize>> = vec![None; n];
    let mut state: Vec<u8> = vec![0; n]; // 0 = unvisited, 1 = visiting, 2 = done

    for start in 0..n {
        if state[start] == 2 {
            continue;
        }
        let mut stack = Vec::new();
        let mut cursor = start;
        while state[cursor] == 0 {
            state[cursor] = 1;
            stack.push(cursor);
            match parents[cursor] {
                None => break,
                Some(p) => {
                    if p >= n {
                        return Err(ArborescenceRefusal::VertexOutOfRange {
                            vertex: p,
                            num_nodes: n,
                        });
                    }
                    if state[p] == 1 {
                        return Err(ArborescenceRefusal::CycleDetected { node: p });
                    }
                    if state[p] == 2 {
                        break;
                    }
                    cursor = p;
                }
            }
        }
        while let Some(node) = stack.pop() {
            let d = match parents[node] {
                None => 0,
                Some(p) => depths[p]
                    .ok_or(ArborescenceRefusal::CycleDetected { node: p })?
                    .saturating_add(1),
            };
            depths[node] = Some(d);
            state[node] = 2;
        }
    }

    Ok(depths.into_iter().map(|d| d.unwrap_or(0)).collect())
}

/// One planned delta entry in topological base-before-target emission order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArborescenceEmissionItem {
    /// Original index inside the input object slice.
    pub object_index: usize,
    /// If `Some`, emit as `OFS_DELTA` referencing `parent_emission_pos` (guaranteed
    /// strictly `< current emission position`), with exact delta depth and bytes.
    pub delta: Option<ArborescenceEmissionDelta>,
}

/// Verified delta instruction payload for one [`ArborescenceEmissionItem`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArborescenceEmissionDelta {
    /// Emission-order index of the in-pack base object (strictly preceding this item).
    pub base_emission_index: usize,
    /// Delta chain depth (`1..=max_delta_depth <= 50`).
    pub depth: usize,
    /// Exact Git OFS-delta program bytes (`0 < program.len() < target.body.len()`).
    pub program: Vec<u8>,
}

/// Telemetry emitted when planning one same-type object cluster via Chu-Liu/Edmonds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArborescenceClusterStats {
    /// Objects in this same-type cluster.
    pub object_count: usize,
    /// Candidate directed edges evaluated.
    pub candidate_edges_evaluated: usize,
    /// Workspace memory used in bytes (`<= max_workspace_bytes`).
    pub workspace_bytes: usize,
    /// Maximum delta chain depth emitted (`<= 50`).
    pub max_depth_observed: usize,
    /// Number of interior nodes promoted to satisfy `max_delta_depth` or fanout.
    pub nodes_promoted: usize,
    /// Total emitted delta entries in this cluster.
    pub delta_entries: usize,
    /// Total byte weight of the depth-bounded spanning forest.
    pub total_forest_bytes: u64,
}

/// Outcome of [`plan_cluster_delta_arborescence`].
#[derive(Clone, Debug)]
pub enum ArborescenceClusterPlan {
    /// Depth-bounded Chu-Liu/Edmonds plan in topological base-before-target order.
    Arborescence {
        items: Vec<ArborescenceEmissionItem>,
        stats: ArborescenceClusterStats,
    },
    /// Resource cap exceeded; caller should seamlessly fall back to `linear` mode.
    FallbackLinear {
        reason: ArborescenceFallbackReason,
        workspace_bytes: usize,
    },
}

/// Plans optimal depth-bounded (`<= 50`) delta bases for one same-type object
/// cluster using Robust Winnowing candidate sketches (`K = out_degree`) and
/// exact Chu-Liu/Edmonds minimum spanning arborescence, enforcing a hard
/// `<= 16 MiB` workspace RAM cap with clean `FallbackLinear` degradation.
pub fn plan_cluster_delta_arborescence(
    objects: &[CanonicalPackObject],
    config: ArborescenceConfig,
    limits: &PackLimits,
    deadline: &mut impl Deadline,
) -> Result<ArborescenceClusterPlan, PackWriteError> {
    if let Err(err) = config.validate() {
        return Err(match err {
            ArborescenceRefusal::DepthLimitExceeded { observed, limit } => {
                crate::PackError::DeltaDepthLimit {
                    depth: observed,
                    limit,
                }
                .into()
            }
            _ => PackWriteError::Pack(crate::PackError::DeltaDepthLimit {
                depth: config.max_delta_depth,
                limit: MAX_ARBORESCENCE_DELTA_DEPTH,
            }),
        });
    }
    let n = objects.len();
    if n == 0 {
        return Ok(ArborescenceClusterPlan::Arborescence {
            items: Vec::new(),
            stats: ArborescenceClusterStats {
                object_count: 0,
                candidate_edges_evaluated: 0,
                workspace_bytes: 0,
                max_depth_observed: 0,
                nodes_promoted: 0,
                delta_entries: 0,
                total_forest_bytes: 0,
            },
        });
    }
    if n > MAX_ARBORESCENCE_CLUSTER_NODES {
        return Ok(ArborescenceClusterPlan::FallbackLinear {
            reason: ArborescenceFallbackReason::ClusterNodeLimitExceeded,
            workspace_bytes: n.saturating_mul(std::mem::size_of::<usize>() * 16),
        });
    }

    let max_depth = config
        .max_delta_depth
        .min(limits.max_delta_depth)
        .min(MAX_ARBORESCENCE_DELTA_DEPTH);
    let max_fanout = limits.max_delta_fanout.max(1);
    let budget = config.max_workspace_bytes;
    let mut workspace_bytes = n.saturating_mul(256); // base node tables & sketches
    if workspace_bytes > budget {
        return Ok(ArborescenceClusterPlan::FallbackLinear {
            reason: ArborescenceFallbackReason::MemoryBudgetExceeded,
            workspace_bytes,
        });
    }

    // Step 1: Build compact bottom-S Robust Winnowing sketches & inverted postings.
    let mut sketches: Vec<Vec<u32>> = Vec::with_capacity(n);
    let mut postings: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
    let mut tie_keys: Vec<[u8; 32]> = Vec::with_capacity(n);
    let mut root_weights: Vec<u64> = Vec::with_capacity(n);

    for (idx, obj) in objects.iter().enumerate() {
        checkpoint(deadline)?;
        tie_keys.push(oid_tie_key(obj.id()));
        root_weights.push(obj.body().len() as u64);
        let sketch = winnowed_sketch_hashes(obj.body(), ARBORESCENCE_SKETCH_SIZE, deadline)?;
        workspace_bytes = workspace_bytes.saturating_add(sketch.len().saturating_mul(4));
        if workspace_bytes > budget {
            return Ok(ArborescenceClusterPlan::FallbackLinear {
                reason: ArborescenceFallbackReason::MemoryBudgetExceeded,
                workspace_bytes,
            });
        }
        for &fp in &sketch {
            let bucket = postings.entry(fp).or_default();
            if bucket.len() < MAX_POSTING_BUCKET_LEN {
                bucket.push(idx);
                workspace_bytes = workspace_bytes.saturating_add(std::mem::size_of::<usize>());
            }
        }
        if workspace_bytes > budget {
            return Ok(ArborescenceClusterPlan::FallbackLinear {
                reason: ArborescenceFallbackReason::MemoryBudgetExceeded,
                workspace_bytes,
            });
        }
        sketches.push(sketch);
    }

    // Sort indices by `(body_len, tie_key, idx)` so even tiny objects with few/zero
    // 16-byte anchors get deterministic nearest-size neighbors.
    let mut size_order: Vec<usize> = (0..n).collect();
    size_order.sort_unstable_by(|&a, &b| {
        (objects[a].body().len(), tie_keys[a], a).cmp(&(objects[b].body().len(), tie_keys[b], b))
    });
    let mut size_rank = vec![0_usize; n];
    for (rank, &idx) in size_order.iter().enumerate() {
        size_rank[idx] = rank;
    }

    // Step 2: Select up to `K = config.out_degree` candidate bases per target `v`.
    let mut candidate_bases_by_target: Vec<Vec<usize>> = Vec::with_capacity(n);
    let mut needed_base_indexes: Vec<bool> = vec![false; n];
    for v in 0..n {
        checkpoint(deadline)?;
        let mut overlap: BTreeMap<usize, u16> = BTreeMap::new();
        for &fp in &sketches[v] {
            if let Some(bucket) = postings.get(&fp) {
                for &u in bucket {
                    if u != v {
                        *overlap.entry(u).or_insert(0) += 1;
                    }
                }
            }
        }
        // Always offer up to 2 immediate size neighbors so tiny/short objects also
        // discover cross-branch bases cleanly.
        let r = size_rank[v];
        if r > 0 {
            overlap.entry(size_order[r - 1]).or_insert(0);
        }
        if r + 1 < n {
            overlap.entry(size_order[r + 1]).or_insert(0);
        }

        let v_len = objects[v].body().len();
        let mut ranked: Vec<(usize, u16, usize)> = overlap
            .into_iter()
            .map(|(u, hits)| (u, hits, objects[u].body().len().abs_diff(v_len)))
            .collect();
        ranked.sort_unstable_by(|&(ua, ha, da), &(ub, hb, db)| {
            hb.cmp(&ha)
                .then_with(|| da.cmp(&db))
                .then_with(|| tie_keys[ua].cmp(&tie_keys[ub]))
                .then_with(|| ua.cmp(&ub))
        });
        ranked.truncate(config.out_degree);
        let bases: Vec<usize> = ranked.into_iter().map(|(u, _, _)| u).collect();
        for &u in &bases {
            needed_base_indexes[u] = true;
        }
        candidate_bases_by_target.push(bases);
    }

    // Drop postings & sketches before building winnowed base indexes to minimize peak RSS!
    drop(postings);
    drop(sketches);

    // Step 3: Build bounded winnowed delta indexes for candidate bases within budget
    // and evaluate exact directed delta edges `(u -> v)`.
    let root = n;
    let mut edges: Vec<DirectedGraphEdge> = Vec::with_capacity(n * (config.out_degree + 1));
    let mut delta_lengths: BTreeMap<(usize, usize), usize> = BTreeMap::new();
    let mut delta_programs: BTreeMap<(usize, usize), Vec<u8>> = BTreeMap::new();
    let mut next_edge_id = 0_usize;

    for v in 0..n {
        edges.push(DirectedGraphEdge {
            id: next_edge_id,
            src: root,
            dst: v,
            weight: root_weights[v],
            tie_key: tie_keys[v],
        });
        next_edge_id += 1;
    }

    // Group candidate target evaluations BY BASE `u` so we build and drop each
    // base's `WinnowIndex` one at a time -> peak index RAM is ONLY O(single base)!
    let mut targets_by_base: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (v, bases) in candidate_bases_by_target.iter().enumerate() {
        for &u in bases {
            targets_by_base[u].push(v);
        }
    }

    let mut candidate_edges_evaluated = 0_usize;
    let mut base_workspace = n.saturating_mul(160); // node arrays + root edges
    let mut cached_program_bytes = 0_usize;
    let mut peak_workspace = workspace_bytes.max(base_workspace);
    let cache_budget = budget / 2;

    for (u, targets) in targets_by_base.iter().enumerate() {
        if targets.is_empty() {
            continue;
        }
        checkpoint(deadline)?;
        let base_body = objects[u].body();
        let winnow_idx = build_winnowed_index_for_arborescence(base_body, limits, deadline)?;
        let idx_bytes = winnow_idx
            .as_ref()
            .map_or(0, crate::writer::winnowed_index_memory_bytes);
        if base_workspace.saturating_add(idx_bytes) > budget {
            return Ok(ArborescenceClusterPlan::FallbackLinear {
                reason: ArborescenceFallbackReason::MemoryBudgetExceeded,
                workspace_bytes: base_workspace.saturating_add(idx_bytes),
            });
        }
        peak_workspace = peak_workspace.max(base_workspace.saturating_add(idx_bytes));

        for &v in targets {
            checkpoint(deadline)?;
            candidate_edges_evaluated += 1;
            let target_body = objects[v].body();
            if target_body.is_empty() {
                continue;
            }
            let bound = target_body.len();
            let program = compute_winnowed_delta_for_arborescence(
                base_body,
                target_body,
                winnow_idx.as_ref(),
                bound,
                deadline,
            )?;
            if let Some(prog) = program
                && !prog.is_empty()
                && prog.len() < target_body.len()
            {
                let edge_meta_mem = std::mem::size_of::<DirectedGraphEdge>()
                    .saturating_mul(2)
                    .saturating_add(32);
                base_workspace = base_workspace.saturating_add(edge_meta_mem);
                peak_workspace = peak_workspace.max(base_workspace.saturating_add(idx_bytes));
                if base_workspace > budget {
                    return Ok(ArborescenceClusterPlan::FallbackLinear {
                        reason: ArborescenceFallbackReason::MemoryBudgetExceeded,
                        workspace_bytes: base_workspace,
                    });
                }
                edges.push(DirectedGraphEdge {
                    id: next_edge_id,
                    src: u,
                    dst: v,
                    weight: prog.len() as u64,
                    tie_key: tie_keys[u],
                });
                next_edge_id += 1;
                delta_lengths.insert((u, v), prog.len());
                // Cache compact candidate deltas directly; drop bulky non-tree candidates
                // and rematerialize them on Pass 2 only if Chu-Liu/Edmonds selects them!
                if prog.len() <= MAX_CACHED_CANDIDATE_DELTA_BYTES
                    && cached_program_bytes.saturating_add(prog.len()) <= cache_budget
                    && base_workspace.saturating_add(prog.len()) <= budget
                {
                    cached_program_bytes = cached_program_bytes.saturating_add(prog.len());
                    base_workspace = base_workspace.saturating_add(prog.len());
                    peak_workspace = peak_workspace.max(base_workspace.saturating_add(idx_bytes));
                    delta_programs.insert((u, v), prog);
                }
            }
        }
    }

    // Step 4: Exact Chu-Liu/Edmonds minimum spanning arborescence!
    let solution =
        chu_liu_edmonds_arborescence(n + 1, root, &edges, deadline).map_err(|err| match err {
            ArborescenceRefusal::Cancelled => {
                PackWriteError::Pack(crate::PackError::DeadlineExceeded)
            }
            _ => PackWriteError::Pack(crate::PackError::DeltaDepthLimit {
                depth: max_depth,
                limit: MAX_ARBORESCENCE_DELTA_DEPTH,
            }),
        })?;
    drop(edges);

    // Step 5: Enforce `max_delta_depth <= 50` via minimum-cost pivot promotion!
    let mut bounded =
        enforce_max_delta_depth(n, &solution, &root_weights, &tie_keys, max_depth, deadline)
            .map_err(|err| match err {
                ArborescenceRefusal::Cancelled => {
                    PackWriteError::Pack(crate::PackError::DeadlineExceeded)
                }
                ArborescenceRefusal::DepthLimitExceeded { observed, limit } => {
                    PackWriteError::Pack(crate::PackError::DeltaDepthLimit {
                        depth: observed,
                        limit,
                    })
                }
                _ => PackWriteError::Pack(crate::PackError::DeltaDepthLimit {
                    depth: max_depth,
                    limit: MAX_ARBORESCENCE_DELTA_DEPTH,
                }),
            })?;

    // Step 6: Enforce `max_delta_fanout` cleanly (promoting excess lowest-penalty children).
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (v, &p_opt) in bounded.parents.iter().enumerate() {
        if let Some(p) = p_opt {
            children[p].push(v);
        }
    }
    let mut fanout_promoted = false;
    for (p, kids) in children.iter_mut().enumerate() {
        if kids.len() > max_fanout {
            kids.sort_unstable_by(|&a, &b| {
                let da = delta_lengths
                    .get(&(p, a))
                    .map_or(root_weights[a], |&len| len as u64);
                let db = delta_lengths
                    .get(&(p, b))
                    .map_or(root_weights[b], |&len| len as u64);
                let pen_a = root_weights[a].saturating_sub(da);
                let pen_b = root_weights[b].saturating_sub(db);
                // Keep highest-savings children; promote lowest-penalty ones first.
                pen_b
                    .cmp(&pen_a)
                    .then_with(|| tie_keys[a].cmp(&tie_keys[b]))
                    .then_with(|| a.cmp(&b))
            });
            for &excess_child in &kids[max_fanout..] {
                bounded.parents[excess_child] = None;
                bounded.nodes_promoted += 1;
                fanout_promoted = true;
            }
            kids.truncate(max_fanout);
        }
    }
    if fanout_promoted {
        bounded.depths = compute_depths_checked(&bounded.parents).map_err(|_| {
            PackWriteError::Pack(crate::PackError::DeltaDepthLimit {
                depth: max_depth,
                limit: MAX_ARBORESCENCE_DELTA_DEPTH,
            })
        })?;
        bounded.max_depth_observed = bounded.depths.iter().copied().max().unwrap_or(0);
    }

    // Step 7: Fail-closed validation of the final forest before materializing any
    // uncached winning delta programs!
    let target_lens: Vec<usize> = objects.iter().map(|o| o.body().len()).collect();
    let delta_lens: Vec<Option<usize>> = bounded
        .parents
        .iter()
        .enumerate()
        .map(|(v, p_opt)| p_opt.and_then(|p| delta_lengths.get(&(p, v)).copied()))
        .collect();
    let verified_depths =
        validate_arborescence_plan(&bounded.parents, &delta_lens, &target_lens, max_depth)
            .map_err(|err| match err {
                ArborescenceRefusal::DepthLimitExceeded { observed, limit } => {
                    PackWriteError::Pack(crate::PackError::DeltaDepthLimit {
                        depth: observed,
                        limit,
                    })
                }
                _ => PackWriteError::Pack(crate::PackError::DeltaDepthLimit {
                    depth: max_depth,
                    limit: MAX_ARBORESCENCE_DELTA_DEPTH,
                }),
            })?;

    // Drop non-selected cached programs and rematerialize only selected large
    // winning edges (grouped by parent `p`) within the strict workspace cap.
    delta_programs.retain(|&(p, v), _| bounded.parents[v] == Some(p));
    let mut winning_workspace: usize = n
        .saturating_mul(160)
        .saturating_add(delta_programs.values().map(Vec::len).sum::<usize>());
    let mut uncached_by_parent: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (v, &p_opt) in bounded.parents.iter().enumerate() {
        if let Some(p) = p_opt
            && !delta_programs.contains_key(&(p, v))
        {
            uncached_by_parent.entry(p).or_default().push(v);
        }
    }
    for (p, missing_targets) in uncached_by_parent {
        checkpoint(deadline)?;
        let base_body = objects[p].body();
        let winnow_idx = build_winnowed_index_for_arborescence(base_body, limits, deadline)?;
        let idx_bytes = winnow_idx
            .as_ref()
            .map_or(0, crate::writer::winnowed_index_memory_bytes);
        if winning_workspace.saturating_add(idx_bytes) > budget {
            return Ok(ArborescenceClusterPlan::FallbackLinear {
                reason: ArborescenceFallbackReason::MemoryBudgetExceeded,
                workspace_bytes: winning_workspace.saturating_add(idx_bytes),
            });
        }
        peak_workspace = peak_workspace.max(winning_workspace.saturating_add(idx_bytes));
        for v in missing_targets {
            checkpoint(deadline)?;
            let target_body = objects[v].body();
            let Some(prog) = compute_winnowed_delta_for_arborescence(
                base_body,
                target_body,
                winnow_idx.as_ref(),
                target_body.len(),
                deadline,
            )?
            else {
                return Err(PackWriteError::Pack(crate::PackError::DeltaDepthLimit {
                    depth: max_depth,
                    limit: MAX_ARBORESCENCE_DELTA_DEPTH,
                }));
            };
            let expected_len = delta_lengths.get(&(p, v)).copied().unwrap_or(0);
            if prog.len() != expected_len || prog.is_empty() || prog.len() >= target_body.len() {
                return Err(PackWriteError::Pack(crate::PackError::DeltaDepthLimit {
                    depth: max_depth,
                    limit: MAX_ARBORESCENCE_DELTA_DEPTH,
                }));
            }
            winning_workspace = winning_workspace.saturating_add(prog.len());
            peak_workspace = peak_workspace.max(winning_workspace.saturating_add(idx_bytes));
            if winning_workspace > budget {
                return Ok(ArborescenceClusterPlan::FallbackLinear {
                    reason: ArborescenceFallbackReason::MemoryBudgetExceeded,
                    workspace_bytes: winning_workspace,
                });
            }
            delta_programs.insert((p, v), prog);
        }
    }
    drop(delta_lengths);

    // Step 8: Deterministic topological pre-order emission (base ALWAYS before delta!).
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut roots: Vec<usize> = Vec::new();
    for (v, &p_opt) in bounded.parents.iter().enumerate() {
        match p_opt {
            None => roots.push(v),
            Some(p) => adj[p].push(v),
        }
    }
    // Sort roots and sibling lists deterministically by canonical object order
    // (recency desc, path_hash asc, oid asc).
    let cmp_obj = |&a: &usize, &b: &usize| {
        objects[b]
            .recency()
            .cmp(&objects[a].recency())
            .then_with(|| objects[a].path_hash().cmp(&objects[b].path_hash()))
            .then_with(|| objects[a].id().cmp(&objects[b].id()))
    };
    roots.sort_unstable_by(cmp_obj);
    for kids in &mut adj {
        kids.sort_unstable_by(cmp_obj);
    }

    let mut items = Vec::with_capacity(n);
    let mut emission_pos: Vec<Option<usize>> = vec![None; n];
    let mut stack: Vec<usize> = Vec::with_capacity(n);
    for &r in roots.iter().rev() {
        stack.push(r);
    }

    let mut delta_entries = 0_usize;
    let mut total_forest_bytes = 0_u64;

    while let Some(v) = stack.pop() {
        checkpoint(deadline)?;
        let pos = items.len();
        emission_pos[v] = Some(pos);
        let delta = match bounded.parents[v] {
            None => {
                total_forest_bytes = total_forest_bytes.saturating_add(root_weights[v]);
                None
            }
            Some(p) => {
                let base_emission_index =
                    emission_pos[p].expect("topological parent emitted first");
                let program = delta_programs
                    .remove(&(p, v))
                    .expect("validated delta program present");
                total_forest_bytes = total_forest_bytes.saturating_add(program.len() as u64);
                delta_entries += 1;
                Some(ArborescenceEmissionDelta {
                    base_emission_index,
                    depth: verified_depths[v],
                    program,
                })
            }
        };
        items.push(ArborescenceEmissionItem {
            object_index: v,
            delta,
        });
        for &child in adj[v].iter().rev() {
            stack.push(child);
        }
    }

    Ok(ArborescenceClusterPlan::Arborescence {
        items,
        stats: ArborescenceClusterStats {
            object_count: n,
            candidate_edges_evaluated,
            workspace_bytes: peak_workspace,
            max_depth_observed: bounded.max_depth_observed,
            nodes_promoted: bounded.nodes_promoted,
            delta_entries,
            total_forest_bytes,
        },
    })
}

fn oid_tie_key(id: ObjectId) -> [u8; 32] {
    let mut key = [0_u8; 32];
    let bytes = id.as_bytes();
    let len = bytes.len().min(32);
    key[..len].copy_from_slice(&bytes[..len]);
    key
}
