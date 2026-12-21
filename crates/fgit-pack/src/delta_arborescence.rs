#![forbid(unsafe_code)]
//! Depth-Bounded Chu-Liu/Edmonds Optimal Delta-Base Selection Arborescence
//! (`frankengit-szl7`, zero-overlap complement to `6tv6` Winnowing & `yjtl`
//! Roaring Reachability).
//!
//! Linear sliding-window delta selection inspects only the preceding
//! `delta_window` entries. This module builds a sparse directed candidate similarity
//! graph over deterministic Robust Winnowing sketches, solves the exact minimum
//! spanning arborescence rooted at `ROOT` via iterative Chu-Liu/Edmonds
//! contraction/expansion with total canonical `(weight, tie_key, src, id)`
//! tie-breaks (zero `HashMap` iteration nondeterminism), enforces a hard chain
//! depth ceiling `max_delta_depth <= 50` via minimum-cost pivot promotion, and
//! emits entries in topological base-before-target order so every `OFS_DELTA`
//! base precedes its target in the Git pack v2 stream.
//!
//! Weights are raw full-body and delta-program lengths. They exclude the
//! pack headers, relative offsets and subsequent DEFLATE encoding. The
//! minimum applies to the candidate graph before depth and fanout repair.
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
pub(crate) const MAX_ARBORESCENCE_CLUSTER_NODES: usize = 4_096;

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
    /// The root slot was missing, occupied, or inconsistent with the graph dimensions.
    InvalidRootNode { root: usize, num_nodes: usize },
    /// The supplied incoming edge belonged to a different vertex.
    MisplacedIncomingEdge { node: usize, destination: usize },
    /// The sum of the chosen edge weights cannot be represented in a `u64`.
    WeightOverflow,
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
                write!(
                    f,
                    "invalid root node {root} for graph with {num_nodes} vertices"
                )
            }
            Self::MisplacedIncomingEdge { node, destination } => {
                write!(
                    f,
                    "incoming edge for vertex {node} ends at vertex {destination}"
                )
            }
            Self::WeightOverflow => f.write_str("arborescence total weight exceeds u64"),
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
/// directed weighted graph `(0..num_nodes, edges)` via deterministic iterative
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
    // Keep only one mutable edge array. Original edges are immutable and
    // provide the tie keys, IDs and endpoints used during expansion.
    let mut active = Vec::with_capacity(edges.len());
    let mut ids = Vec::with_capacity(edges.len());
    for (orig_idx, edge) in edges.iter().enumerate() {
        poll_solver(orig_idx, deadline)?;
        for vertex in [edge.src, edge.dst] {
            if vertex >= num_nodes {
                return Err(ArborescenceRefusal::VertexOutOfRange { vertex, num_nodes });
            }
        }
        if edge.src == edge.dst {
            return Err(ArborescenceRefusal::SelfLoopNotAllowed { vertex: edge.src });
        }
        ids.push(edge.id);
        if edge.dst != root {
            active.push(InternalEdge {
                orig_idx,
                src: edge.src,
                dst: edge.dst,
                weight: edge.weight,
            });
        }
    }
    ids.sort_unstable();
    if let Some(pair) = ids.windows(2).find(|pair| pair[0] == pair[1]) {
        return Err(ArborescenceRefusal::DuplicateEdgeId { id: pair[0] });
    }
    // A declared vertex count can be much larger than the graph supplied.
    // Find the first missing destination without allocating by that count.
    if active.len() < num_nodes - 1 {
        ids.clear();
        ids.extend(active.iter().map(|edge| edge.dst));
        ids.sort_unstable();
        let mut node = 0;
        for (i, dst) in ids.into_iter().enumerate() {
            poll_solver(i, deadline)?;
            if node == root {
                node += 1;
            }
            if dst > node {
                break;
            }
            if dst == node {
                node += 1;
            }
        }
        if node == root {
            node += 1;
        }
        return Err(ArborescenceRefusal::UnreachableNode { node });
    }
    drop(ids);
    let chosen = solve_edmonds(num_nodes, root, edges, active, deadline)?;
    let mut incoming = vec![None; num_nodes];
    let mut total_weight = 0_u64;
    for v in 0..num_nodes {
        if v != root {
            let e = edges[chosen[v]];
            incoming[v] = Some(e);
            total_weight = total_weight
                .checked_add(e.weight)
                .ok_or(ArborescenceRefusal::WeightOverflow)?;
        }
    }
    Ok(ArborescenceSolution {
        total_weight,
        incoming,
    })
}

#[derive(Clone, Copy, Debug)]
struct InternalEdge {
    orig_idx: usize,
    src: usize,
    dst: usize,
    weight: u64,
}

impl InternalEdge {
    fn sort_key(self, original: &[DirectedGraphEdge]) -> (u64, [u8; 32], usize, usize) {
        let edge = &original[self.orig_idx];
        (self.weight, edge.tie_key, self.src, edge.id)
    }
}

fn poll_solver(index: usize, deadline: &mut impl Deadline) -> Result<(), ArborescenceRefusal> {
    if index % 256 == 0 && !deadline.checkpoint() {
        return Err(ArborescenceRefusal::Cancelled);
    }
    Ok(())
}

/// Compact vertex numbers at each contraction preserve the original tie
/// order. Separately, each cycle gets a permanent ID above its members so
/// expansion needs only one parent and one chosen edge per component.
/// Every contraction removes at least one vertex, hence fewer than 2V IDs
/// and O(V + E) auxiliary space even for a tower of nested two-cycles.
fn solve_edmonds(
    mut n: usize,
    mut root: usize,
    original: &[DirectedGraphEdge],
    mut edges: Vec<InternalEdge>,
    deadline: &mut impl Deadline,
) -> Result<Vec<usize>, ArborescenceRefusal> {
    let original_n = n;
    let mut components: Vec<usize> = (0..n).collect();
    let mut parent = vec![usize::MAX; 2 * n];
    let mut chosen = vec![usize::MAX; 2 * n];
    let mut allocated = n;
    let mut best = vec![usize::MAX; n];
    let mut seen = vec![usize::MAX; n];
    let mut next = vec![usize::MAX; n];

    loop {
        poll_solver(0, deadline)?;
        best[..n].fill(usize::MAX);
        for (i, edge) in edges.iter().enumerate() {
            poll_solver(i, deadline)?;
            let prev = best[edge.dst];
            if prev == usize::MAX || edge.sort_key(original) < edges[prev].sort_key(original) {
                best[edge.dst] = i;
            }
        }
        for v in 0..n {
            if v != root && best[v] == usize::MAX {
                return Err(ArborescenceRefusal::UnreachableNode { node: v });
            }
        }

        seen[..n].fill(usize::MAX);
        next[..n].fill(usize::MAX);
        let mut cycles = 0;
        for start in 0..n {
            poll_solver(start, deadline)?;
            if start == root || seen[start] != usize::MAX {
                continue;
            }
            let mut v = start;
            while v != root && seen[v] == usize::MAX {
                seen[v] = start;
                v = edges[best[v]].src;
            }
            if v != root && seen[v] == start {
                let mut member = v;
                loop {
                    next[member] = cycles;
                    let id = components[member];
                    parent[id] = allocated + cycles;
                    chosen[id] = edges[best[member]].orig_idx;
                    member = edges[best[member]].src;
                    if member == v {
                        break;
                    }
                }
                cycles += 1;
            }
        }
        if cycles == 0 {
            for v in 0..n {
                if v != root {
                    chosen[components[v]] = edges[best[v]].orig_idx;
                }
            }
            break;
        }

        let mut contracted = Vec::with_capacity(n - cycles);
        contracted.extend(allocated..allocated + cycles);
        allocated += cycles;
        for v in 0..n {
            if next[v] == usize::MAX {
                next[v] = contracted.len();
                contracted.push(components[v]);
            }
        }

        // Finish all reductions before moving edges. The minimum incoming
        // edge supplying a subtraction can itself disappear inside a cycle.
        for i in 0..edges.len() {
            poll_solver(i, deadline)?;
            let dst = edges[i].dst;
            if next[dst] < cycles && next[edges[i].src] != next[dst] {
                // best[dst] is internal to the cycle and retains its weight.
                let minimum = edges[best[dst]].weight;
                edges[i].weight -= minimum;
            }
        }
        edges.retain_mut(|edge| {
            edge.src = next[edge.src];
            edge.dst = next[edge.dst];
            edge.src != edge.dst
        });
        root = next[root];
        n = contracted.len();
        components = contracted;
    }

    // An entering edge replaces exactly the incoming edge of the member
    // containing its original destination. Outer cycles expand first.
    for cycle in (original_n..allocated).rev() {
        poll_solver(cycle, deadline)?;
        let entering = chosen[cycle];
        let mut member = original[entering].dst;
        while parent[member] != cycle {
            member = parent[member];
        }
        chosen[member] = entering;
    }
    Ok(chosen)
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
    if solution.incoming.len().checked_sub(1) != Some(num_objects)
        || root_weights.len() != num_objects
        || tie_keys.len() != num_objects
        || solution.incoming[root].is_some()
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
        if edge.dst != v {
            return Err(ArborescenceRefusal::MisplacedIncomingEdge {
                node: v,
                destination: edge.dst,
            });
        }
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
                .try_fold(0_u64, u64::checked_add)
                .ok_or(ArborescenceRefusal::WeightOverflow)?;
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
        if parent_opt.is_none()
            && let Some(delta_len) = delta_lens[v]
        {
            return Err(ArborescenceRefusal::CorruptedCandidateLength {
                node: v,
                delta_len,
                target_len: target_lens[v],
            });
        }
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
    /// Conservative workspace reservation in bytes (`<= max_workspace_bytes`).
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
    let max_fanout = limits.max_delta_fanout;
    let budget = config.max_workspace_bytes;
    let degree = config.out_degree.min(n - 1);
    let fallback = |workspace_bytes| {
        Ok(ArborescenceClusterPlan::FallbackLinear {
            reason: ArborescenceFallbackReason::MemoryBudgetExceeded,
            workspace_bytes,
        })
    };

    // Reserve BEFORE allocating. Node and degree limits bound every product.
    // The sketch phase has a flat posting per fingerprint, one dense overlap
    // counter and rank per object, and a single winnowing ring. Later phases
    // reuse that budget. Object bodies are borrowed from the writer.
    let sketch_bytes = n
        * (size_of::<[u8; 32]>()
            + size_of::<u64>()
            + size_of::<Vec<u32>>()
            + ARBORESCENCE_SKETCH_SIZE * (size_of::<u32>() + size_of::<(u32, usize)>())
            + size_of::<u16>()
            + 3 * size_of::<usize>()
            + degree * size_of::<(usize, usize)>())
        + crate::writer::WINNOWING_WINDOW_BYTES * (size_of::<usize>() + size_of::<u32>());
    if sketch_bytes > budget {
        return fallback(sketch_bytes);
    }
    let mut sketches = Vec::with_capacity(n);
    let mut postings = Vec::with_capacity(n * ARBORESCENCE_SKETCH_SIZE);
    let mut tie_keys = Vec::with_capacity(n);
    let mut root_weights = Vec::with_capacity(n);
    for (idx, obj) in objects.iter().enumerate() {
        checkpoint(deadline)?;
        tie_keys.push(oid_tie_key(obj.id()));
        root_weights.push(obj.body().len() as u64);
        let sketch = winnowed_sketch_hashes(obj.body(), ARBORESCENCE_SKETCH_SIZE, deadline)?;
        postings.extend(sketch.iter().map(|&fp| (fp, idx)));
        sketches.push(sketch);
    }
    postings.sort_unstable();

    // Tiny objects with few anchors get immediate size neighbors as before.
    let mut size_order: Vec<usize> = (0..n).collect();
    size_order.sort_unstable_by_key(|&i| (objects[i].body().len(), tie_keys[i], i));
    let mut size_rank = vec![0; n];
    for (rank, &idx) in size_order.iter().enumerate() {
        size_rank[idx] = rank;
    }

    // Store just the ranked candidate pairs, then group by base. Posting
    // truncation retains the first 64 object indices for each fingerprint.
    let mut pairs = Vec::with_capacity(n * degree);
    let mut hits = vec![0_u16; n];
    let mut ranked = Vec::with_capacity(n);
    for v in 0..n {
        checkpoint(deadline)?;
        for &fp in &sketches[v] {
            let start = postings.partition_point(|&(key, _)| key < fp);
            for &(key, u) in postings[start..].iter().take(MAX_POSTING_BUCKET_LEN) {
                if key != fp {
                    break;
                }
                if u != v {
                    if hits[u] == 0 {
                        ranked.push(u);
                    }
                    hits[u] += 1;
                }
            }
        }
        let r = size_rank[v];
        for rank in [r.checked_sub(1), Some(r + 1)].into_iter().flatten() {
            if let Some(&u) = size_order.get(rank)
                && hits[u] == 0
            {
                ranked.push(u);
            }
        }
        let v_len = objects[v].body().len();
        ranked.sort_unstable_by_key(|&u| {
            (
                std::cmp::Reverse(hits[u]),
                objects[u].body().len().abs_diff(v_len),
                tie_keys[u],
                u,
            )
        });
        pairs.extend(ranked.iter().take(degree).map(|&u| (u, v)));
        for u in ranked.drain(..) {
            hits[u] = 0;
        }
    }
    drop((postings, sketches, hits, ranked, size_order, size_rank));
    pairs.sort_unstable();

    // The solver uses one mutable edge array and at most nine machine
    // words per vertex (two component maps, three visit/choice tables and
    // two arrays of at most 2V permanent IDs). The later depth, fanout and
    // emission passes share this reservation. Allow 64 words per vertex
    // for their simultaneous arrays, including Vec headers and growth.
    let edge_cap = n + pairs.len();
    let node_bytes = (n + 1)
        * (64 * size_of::<usize>()
            + size_of::<[u8; 32]>()
            + size_of::<Option<DirectedGraphEdge>>()
            + size_of::<ArborescenceEmissionItem>());
    let fixed_bytes = node_bytes
        + pairs.capacity() * size_of::<(usize, usize)>()
        + edge_cap
            * (size_of::<DirectedGraphEdge>()
                + size_of::<Option<Vec<u8>>>()
                + size_of::<InternalEdge>()
                + size_of::<usize>());
    if fixed_bytes > budget {
        return fallback(fixed_bytes);
    }

    // Hold only one base index. Include its construction scratch, target
    // scan and retained programs together, even on the final edge of a base.
    let mut scan_bytes = 0;
    for group in pairs.chunk_by(|a, b| a.0 == b.0) {
        checkpoint(deadline)?;
        let largest = group
            .iter()
            .map(|&(_, v)| objects[v].body().len())
            .max()
            .unwrap_or(0);
        scan_bytes = scan_bytes.max(crate::writer::index_and_scan_bound(
            objects[group[0].0].body().len(),
            largest,
            limits,
        ));
    }
    let working_bytes = fixed_bytes.saturating_add(scan_bytes);
    if working_bytes > budget {
        return fallback(working_bytes);
    }
    let program_budget = budget - working_bytes;
    let root = n;
    let mut edges = Vec::with_capacity(edge_cap);
    let mut programs = Vec::with_capacity(edge_cap);
    for v in 0..n {
        edges.push(DirectedGraphEdge {
            id: v,
            src: root,
            dst: v,
            weight: root_weights[v],
            tie_key: tie_keys[v],
        });
        programs.push(None);
    }
    let mut cached_bytes = 0;
    let candidate_edges_evaluated = pairs.len();
    for group in pairs.chunk_by(|a, b| a.0 == b.0) {
        checkpoint(deadline)?;
        let u = group[0].0;
        let base_body = objects[u].body();
        let index = build_winnowed_index_for_arborescence(base_body, limits, deadline)?;
        for &(_, v) in group {
            checkpoint(deadline)?;
            let target = objects[v].body();
            if target.is_empty() {
                continue;
            }
            let Some(program) = compute_winnowed_delta_for_arborescence(
                base_body,
                target,
                index.as_ref(),
                target.len(),
                deadline,
            )?
            else {
                continue;
            };
            edges.push(DirectedGraphEdge {
                id: edges.len(),
                src: u,
                dst: v,
                weight: program.len() as u64,
                tie_key: tie_keys[u],
            });
            // The scan may have reserved the entire target for a tiny delta.
            // Retain exactly its encoded bytes, never that spare capacity.
            let cache = program.len() <= MAX_CACHED_CANDIDATE_DELTA_BYTES
                && cached_bytes + program.len() <= program_budget;
            programs.push(cache.then(|| {
                cached_bytes += program.len();
                program.into_boxed_slice().into_vec()
            }));
        }
    }
    drop(pairs);

    // Step 4: Exact Chu-Liu/Edmonds minimum spanning arborescence!
    let solution =
        chu_liu_edmonds_arborescence(n + 1, root, &edges, deadline).map_err(|err| match err {
            ArborescenceRefusal::WeightOverflow => {
                PackWriteError::Pack(crate::PackError::IntegerOverflow {
                    context: "minimum arborescence weight",
                })
            }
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
                ArborescenceRefusal::WeightOverflow => {
                    PackWriteError::Pack(crate::PackError::IntegerOverflow {
                        context: "depth-bounded arborescence weight",
                    })
                }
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
    for kids in &mut children {
        if kids.len() > max_fanout {
            kids.sort_unstable_by_key(|&v| {
                let delta = solution.incoming[v].expect("selected edge").weight;
                (
                    std::cmp::Reverse(root_weights[v].saturating_sub(delta)),
                    tie_keys[v],
                    v,
                )
            });
            for &v in &kids[max_fanout..] {
                bounded.parents[v] = None;
                bounded.nodes_promoted += 1;
            }
            kids.truncate(max_fanout);
        }
    }

    // Depth and fanout repair can only promote a child to a root. Every
    // surviving edge therefore still names its original candidate.
    let target_lens: Vec<_> = objects.iter().map(|o| o.body().len()).collect();
    let delta_lens: Vec<Option<usize>> = bounded
        .parents
        .iter()
        .enumerate()
        .map(|(v, parent)| {
            let edge = solution.incoming[v]?;
            (Some(edge.src) == *parent).then_some(edge.weight as usize)
        })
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

    let winning_bytes = delta_lens
        .iter()
        .flatten()
        .fold(0_usize, |n, len| n.saturating_add(*len));
    let peak_workspace =
        sketch_bytes.max(working_bytes.saturating_add(winning_bytes.max(cached_bytes)));
    if peak_workspace > budget {
        return fallback(peak_workspace);
    }
    let mut selected = vec![None; n];
    for (v, parent) in bounded.parents.iter().enumerate() {
        if parent.is_some() {
            let edge = solution.incoming[v].expect("validated incoming edge");
            selected[v] = programs[edge.id].take();
        }
    }
    drop((programs, solution));

    // Group uncached winners by parent. After dropping losing programs
    // only the final forest and a single scan are resident.
    for (p, kids) in children.iter().enumerate() {
        if kids.iter().all(|&v| selected[v].is_some()) {
            continue;
        }
        checkpoint(deadline)?;
        let base = objects[p].body();
        let index = build_winnowed_index_for_arborescence(base, limits, deadline)?;
        for &v in kids {
            if selected[v].is_some() {
                continue;
            }
            checkpoint(deadline)?;
            let target = objects[v].body();
            let program = compute_winnowed_delta_for_arborescence(
                base,
                target,
                index.as_ref(),
                target.len(),
                deadline,
            )?;
            if program.as_ref().map(Vec::len) != delta_lens[v] {
                return Err(PackWriteError::Pack(
                    crate::PackError::InvalidDeltaInstruction,
                ));
            }
            selected[v] = program.map(|p| p.into_boxed_slice().into_vec());
        }
    }

    let mut adj = children;
    let mut roots: Vec<usize> = (0..n).filter(|&v| bounded.parents[v].is_none()).collect();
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
            None => None,
            Some(p) => {
                let base_emission_index =
                    emission_pos[p].expect("topological parent emitted first");
                let program = selected[v].take().expect("validated delta program present");
                delta_entries += 1;
                Some(ArborescenceEmissionDelta {
                    base_emission_index,
                    depth: verified_depths[v],
                    program,
                })
            }
        };
        let cost = delta
            .as_ref()
            .map_or(root_weights[v], |d| d.program.len() as u64);
        total_forest_bytes =
            total_forest_bytes
                .checked_add(cost)
                .ok_or(crate::PackError::IntegerOverflow {
                    context: "emitted arborescence weight",
                })?;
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
            max_depth_observed: verified_depths.iter().copied().max().unwrap_or(0),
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
