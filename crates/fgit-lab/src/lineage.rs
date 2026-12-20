#![forbid(unsafe_code)]

//! Causal provenance DAG capture and canonical serialization for
//! Lineage-Driven Fault Injection (LDFI, `frankengit-pqhf`,
//! `alien_cs_graveyard §13.13`).
//!
//! Strictly `L2`: depends only on `std` and `fgit-lab` primitives (zero
//! `L2 -> L4` imports of `fgit-node`, zero floating point, deterministic
//! ordering across runs).

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

/// Maximum nodes recorded in a single lineage graph before failing closed.
pub const MAX_LINEAGE_NODES: usize = 4_096;
/// Maximum causal edges recorded in a single lineage graph.
pub const MAX_LINEAGE_EDGES: usize = 16_384;
/// Maximum fault hooks attached to one lineage node.
pub const MAX_HOOKS_PER_NODE: usize = 16;

/// Stable identifier of a node inside a [`LineageGraph`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LineageNodeId(pub u32);

impl fmt::Display for LineageNodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "n{}", self.0)
    }
}

/// Core FrankenGit invariants encoded over LDFI causal lineage graphs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InvariantId {
    /// `INV-001`: exact predecessor CAS on `RepositoryAuthorityHead`.
    Inv001ExactPredecessorCas,
    /// `INV-002`: at-most-once terminal decision per sealed transaction.
    Inv002AtMostOnceTerminal,
    /// `INV-003`: atomic ref + forge RCR visibility in one batch.
    Inv003AtomicRefForgeRcr,
    /// `INV-005`: anti-rollback on higher acknowledged root / policy epoch.
    Inv005AntiRollbackHigherRoot,
    /// `INV-006`: post-revocation refusal of revoked capability chains.
    Inv006PostRevocationRefusal,
}

impl InvariantId {
    /// Every core invariant in canonical order.
    pub const ALL: [Self; 5] = [
        Self::Inv001ExactPredecessorCas,
        Self::Inv002AtMostOnceTerminal,
        Self::Inv003AtomicRefForgeRcr,
        Self::Inv005AntiRollbackHigherRoot,
        Self::Inv006PostRevocationRefusal,
    ];

    /// Stable machine identifier matching `registries/invariants.tsv`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Inv001ExactPredecessorCas => "INV-001",
            Self::Inv002AtMostOnceTerminal => "INV-002",
            Self::Inv003AtomicRefForgeRcr => "INV-003",
            Self::Inv005AntiRollbackHigherRoot => "INV-005",
            Self::Inv006PostRevocationRefusal => "INV-006",
        }
    }

    /// Integer risk weight used for deterministic hitting-set prioritization
    /// (zero floating point).
    #[must_use]
    pub const fn risk_weight(self) -> u32 {
        match self {
            Self::Inv001ExactPredecessorCas => 100,
            Self::Inv002AtMostOnceTerminal => 100,
            Self::Inv003AtomicRefForgeRcr => 90,
            Self::Inv005AntiRollbackHigherRoot => 95,
            Self::Inv006PostRevocationRefusal => 95,
        }
    }

    /// Parses a stable invariant ID token.
    #[must_use]
    pub fn parse(token: &str) -> Option<Self> {
        match token {
            "INV-001" => Some(Self::Inv001ExactPredecessorCas),
            "INV-002" => Some(Self::Inv002AtMostOnceTerminal),
            "INV-003" => Some(Self::Inv003AtomicRefForgeRcr),
            "INV-005" => Some(Self::Inv005AntiRollbackHigherRoot),
            "INV-006" => Some(Self::Inv006PostRevocationRefusal),
            _ => None,
        }
    }
}

impl fmt::Display for InvariantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Fault classes explored by LDFI minimal hitting-set cuts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FaultKind {
    LoseResponse,
    CrashBeforeCommit,
    CrashAfterCommit,
    CorruptObject,
    WithholdHigherRoot,
    DelayReply,
    RevokeMidFlight,
}

impl FaultKind {
    /// All seven fault classes in canonical order.
    pub const ALL: [Self; 7] = [
        Self::LoseResponse,
        Self::CrashBeforeCommit,
        Self::CrashAfterCommit,
        Self::CorruptObject,
        Self::WithholdHigherRoot,
        Self::DelayReply,
        Self::RevokeMidFlight,
    ];

    /// Stable machine token for NDJSON receipts and Lean/Rust fixture export.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LoseResponse => "lose_response",
            Self::CrashBeforeCommit => "crash_before_commit",
            Self::CrashAfterCommit => "crash_after_commit",
            Self::CorruptObject => "corrupt_object",
            Self::WithholdHigherRoot => "withhold_higher_root",
            Self::DelayReply => "delay_reply",
            Self::RevokeMidFlight => "revoke_mid_flight",
        }
    }

    /// Parses a stable fault-kind token.
    #[must_use]
    pub fn parse(token: &str) -> Option<Self> {
        match token {
            "lose_response" => Some(Self::LoseResponse),
            "crash_before_commit" => Some(Self::CrashBeforeCommit),
            "crash_after_commit" => Some(Self::CrashAfterCommit),
            "corrupt_object" => Some(Self::CorruptObject),
            "withhold_higher_root" => Some(Self::WithholdHigherRoot),
            "delay_reply" => Some(Self::DelayReply),
            "revoke_mid_flight" => Some(Self::RevokeMidFlight),
            _ => None,
        }
    }

    /// Integer severity weight for deterministic hitting-set ranking.
    #[must_use]
    pub const fn priority_weight(self) -> u32 {
        match self {
            Self::CrashAfterCommit => 40,
            Self::LoseResponse => 38,
            Self::RevokeMidFlight => 36,
            Self::WithholdHigherRoot => 35,
            Self::CrashBeforeCommit => 32,
            Self::CorruptObject => 30,
            Self::DelayReply => 20,
        }
    }
}

impl fmt::Display for FaultKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One concrete, replayable fault injection point recorded in causal lineage.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FaultHook {
    /// Zero-based logical operation step index where this fault can fire.
    pub step_index: u32,
    /// Fault class to inject at `step_index`.
    pub kind: FaultKind,
    /// Stable target label (e.g. `"tx0:publish"`, `"head:gen2"`, `"cap:hop1"`).
    pub target_label: String,
}

impl FaultHook {
    /// Constructs a canonical fault hook.
    #[must_use]
    pub fn new(step_index: u32, kind: FaultKind, target_label: impl Into<String>) -> Self {
        Self {
            step_index,
            kind,
            target_label: target_label.into(),
        }
    }

    /// Stable canonical rendering (`step:kind:target`).
    #[must_use]
    pub fn canonical(&self) -> String {
        format!(
            "{}:{}:{}",
            self.step_index,
            self.kind.as_str(),
            self.target_label
        )
    }
}

/// Abstract protocol operation recorded in a lineage trace step (directly
/// projectable onto `proofs/fg041/OrderedResidue.lean` / `Refinement.lean`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LineageOpKind {
    SealRequest,
    DecideCommit,
    DecideRefuse,
    RetryCommit,
    RetryRefuse,
    PublishBatch,
    InterruptedPublication,
    RefUpdate,
    ForgeEvent,
    OutboxObligation,
    Crash,
    LostResponse,
    RevokeCapability,
    ReadHead,
}

impl LineageOpKind {
    /// Stable machine token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SealRequest => "seal_request",
            Self::DecideCommit => "decide_commit",
            Self::DecideRefuse => "decide_refuse",
            Self::RetryCommit => "retry_commit",
            Self::RetryRefuse => "retry_refuse",
            Self::PublishBatch => "publish_batch",
            Self::InterruptedPublication => "interrupted_publication",
            Self::RefUpdate => "ref_update",
            Self::ForgeEvent => "forge_event",
            Self::OutboxObligation => "outbox_obligation",
            Self::Crash => "crash",
            Self::LostResponse => "lost_response",
            Self::RevokeCapability => "revoke_capability",
            Self::ReadHead => "read_head",
        }
    }
}

/// One node in the captured causal provenance DAG.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceNode {
    pub id: LineageNodeId,
    pub step_index: u32,
    pub op: LineageOpKind,
    pub head_gen: u64,
    pub tx_slot: u32,
    pub policy_epoch: u64,
    pub label: String,
    pub covered_invariants: Vec<InvariantId>,
    pub fault_hooks: Vec<FaultHook>,
}

/// One directed causal dependency edge `from -> to` in the provenance DAG.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DependencyEdge {
    pub from: LineageNodeId,
    pub to: LineageNodeId,
    pub rpc_id: u64,
    pub storage_op: String,
    pub head_gen: u64,
    pub fault_hook: Option<FaultHook>,
}

/// Monotone Boolean AND/OR provenance formula explaining how a good outcome
/// succeeded over [`FaultHook`] atoms.
///
/// Semantics (Alvaro et al. LDFI):
/// - `Atom(h)`: outcome depends on fault hook `h` NOT firing; injecting `h` cuts it.
/// - `And(children)`: ALL children are required; cutting ANY child cuts the `And`.
/// - `Or(children)`: redundant alternatives exist (e.g. primary RPC OR retry);
///   cutting the `Or` requires hitting AT LEAST ONE atom from EACH child!
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LineageFormula {
    Atom(FaultHook),
    And(Vec<Self>),
    Or(Vec<Self>),
}

/// Typed refusal from lineage capture or decoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LineageRefusal {
    NodeLimitExceeded {
        limit: usize,
    },
    EdgeLimitExceeded {
        limit: usize,
    },
    HookLimitExceeded {
        limit: usize,
    },
    UnknownNode(LineageNodeId),
    CycleDetected {
        from: LineageNodeId,
        to: LineageNodeId,
    },
    MalformedEncoding(&'static str),
}

impl fmt::Display for LineageRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NodeLimitExceeded { limit } => {
                write!(f, "lineage graph node count exceeds limit {limit}")
            }
            Self::EdgeLimitExceeded { limit } => {
                write!(f, "lineage graph edge count exceeds limit {limit}")
            }
            Self::HookLimitExceeded { limit } => {
                write!(f, "lineage node fault-hook count exceeds limit {limit}")
            }
            Self::UnknownNode(id) => write!(f, "lineage edge references unknown node {id}"),
            Self::CycleDetected { from, to } => {
                write!(f, "lineage edge {from} -> {to} would create a cycle")
            }
            Self::MalformedEncoding(msg) => write!(f, "malformed lineage encoding: {msg}"),
        }
    }
}

impl core::error::Error for LineageRefusal {}

/// Bounded, deterministic causal provenance DAG recorded during a run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LineageGraph {
    nodes: Vec<TraceNode>,
    edges: Vec<DependencyEdge>,
    /// Whether lineage instrumentation covered every executed operation class.
    /// When `false`, the LDFI driver activates its conservative seeded fallback.
    lineage_complete: bool,
}

impl LineageGraph {
    /// Creates an empty lineage graph marked `lineage_complete = true`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            nodes: Vec::new(),
            edges: Vec::new(),
            lineage_complete: true,
        }
    }

    /// Marks whether lineage instrumentation covered every executed operation class.
    pub const fn set_lineage_complete(&mut self, complete: bool) {
        self.lineage_complete = complete;
    }

    /// Whether lineage capture is complete for every observed operation class.
    #[must_use]
    pub const fn is_lineage_complete(&self) -> bool {
        self.lineage_complete
    }

    /// Appends a new trace node and returns its assigned [`LineageNodeId`].
    pub fn record_node(
        &mut self,
        step_index: u32,
        op: LineageOpKind,
        head_gen: u64,
        tx_slot: u32,
        policy_epoch: u64,
        label: impl Into<String>,
        covered_invariants: Vec<InvariantId>,
        fault_hooks: Vec<FaultHook>,
    ) -> Result<LineageNodeId, LineageRefusal> {
        if self.nodes.len() >= MAX_LINEAGE_NODES {
            return Err(LineageRefusal::NodeLimitExceeded {
                limit: MAX_LINEAGE_NODES,
            });
        }
        if fault_hooks.len() > MAX_HOOKS_PER_NODE {
            return Err(LineageRefusal::HookLimitExceeded {
                limit: MAX_HOOKS_PER_NODE,
            });
        }
        let id = LineageNodeId(u32::try_from(self.nodes.len()).unwrap_or(u32::MAX));
        self.nodes.push(TraceNode {
            id,
            step_index,
            op,
            head_gen,
            tx_slot,
            policy_epoch,
            label: label.into(),
            covered_invariants,
            fault_hooks,
        });
        Ok(id)
    }

    /// Records a directed causal dependency `from -> to` enforcing strict DAG
    /// acyclicity (`from.0 < to.0` in causal append order, or verified acyclic).
    pub fn record_edge(
        &mut self,
        from: LineageNodeId,
        to: LineageNodeId,
        rpc_id: u64,
        storage_op: impl Into<String>,
        head_gen: u64,
        fault_hook: Option<FaultHook>,
    ) -> Result<(), LineageRefusal> {
        if self.edges.len() >= MAX_LINEAGE_EDGES {
            return Err(LineageRefusal::EdgeLimitExceeded {
                limit: MAX_LINEAGE_EDGES,
            });
        }
        let n = self.nodes.len();
        if (from.0 as usize) >= n {
            return Err(LineageRefusal::UnknownNode(from));
        }
        if (to.0 as usize) >= n {
            return Err(LineageRefusal::UnknownNode(to));
        }
        if from == to || self.can_reach(to, from) {
            return Err(LineageRefusal::CycleDetected { from, to });
        }
        self.edges.push(DependencyEdge {
            from,
            to,
            rpc_id,
            storage_op: storage_op.into(),
            head_gen,
            fault_hook,
        });
        Ok(())
    }

    fn can_reach(&self, start: LineageNodeId, target: LineageNodeId) -> bool {
        let mut stack = vec![start];
        let mut visited = BTreeSet::new();
        while let Some(cur) = stack.pop() {
            if cur == target {
                return true;
            }
            if !visited.insert(cur) {
                continue;
            }
            for edge in &self.edges {
                if edge.from == cur {
                    stack.push(edge.to);
                }
            }
        }
        false
    }

    /// All recorded trace nodes in creation order.
    #[must_use]
    pub fn nodes(&self) -> &[TraceNode] {
        &self.nodes
    }

    /// All recorded causal edges in creation order.
    #[must_use]
    pub fn edges(&self) -> &[DependencyEdge] {
        &self.edges
    }

    /// All distinct [`FaultHook`]s observed across nodes and edges, in canonical order.
    #[must_use]
    pub fn all_fault_hooks(&self) -> Vec<FaultHook> {
        let mut set = BTreeSet::new();
        for node in &self.nodes {
            for hook in &node.fault_hooks {
                set.insert(hook.clone());
            }
        }
        for edge in &self.edges {
            if let Some(hook) = &edge.fault_hook {
                set.insert(hook.clone());
            }
        }
        set.into_iter().collect()
    }

    /// Maps each [`FaultHook`] to the set of invariants touched by nodes/edges
    /// carrying that hook (used for deterministic integer risk scoring).
    #[must_use]
    pub fn hook_invariant_map(&self) -> BTreeMap<FaultHook, BTreeSet<InvariantId>> {
        let mut map: BTreeMap<FaultHook, BTreeSet<InvariantId>> = BTreeMap::new();
        for node in &self.nodes {
            for hook in &node.fault_hooks {
                let entry = map.entry(hook.clone()).or_default();
                for &inv in &node.covered_invariants {
                    entry.insert(inv);
                }
            }
        }
        for edge in &self.edges {
            if let Some(hook) = &edge.fault_hook {
                let entry = map.entry(hook.clone()).or_default();
                if let Some(to_node) = self.nodes.get(edge.to.0 as usize) {
                    for &inv in &to_node.covered_invariants {
                        entry.insert(inv);
                    }
                }
            }
        }
        map
    }

    /// Extracts the set of fault hooks on the causal backward slice reaching
    /// `outcome_node` (one support clause for LDFI hitting-set generation).
    #[must_use]
    pub fn backward_slice_hooks(&self, outcome_node: LineageNodeId) -> BTreeSet<FaultHook> {
        let mut hooks = BTreeSet::new();
        let mut stack = vec![outcome_node];
        let mut visited = BTreeSet::new();
        while let Some(cur) = stack.pop() {
            if !visited.insert(cur) {
                continue;
            }
            if let Some(node) = self.nodes.get(cur.0 as usize) {
                for hook in &node.fault_hooks {
                    hooks.insert(hook.clone());
                }
            }
            for edge in &self.edges {
                if edge.to == cur {
                    if let Some(hook) = &edge.fault_hook {
                        hooks.insert(hook.clone());
                    }
                    stack.push(edge.from);
                }
            }
        }
        hooks
    }

    /// Extracts a support clause per terminal/sink node (nodes with no outgoing
    /// edges) for automatic LDFI hitting-set synthesis directly from the DAG.
    #[must_use]
    pub fn sink_support_clauses(&self) -> Vec<BTreeSet<FaultHook>> {
        let has_outgoing: BTreeSet<LineageNodeId> = self.edges.iter().map(|e| e.from).collect();
        let mut clauses = Vec::new();
        for node in &self.nodes {
            if !has_outgoing.contains(&node.id) {
                let slice = self.backward_slice_hooks(node.id);
                if !slice.is_empty() && !clauses.contains(&slice) {
                    clauses.push(slice);
                }
            }
        }
        clauses
    }

    /// Deterministic canonical text serialization for replay artifacts & NDJSON logs.
    #[must_use]
    pub fn encode_canonical(&self) -> String {
        use core::fmt::Write as _;
        let mut out = String::with_capacity(256 + self.nodes.len().saturating_mul(96));
        let _ = writeln!(
            out,
            "FGIT-LINEAGE-V1 complete={} nodes={} edges={}",
            u8::from(self.lineage_complete),
            self.nodes.len(),
            self.edges.len()
        );
        for node in &self.nodes {
            let invs: Vec<&str> = node.covered_invariants.iter().map(|i| i.as_str()).collect();
            let hooks: Vec<String> = node.fault_hooks.iter().map(FaultHook::canonical).collect();
            let _ = writeln!(
                out,
                "N {} step={} op={} gen={} tx={} epoch={} label={} inv=[{}] hooks=[{}]",
                node.id,
                node.step_index,
                node.op.as_str(),
                node.head_gen,
                node.tx_slot,
                node.policy_epoch,
                node.label,
                invs.join(","),
                hooks.join(",")
            );
        }
        for edge in &self.edges {
            let hook_str = edge
                .fault_hook
                .as_ref()
                .map_or_else(|| "none".to_owned(), FaultHook::canonical);
            let _ = writeln!(
                out,
                "E {}->{} rpc={} op={} gen={} hook={}",
                edge.from, edge.to, edge.rpc_id, edge.storage_op, edge.head_gen, hook_str
            );
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lineage_dag_rejects_cycles_and_extracts_deterministic_slices() {
        let mut g = LineageGraph::new();
        let h1 = FaultHook::new(0, FaultKind::LoseResponse, "rpc:seal");
        let h2 = FaultHook::new(1, FaultKind::CrashAfterCommit, "head:cas");
        let n0 = g
            .record_node(
                0,
                LineageOpKind::SealRequest,
                1,
                0,
                1,
                "seal-tx0",
                vec![InvariantId::Inv002AtMostOnceTerminal],
                vec![h1.clone()],
            )
            .unwrap();
        let n1 = g
            .record_node(
                1,
                LineageOpKind::PublishBatch,
                2,
                0,
                1,
                "publish-tx0",
                vec![InvariantId::Inv001ExactPredecessorCas],
                vec![h2.clone()],
            )
            .unwrap();
        g.record_edge(n0, n1, 10, "cas_head", 2, None).unwrap();

        // Cycle refusal: n1 -> n0 must be rejected!
        assert_eq!(
            g.record_edge(n1, n0, 11, "cycle", 2, None),
            Err(LineageRefusal::CycleDetected { from: n1, to: n0 })
        );

        let clauses = g.sink_support_clauses();
        assert_eq!(clauses.len(), 1);
        assert!(clauses[0].contains(&h1));
        assert!(clauses[0].contains(&h2));

        let encoded_a = g.encode_canonical();
        let encoded_b = g.encode_canonical();
        assert_eq!(encoded_a, encoded_b);
        assert!(encoded_a.starts_with("FGIT-LINEAGE-V1 complete=1 nodes=2 edges=1\n"));
    }
}
