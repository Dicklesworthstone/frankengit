#![forbid(unsafe_code)]
//! Structural Causal Model (SCM) do-calculus counterfactual latency diagnosis
//! (`frankengit-gbvi9`, Ambition Round 5 Contract A16).
//!
//! Compiles FrankenGit's fixed subsystem structural causal DAG `G_fg`,
//! verifies Pearl's backdoor criterion algorithmically via exact Bayes-Ball
//! d-separation on the mutilated graph `G_{\underline{X}}`, and bridges logged
//! telemetry directly into [`crate::off_policy::OffPolicyEvaluator`] for
//! integer-only backdoor-adjusted inverse-propensity-weighted counterfactual
//! tail-latency recovery `Delta_p99_us(do(a))`.
//!
//! # Constitutional Invariants
//!
//! - Strictly `#![forbid(unsafe_code)]` and `L2`.
//! - Strictly integer / fixed-point arithmetic (zero floating-point types or
//!   operations anywhere).
//! - Strictly read-only advisory (`auto_repaired = false`, per `AGENTS.md` §8):
//!   causal attribution recommends operator interventions and never mutates
//!   repository authority or bypasses capability gates.
//! - Fail-closed identifiability: when sample count falls below `min_samples` or
//!   [`crate::off_policy::OffPolicyEvaluator`] refuses due to positivity/support
//!   or effective-sample-size violations, causal attribution is refused and the
//!   report deterministically falls back to
//!   [`CausalIdentifiability::InsufficientOverlapAssociativeOnly`].

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};

use fgit_crypto::sha256_digest;

use crate::off_policy::{
    LoggedSample, OffPolicyConfig, OffPolicyEvaluator, OpeAssumptionFailure, OpeRefusal,
};

/// Stable JSON schema identifier for causal latency diagnosis reports.
pub const CAUSAL_DIAGNOSIS_SCHEMA: &str = "frankengit.causal-scm-diagnosis.v1";

/// Fixed-point parts-per-million scale matching [`crate::off_policy`].
pub const CAUSAL_PPM_SCALE: u64 = 1_000_000;

/// Default minimum sample count required before admitting causal attribution.
pub const DEFAULT_CAUSAL_MIN_SAMPLES: usize = 16;

/// Default minimum behaviour propensity (`5% = 50_000 ppm`) for two-sided positivity.
pub const DEFAULT_CAUSAL_MIN_BEHAVIOR_PPM: u32 = 50_000;

/// Default maximum behaviour propensity (`95% = 950_000 ppm`) for two-sided positivity.
pub const DEFAULT_CAUSAL_MAX_BEHAVIOR_PPM: u32 = 950_000;

/// Default minimum effective sample size enforced by [`OffPolicyEvaluator`].
pub const DEFAULT_CAUSAL_MIN_ESS: u32 = 8;

/// Hard pre-allocation cap on parsed observations from one evidence ledger.
pub const MAX_CAUSAL_OBSERVATIONS: usize = 65_536;

/// Hard byte cap on an NDJSON evidence ledger loaded by diagnostics (`16 MiB`).
pub const MAX_CAUSAL_LEDGER_BYTES: usize = 16 * 1024 * 1024;

/// Number of nodes in FrankenGit's fixed subsystem structural causal DAG `G_fg`.
pub const CAUSAL_NODE_COUNT: usize = 11;

/// Nodes in FrankenGit's fixed subsystem structural causal DAG `G_fg`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum CausalNode {
    /// Exogenous push/clone arrival burst rate.
    ArrivalRate = 0,
    /// Exogenous repository object-closure size bucket.
    RepoSize = 1,
    /// Pack delta/compression compute work.
    PackWork = 2,
    /// Flat combiner / microbatch flush window delay.
    CombinerBatch = 3,
    /// Background IVM / lexical / symbol index maintenance load.
    IndexMaintLoad = 4,
    /// Background LRC / RaptorQ repair and auto-checkpoint load.
    RepairLoad = 5,
    /// CPU saturation / scheduler contention pressure.
    CpuPressure = 6,
    /// Storage WAL / durable fsync queue depth pressure.
    FsyncQueue = 7,
    /// S3-FIFO / object-decode cache miss pressure.
    CacheMisses = 8,
    /// Foreground push tail latency (`PushP99`, microseconds).
    PushP99 = 9,
    /// Foreground clone/upload-pack latency (`CloneDuration`, microseconds).
    CloneDuration = 10,
}

impl CausalNode {
    /// All eleven nodes in canonical deterministic order.
    pub const ALL: [Self; CAUSAL_NODE_COUNT] = [
        Self::ArrivalRate,
        Self::RepoSize,
        Self::PackWork,
        Self::CombinerBatch,
        Self::IndexMaintLoad,
        Self::RepairLoad,
        Self::CpuPressure,
        Self::FsyncQueue,
        Self::CacheMisses,
        Self::PushP99,
        Self::CloneDuration,
    ];

    /// Bitmask representing this single node in `u16` set arithmetic.
    #[must_use]
    pub const fn bit(self) -> u16 {
        1u16 << (self as u8)
    }

    /// Zero-based dense node index (`0..11`).
    #[must_use]
    pub const fn index(self) -> usize {
        self as usize
    }

    /// Canonical machine-readable node slug.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ArrivalRate => "arrival_rate",
            Self::RepoSize => "repo_size",
            Self::PackWork => "pack_work",
            Self::CombinerBatch => "combiner_batch",
            Self::IndexMaintLoad => "index_maint_load",
            Self::RepairLoad => "repair_load",
            Self::CpuPressure => "cpu_pressure",
            Self::FsyncQueue => "fsync_queue",
            Self::CacheMisses => "cache_misses",
            Self::PushP99 => "push_p99",
            Self::CloneDuration => "clone_duration",
        }
    }
}

/// Directed edges of FrankenGit's subsystem structural causal DAG `G_fg`:
///
/// ```text
/// ArrivalRate / RepoSize
///   -> {PackWork, CombinerBatch, IndexMaintLoad, RepairLoad, CacheMisses}
///   -> {CpuPressure, FsyncQueue, CacheMisses}
///   -> {PushP99, CloneDuration}
/// ```
pub const SUBSYSTEM_DAG_EDGES: &[(CausalNode, CausalNode)] = &[
    // Exogenous arrival burst drives load across subsystems AND confounds cache misses.
    (CausalNode::ArrivalRate, CausalNode::PackWork),
    (CausalNode::ArrivalRate, CausalNode::CombinerBatch),
    (CausalNode::ArrivalRate, CausalNode::IndexMaintLoad),
    (CausalNode::ArrivalRate, CausalNode::RepairLoad),
    (CausalNode::ArrivalRate, CausalNode::CacheMisses),
    // Repository size drives pack/index/repair/cache work and clone duration.
    (CausalNode::RepoSize, CausalNode::PackWork),
    (CausalNode::RepoSize, CausalNode::IndexMaintLoad),
    (CausalNode::RepoSize, CausalNode::RepairLoad),
    (CausalNode::RepoSize, CausalNode::CacheMisses),
    (CausalNode::RepoSize, CausalNode::CloneDuration),
    // Subsystem mechanisms -> resource mediators and direct latencies.
    (CausalNode::PackWork, CausalNode::CpuPressure),
    (CausalNode::PackWork, CausalNode::CacheMisses),
    (CausalNode::PackWork, CausalNode::PushP99),
    (CausalNode::CombinerBatch, CausalNode::FsyncQueue),
    (CausalNode::CombinerBatch, CausalNode::PushP99),
    (CausalNode::IndexMaintLoad, CausalNode::CpuPressure),
    (CausalNode::IndexMaintLoad, CausalNode::FsyncQueue),
    (CausalNode::IndexMaintLoad, CausalNode::CacheMisses),
    (CausalNode::RepairLoad, CausalNode::CpuPressure),
    (CausalNode::RepairLoad, CausalNode::FsyncQueue),
    // Mediators -> observed tail outcomes.
    (CausalNode::CpuPressure, CausalNode::PushP99),
    (CausalNode::CpuPressure, CausalNode::CloneDuration),
    (CausalNode::FsyncQueue, CausalNode::PushP99),
    (CausalNode::FsyncQueue, CausalNode::CloneDuration),
    (CausalNode::CacheMisses, CausalNode::PushP99),
    (CausalNode::CacheMisses, CausalNode::CloneDuration),
];

/// Outcome variable targeted by counterfactual diagnosis.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CausalOutcome {
    /// Foreground push p99 latency in microseconds.
    PushP99,
    /// Foreground clone duration in microseconds.
    CloneDuration,
}

impl CausalOutcome {
    /// Maps this outcome to its node in `G_fg`.
    #[must_use]
    pub const fn as_node(self) -> CausalNode {
        match self {
            Self::PushP99 => CausalNode::PushP99,
            Self::CloneDuration => CausalNode::CloneDuration,
        }
    }

    /// Canonical slug.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.as_node().as_str()
    }
}

/// Candidate read-only operator interventions evaluated via do-calculus.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum CausalIntervention {
    /// `do(shed_index_maint)`: shed or back off background index maintenance.
    ShedIndexMaint = 0,
    /// `do(shrink_combiner_window)`: shrink flat-combiner microbatch flush window.
    ShrinkCombinerWindow = 1,
    /// `do(flush_fguv1_async)`: decouple durable fsync batching pressure.
    FlushFguv1Async = 2,
    /// `do(switch_s3_fifo)`: switch object-decode cache to S3-FIFO scan-resistant eviction.
    SwitchS3Fifo = 3,
    /// `do(throttle_repair)`: throttle background LRC / RaptorQ repair and auto-checkpoint.
    ThrottleRepair = 4,
}

impl CausalIntervention {
    /// All five canonical operator interventions in deterministic tie-break order.
    pub const ALL: [Self; 5] = [
        Self::ShedIndexMaint,
        Self::ShrinkCombinerWindow,
        Self::FlushFguv1Async,
        Self::SwitchS3Fifo,
        Self::ThrottleRepair,
    ];

    /// Canonical do-calculus intervention name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ShedIndexMaint => "do(shed_index_maint)",
            Self::ShrinkCombinerWindow => "do(shrink_combiner_window)",
            Self::FlushFguv1Async => "do(flush_fguv1_async)",
            Self::SwitchS3Fifo => "do(switch_s3_fifo)",
            Self::ThrottleRepair => "do(throttle_repair)",
        }
    }

    /// Treatment node intervened to `0` (mitigated) by this action.
    #[must_use]
    pub const fn treatment_node(self) -> CausalNode {
        match self {
            Self::ShedIndexMaint => CausalNode::IndexMaintLoad,
            Self::ShrinkCombinerWindow => CausalNode::CombinerBatch,
            Self::FlushFguv1Async => CausalNode::FsyncQueue,
            Self::SwitchS3Fifo => CausalNode::CacheMisses,
            Self::ThrottleRepair => CausalNode::RepairLoad,
        }
    }

    /// Minimal parent-based backdoor adjustment set `Z` in `G_fg`, verified at
    /// runtime by [`SubsystemCausalDag::verify_backdoor_set`].
    #[must_use]
    pub const fn canonical_backdoor_mask(self) -> u16 {
        match self {
            Self::ShedIndexMaint | Self::ShrinkCombinerWindow | Self::ThrottleRepair => {
                CausalNode::ArrivalRate.bit() | CausalNode::RepoSize.bit()
            }
            Self::FlushFguv1Async => {
                CausalNode::CombinerBatch.bit()
                    | CausalNode::IndexMaintLoad.bit()
                    | CausalNode::RepairLoad.bit()
            }
            Self::SwitchS3Fifo => {
                CausalNode::ArrivalRate.bit()
                    | CausalNode::RepoSize.bit()
                    | CausalNode::PackWork.bit()
                    | CausalNode::IndexMaintLoad.bit()
            }
        }
    }

    /// Human-readable advisory operator hint (read-only; never auto-applied).
    #[must_use]
    pub const fn operator_hint(self) -> &'static str {
        match self {
            Self::ShedIndexMaint => {
                "Shed or rate-limit background IVM/index maintenance workers to relieve fsync and CPU contention."
            }
            Self::ShrinkCombinerWindow => {
                "Reduce flat-combiner microbatch flush window so foreground receives flush without artificial hold delay."
            }
            Self::FlushFguv1Async => {
                "Decouple non-authoritative background fsync pressure from the foreground authority commit path."
            }
            Self::SwitchS3Fifo => {
                "Enable `--cache-eviction s3-fifo` on `fg serve-http` to protect hot decode cache lines from scan pollution."
            }
            Self::ThrottleRepair => {
                "Throttle background LRC/RaptorQ repair and auto-checkpoint scheduling under foreground push load."
            }
        }
    }
}

/// Evaluation mode selected by the operator (`--causal-mode scm|associative`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CausalMode {
    /// Full Pearl backdoor adjustment via [`OffPolicyEvaluator`] with fail-closed fallback.
    Scm,
    /// Explicit rollback comparator: naive unadjusted associative contrast only.
    Associative,
}

impl CausalMode {
    /// Parses a CLI `--causal-mode` flag value.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "scm" => Some(Self::Scm),
            "associative" => Some(Self::Associative),
            _ => None,
        }
    }

    /// Canonical wire slug.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Scm => "scm",
            Self::Associative => "associative",
        }
    }
}

/// Report-level identifiability status emitted in JSON and Galaxy-Brain cards.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CausalIdentifiability {
    /// At least one active intervention passed DAG backdoor verification and
    /// [`OffPolicyEvaluator`] positivity + ESS gates.
    IdentifiedBackdoorIps,
    /// Causal attribution refused fail-closed (`n < min_samples` or zero active
    /// interventions satisfied positivity/ESS overlap); emitted associative-only hints.
    InsufficientOverlapAssociativeOnly,
    /// Operator explicitly requested `--causal-mode associative` rollback mode.
    AssociativeRollbackRequested,
}

impl CausalIdentifiability {
    /// Canonical JSON wire value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IdentifiedBackdoorIps => "identified_backdoor_ips",
            Self::InsufficientOverlapAssociativeOnly => "insufficient_overlap_associative_only",
            Self::AssociativeRollbackRequested => "associative_rollback_requested",
        }
    }
}

/// Executable structural causal DAG `G_fg` with bitmask adjacency and exact
/// Bayes-Ball d-separation verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubsystemCausalDag {
    children: [u16; CAUSAL_NODE_COUNT],
    parents: [u16; CAUSAL_NODE_COUNT],
    edge_count: usize,
}

impl SubsystemCausalDag {
    /// Constructs FrankenGit's canonical subsystem DAG `G_fg`.
    #[must_use]
    pub const fn canonical() -> Self {
        let mut children = [0u16; CAUSAL_NODE_COUNT];
        let mut parents = [0u16; CAUSAL_NODE_COUNT];
        let mut i = 0;
        while i < SUBSYSTEM_DAG_EDGES.len() {
            let (src, dst) = SUBSYSTEM_DAG_EDGES[i];
            children[src.index()] |= dst.bit();
            parents[dst.index()] |= src.bit();
            i += 1;
        }
        Self {
            children,
            parents,
            edge_count: SUBSYSTEM_DAG_EDGES.len(),
        }
    }

    /// Number of directed edges in this graph.
    #[must_use]
    pub const fn edge_count(&self) -> usize {
        self.edge_count
    }

    /// Outgoing child bitmask of `node`.
    #[must_use]
    pub const fn children_mask(&self, node: CausalNode) -> u16 {
        self.children[node.index()]
    }

    /// Incoming parent bitmask of `node`.
    #[must_use]
    pub const fn parents_mask(&self, node: CausalNode) -> u16 {
        self.parents[node.index()]
    }

    /// Verifies acyclicity via Kahn's topological sort over the 11-node bitmask graph.
    #[must_use]
    pub fn is_acyclic(&self) -> bool {
        let mut indegree = [0u8; CAUSAL_NODE_COUNT];
        for node in CausalNode::ALL {
            indegree[node.index()] =
                u8::try_from(self.parents[node.index()].count_ones()).unwrap_or(u8::MAX);
        }
        let mut visited_mask = 0u16;
        let mut visited_count = 0usize;
        loop {
            let mut progressed = false;
            for node in CausalNode::ALL {
                let bit = node.bit();
                if (visited_mask & bit) == 0 && indegree[node.index()] == 0 {
                    visited_mask |= bit;
                    visited_count += 1;
                    progressed = true;
                    let mut child_bits = self.children[node.index()];
                    while child_bits != 0 {
                        let c_idx = child_bits.trailing_zeros() as usize;
                        child_bits &= child_bits - 1;
                        indegree[c_idx] = indegree[c_idx].saturating_sub(1);
                    }
                }
            }
            if !progressed {
                break;
            }
        }
        visited_count == CAUSAL_NODE_COUNT
    }

    /// Returns `true` iff `candidate` is a strict directed descendant of `ancestor`.
    #[must_use]
    pub fn is_descendant(&self, ancestor: CausalNode, candidate: CausalNode) -> bool {
        if ancestor == candidate {
            return false;
        }
        let mut frontier = self.children[ancestor.index()];
        let mut visited = 0u16;
        while frontier != 0 {
            let idx = frontier.trailing_zeros() as usize;
            let bit = 1u16 << idx;
            frontier &= !bit;
            if (visited & bit) != 0 {
                continue;
            }
            visited |= bit;
            if idx == candidate.index() {
                return true;
            }
            frontier |= self.children[idx] & !visited;
        }
        false
    }

    /// Returns the mutilated graph `G_{\underline{X}}` obtained by removing all
    /// outgoing edges from `treatment`, along with the count of removed edges.
    #[must_use]
    pub fn mutilate_outgoing(&self, treatment: CausalNode) -> (Self, usize) {
        let mut mutilated = self.clone();
        let removed_children = mutilated.children[treatment.index()];
        let removed_count = removed_children.count_ones() as usize;
        mutilated.children[treatment.index()] = 0;
        let mut bits = removed_children;
        while bits != 0 {
            let c_idx = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            mutilated.parents[c_idx] &= !treatment.bit();
        }
        mutilated.edge_count = mutilated.edge_count.saturating_sub(removed_count);
        (mutilated, removed_count)
    }

    /// Exact Bayes-Ball d-separation test: returns `true` iff `x` and `y` have
    /// no active trail given conditioning set `z_mask`.
    #[must_use]
    pub fn d_separated(&self, x: CausalNode, y: CausalNode, z_mask: u16) -> bool {
        if x == y {
            return false;
        }
        // Phase 1: compute ancestors(Z) including Z itself for collider activation.
        let mut ancestors_of_z = z_mask;
        let mut frontier = z_mask;
        while frontier != 0 {
            let idx = frontier.trailing_zeros() as usize;
            let bit = 1u16 << idx;
            frontier &= !bit;
            let new_parents = self.parents[idx] & !ancestors_of_z;
            ancestors_of_z |= new_parents;
            frontier |= new_parents;
        }

        // Phase 2: BFS over (node, direction) states.
        // direction 0 = entered from child (moving UP); direction 1 = entered from parent (moving DOWN).
        let mut visited = [[false; 2]; CAUSAL_NODE_COUNT];
        let mut queue = [(0usize, 0usize); CAUSAL_NODE_COUNT * 2];
        let mut head = 0usize;
        let mut tail = 0usize;

        // Start trails leaving x both upward (to parents) and downward (to children).
        visited[x.index()][0] = true;
        queue[tail] = (x.index(), 0);
        tail += 1;
        visited[x.index()][1] = true;
        queue[tail] = (x.index(), 1);
        tail += 1;

        while head < tail {
            let (u_idx, dir) = queue[head];
            head += 1;
            if u_idx == y.index() {
                return false;
            }
            let u_bit = 1u16 << u_idx;
            let in_z = (z_mask & u_bit) != 0;

            if dir == 0 {
                // Entered from child (or starting up from x):
                // Passes through non-conditioned node to parents (chain/up) and children (fork).
                if !in_z {
                    let mut p_bits = self.parents[u_idx];
                    while p_bits != 0 {
                        let p_idx = p_bits.trailing_zeros() as usize;
                        p_bits &= p_bits - 1;
                        if !visited[p_idx][0] {
                            visited[p_idx][0] = true;
                            queue[tail] = (p_idx, 0);
                            tail += 1;
                        }
                    }
                    let mut c_bits = self.children[u_idx];
                    while c_bits != 0 {
                        let c_idx = c_bits.trailing_zeros() as usize;
                        c_bits &= c_bits - 1;
                        if !visited[c_idx][1] {
                            visited[c_idx][1] = true;
                            queue[tail] = (c_idx, 1);
                            tail += 1;
                        }
                    }
                }
            } else {
                // Entered from parent (moving down):
                // Passes down through non-conditioned node (chain).
                if !in_z {
                    let mut c_bits = self.children[u_idx];
                    while c_bits != 0 {
                        let c_idx = c_bits.trailing_zeros() as usize;
                        c_bits &= c_bits - 1;
                        if !visited[c_idx][1] {
                            visited[c_idx][1] = true;
                            queue[tail] = (c_idx, 1);
                            tail += 1;
                        }
                    }
                }
                // Bounces up at an active collider (node in Z or ancestor of Z).
                if (ancestors_of_z & u_bit) != 0 {
                    let mut p_bits = self.parents[u_idx];
                    while p_bits != 0 {
                        let p_idx = p_bits.trailing_zeros() as usize;
                        p_bits &= p_bits - 1;
                        if !visited[p_idx][0] {
                            visited[p_idx][0] = true;
                            queue[tail] = (p_idx, 0);
                            tail += 1;
                        }
                    }
                }
            }
        }
        true
    }

    /// Verifies Pearl's backdoor criterion for adjustment set `z_mask` relative
    /// to `(treatment, outcome)`:
    ///
    /// 1. `G_fg` is acyclic.
    /// 2. No node in `Z` is `treatment`, `outcome`, or a descendant of `treatment`.
    /// 3. `Z` d-separates `treatment` from `outcome` in the mutilated graph `G_{\underline{X}}`.
    ///
    /// # Errors
    ///
    /// Returns [`CausalScmRefusal`] if any backdoor condition fails.
    pub fn verify_backdoor_set(
        &self,
        treatment: CausalNode,
        outcome: CausalOutcome,
        z_mask: u16,
    ) -> Result<BackdoorCertificate, CausalScmRefusal> {
        if !self.is_acyclic() {
            return Err(CausalScmRefusal::CyclicDag);
        }
        let outcome_node = outcome.as_node();
        if (z_mask & treatment.bit()) != 0 || (z_mask & outcome_node.bit()) != 0 {
            return Err(CausalScmRefusal::BackdoorContainsTreatmentOrOutcome {
                treatment,
                outcome,
            });
        }
        for node in CausalNode::ALL {
            if (z_mask & node.bit()) != 0 && self.is_descendant(treatment, node) {
                return Err(CausalScmRefusal::BackdoorContainsDescendant {
                    treatment,
                    descendant: node,
                });
            }
        }
        let (mutilated, removed_edges) = self.mutilate_outgoing(treatment);
        if !mutilated.d_separated(treatment, outcome_node, z_mask) {
            return Err(CausalScmRefusal::BackdoorPathUnblocked {
                treatment,
                outcome,
                adjustment_mask: z_mask,
            });
        }
        Ok(BackdoorCertificate {
            treatment,
            outcome,
            adjustment_mask: z_mask,
            mutilated_edges_removed: removed_edges,
            verified: true,
        })
    }
}

/// Proof certificate confirming Pearl's backdoor criterion on `G_{\underline{X}}`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackdoorCertificate {
    /// Treatment node `X`.
    pub treatment: CausalNode,
    /// Outcome node `Y`.
    pub outcome: CausalOutcome,
    /// Verified adjustment set `Z` bitmask.
    pub adjustment_mask: u16,
    /// Outgoing edges removed from `treatment` to form `G_{\underline{X}}`.
    pub mutilated_edges_removed: usize,
    /// True iff all three backdoor conditions passed.
    pub verified: bool,
}

impl BackdoorCertificate {
    /// Canonical ordered list of adjustment-set node slugs.
    #[must_use]
    pub fn adjustment_nodes(self) -> Vec<&'static str> {
        CausalNode::ALL
            .into_iter()
            .filter(|node| (self.adjustment_mask & node.bit()) != 0)
            .map(CausalNode::as_str)
            .collect()
    }
}

/// Compact bitset of active (`= 1`) binary non-outcome DAG nodes for one
/// [`CausalObservation`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CausalNodeSignals(u16);

impl CausalNodeSignals {
    /// Empty signal set (all non-outcome nodes inactive).
    pub const EMPTY: Self = Self(0);

    /// Returns the raw bitmask keyed by [`CausalNode::bit`].
    #[must_use]
    pub const fn mask(self) -> u16 {
        self.0
    }

    /// Returns whether `node` is active (`= 1`) in this signal set.
    #[must_use]
    pub const fn contains(self, node: CausalNode) -> bool {
        (self.0 & node.bit()) != 0
    }

    /// Returns a copy of `self` with `node` set to `active`.
    #[must_use]
    pub const fn with(self, node: CausalNode, active: bool) -> Self {
        if active {
            Self(self.0 | node.bit())
        } else {
            Self(self.0 & !node.bit())
        }
    }

    /// Mutates the bit for `node` to `active`.
    pub const fn set(&mut self, node: CausalNode, active: bool) {
        if active {
            self.0 |= node.bit();
        } else {
            self.0 &= !node.bit();
        }
    }
}

/// One integer telemetry observation row fed to the causal SCM engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CausalObservation {
    /// Monotonic sequence number in the evidence ledger.
    pub seq: u64,
    /// Active (`= 1`) binary states of non-outcome DAG nodes (`ArrivalRate`,
    /// `RepoSize`, `PackWork`, `CombinerBatch`, `IndexMaintLoad`, `RepairLoad`,
    /// `CpuPressure`, `FsyncQueue`, `CacheMisses`).
    pub active_nodes: CausalNodeSignals,
    /// Observed foreground push p99 latency in microseconds.
    pub push_p99_us: i64,
    /// Observed foreground clone duration in microseconds.
    pub clone_duration_us: i64,
    /// Observed cellular sheaf `H^1` obstruction rank (`ryafl`).
    pub sheaf_obstruction_rank: u32,
    /// Observed Lyapunov background-throttle events (`3a9ci`).
    pub lyapunov_throttled_background: u64,
    /// Observed `fgit-witness` CAS retry count (`3a9ci`).
    pub cas_retries: u64,
}

impl CausalObservation {
    /// Returns the binary state (`false = 0`, `true = 1`) of any DAG node.
    #[must_use]
    pub const fn node_active(self, node: CausalNode) -> bool {
        match node {
            CausalNode::PushP99 => self.push_p99_us > 0,
            CausalNode::CloneDuration => self.clone_duration_us > 0,
            other => self.active_nodes.contains(other),
        }
    }

    /// Returns the observed integer outcome in microseconds.
    #[must_use]
    pub const fn outcome_us(self, outcome: CausalOutcome) -> i64 {
        match outcome {
            CausalOutcome::PushP99 => self.push_p99_us,
            CausalOutcome::CloneDuration => self.clone_duration_us,
        }
    }

    /// Encodes the exact backdoor stratum `Z = z` as a canonical `u16` bitmask.
    #[must_use]
    pub fn stratum_key(self, z_mask: u16) -> u16 {
        let mut key = 0u16;
        for node in CausalNode::ALL {
            let bit = node.bit();
            if (z_mask & bit) != 0 && self.node_active(node) {
                key |= bit;
            }
        }
        key
    }
}

/// Configuration for [`diagnose_causal_latency`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CausalScmConfig {
    /// Off-policy evaluator support and ESS gate configuration.
    pub ope_config: OffPolicyConfig,
    /// Minimum observations required before admitting causal claims (`>= 1`).
    pub min_samples: usize,
    /// Outcome metric (`PushP99` or `CloneDuration`).
    pub outcome: CausalOutcome,
    /// Causal SCM vs explicit associative rollback mode.
    pub mode: CausalMode,
}

impl Default for CausalScmConfig {
    fn default() -> Self {
        Self {
            ope_config: OffPolicyConfig {
                min_behavior_parts_per_million: DEFAULT_CAUSAL_MIN_BEHAVIOR_PPM,
                max_behavior_parts_per_million: DEFAULT_CAUSAL_MAX_BEHAVIOR_PPM,
                min_effective_sample_size: DEFAULT_CAUSAL_MIN_ESS,
            },
            min_samples: DEFAULT_CAUSAL_MIN_SAMPLES,
            outcome: CausalOutcome::PushP99,
            mode: CausalMode::Scm,
        }
    }
}

/// Typed fail-closed refusals from causal SCM setup, verification, or ledger parsing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CausalScmRefusal {
    /// Underlying [`OffPolicyEvaluator`] rejected its gate configuration.
    InvalidOpeConfig(OpeAssumptionFailure),
    /// Configured `min_samples` was zero.
    MinSamplesZero,
    /// Observation batch exceeded [`MAX_CAUSAL_OBSERVATIONS`].
    ObservationBudgetExceeded { observed: usize, limit: usize },
    /// Ledger file exceeded [`MAX_CAUSAL_LEDGER_BYTES`].
    LedgerBytesExceeded { observed: usize, limit: usize },
    /// Subsystem DAG failed acyclicity verification.
    CyclicDag,
    /// Backdoor adjustment set illegally included the treatment or outcome node.
    BackdoorContainsTreatmentOrOutcome {
        treatment: CausalNode,
        outcome: CausalOutcome,
    },
    /// Backdoor adjustment set illegally conditioned on a descendant of treatment.
    BackdoorContainsDescendant {
        treatment: CausalNode,
        descendant: CausalNode,
    },
    /// Backdoor adjustment set failed to d-separate treatment and outcome in `G_{\underline{X}}`.
    BackdoorPathUnblocked {
        treatment: CausalNode,
        outcome: CausalOutcome,
        adjustment_mask: u16,
    },
    /// Malformed NDJSON line in an evidence ledger.
    MalformedLedgerLine { line: usize, reason: &'static str },
    /// Checked integer accumulation overflowed while summarizing observations.
    ArithmeticOverflow,
}

impl fmt::Display for CausalScmRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidOpeConfig(err) => write!(f, "invalid off-policy config: {err:?}"),
            Self::MinSamplesZero => f.write_str("causal min_samples must be at least 1"),
            Self::ObservationBudgetExceeded { observed, limit } => write!(
                f,
                "causal observation budget exceeded: observed {observed} > limit {limit}"
            ),
            Self::LedgerBytesExceeded { observed, limit } => write!(
                f,
                "causal evidence ledger byte budget exceeded: observed {observed} > limit {limit}"
            ),
            Self::CyclicDag => f.write_str("subsystem causal DAG failed acyclicity verification"),
            Self::BackdoorContainsTreatmentOrOutcome { treatment, outcome } => write!(
                f,
                "backdoor adjustment set illegally contains treatment {} or outcome {}",
                treatment.as_str(),
                outcome.as_str()
            ),
            Self::BackdoorContainsDescendant {
                treatment,
                descendant,
            } => write!(
                f,
                "backdoor adjustment set contains descendant {} of treatment {}",
                descendant.as_str(),
                treatment.as_str()
            ),
            Self::BackdoorPathUnblocked {
                treatment,
                outcome,
                adjustment_mask,
            } => write!(
                f,
                "backdoor path unblocked for {} -> {} under mask {adjustment_mask:#06x}",
                treatment.as_str(),
                outcome.as_str()
            ),
            Self::MalformedLedgerLine { line, reason } => {
                write!(f, "malformed causal evidence ledger line {line}: {reason}")
            }
            Self::ArithmeticOverflow => f.write_str("checked integer overflow in causal estimator"),
        }
    }
}

impl std::error::Error for CausalScmRefusal {}

/// Per-intervention identifiability outcome from [`OffPolicyEvaluator`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterventionStatus {
    /// Passed DAG backdoor verification AND [`OffPolicyEvaluator`] support + ESS gates.
    Identified,
    /// Stressor was inactive (`X = 0`) in every sample; zero recovery from shedding it.
    InactiveStressor,
    /// Active stressor failed [`OffPolicyEvaluator`] positivity, ESS, or accumulator gate.
    InsufficientOverlap(OpeRefusal),
    /// Evaluated strictly in `--causal-mode associative` rollback comparator mode.
    AssociativeOnly,
}

impl InterventionStatus {
    /// Canonical JSON status string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Identified => "identified",
            Self::InactiveStressor => "inactive_stressor",
            Self::InsufficientOverlap(_) => "insufficient_overlap",
            Self::AssociativeOnly => "associative_only",
        }
    }
}

/// Ranked counterfactual evaluation for one candidate operator intervention `do(a)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterventionEstimate {
    /// Candidate operator intervention.
    pub intervention: CausalIntervention,
    /// Identifiability status from backdoor + [`OffPolicyEvaluator`] gates.
    pub status: InterventionStatus,
    /// Verified Pearl backdoor certificate in `G_fg`.
    pub backdoor: BackdoorCertificate,
    /// Estimated counterfactual recovery `E[Y] - E[Y | do(X = 0)]` in microseconds.
    /// Zero when `status` is `InactiveStressor` or `InsufficientOverlap`; equals
    /// `associative_delta_us` only when `CausalMode::Associative` was explicitly selected.
    pub delta_p99_us: i64,
    /// Estimated counterfactual outcome `E[Y | do(X = 0)]` in microseconds when identified.
    pub counterfactual_p99_us: Option<i64>,
    /// Estimated average treatment effect `E[Y | do(X = 1)] - E[Y | do(X = 0)]` when identified.
    pub ate_us: Option<i64>,
    /// Naive unadjusted associative delta `E[Y] - E[Y | X = 0]` (microseconds) for comparison.
    pub associative_delta_us: i64,
    /// Naive unadjusted associative contrast `E[Y | X = 1] - E[Y | X = 0]` (microseconds).
    pub associative_contrast_us: i64,
    /// Effective sample size achieved by [`OffPolicyEvaluator`] (`do(X = 0)`), if identified.
    pub effective_sample_size: u64,
    /// Number of observed strata for this backdoor adjustment set.
    pub strata_count: u32,
    /// Number of samples where the treatment stressor was active (`X = 1`).
    pub active_samples: u32,
    /// Number of samples where the treatment stressor was inactive (`X = 0`).
    pub inactive_samples: u32,
    /// Explicit refusal tag from [`OffPolicyEvaluator`], if causal identification failed.
    pub ope_refusal: Option<&'static str>,
}

/// Complete read-only Causal SCM Counterfactual Latency Diagnosis report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CausalDiagnosisReport {
    /// Schema identifier (`frankengit.causal-scm-diagnosis.v1`).
    pub schema: &'static str,
    /// Requested evaluation mode (`scm` or `associative`).
    pub causal_mode: CausalMode,
    /// Outcome metric analyzed (`push_p99` or `clone_duration`).
    pub outcome: CausalOutcome,
    /// Report-level identifiability outcome.
    pub causal_identifiability: CausalIdentifiability,
    /// True iff causal attribution fell back to associative-only (insufficient overlap or explicit rollback).
    pub fallback_triggered: bool,
    /// Strictly read-only advisory invariant (`always false`).
    pub auto_repaired: bool,
    /// Number of telemetry observations analyzed.
    pub samples: usize,
    /// Minimum required samples configured.
    pub min_samples: usize,
    /// Observed factual mean outcome `E_hat[Y]` in microseconds.
    pub observed_mean_p99_us: i64,
    /// Number of directed edges verified in `G_fg`.
    pub dag_edges: usize,
    /// Count of candidate interventions with verified backdoor certificates (`5`).
    pub backdoor_verified_count: usize,
    /// Count of interventions identified via [`OffPolicyEvaluator`].
    pub identified_count: usize,
    /// Count of active interventions refused by [`OffPolicyEvaluator`] positivity/ESS gates.
    pub ope_refusal_count: usize,
    /// Maximum cellular sheaf `H^1` obstruction rank observed in the ledger.
    pub max_sheaf_obstruction_rank: u32,
    /// Total Lyapunov background-throttling events recorded in the ledger.
    pub total_lyapunov_throttled_background: u64,
    /// Total `fgit-witness` CAS retry events recorded in the ledger.
    pub total_cas_retries: u64,
    /// Ranked candidate interventions (best recovery first; deterministic tie-breaks).
    pub ranked_interventions: Vec<InterventionEstimate>,
    /// Canonical SHA-256 commitment over all semantic fields of this report.
    pub report_sha256: String,
}

impl CausalDiagnosisReport {
    /// Top-ranked candidate intervention (`ranked_interventions[0]`).
    #[must_use]
    pub fn top_intervention(&self) -> Option<&InterventionEstimate> {
        self.ranked_interventions.first()
    }

    /// Canonical deterministic JSON representation (integer-only, sorted semantics).
    #[must_use]
    pub fn to_canonical_json(&self) -> String {
        let mut out = String::with_capacity(2048);
        self.write_json_body(&mut out, true);
        out
    }

    fn write_json_body(&self, out: &mut String, include_digest: bool) {
        let top_name = self
            .top_intervention()
            .map_or("none", |entry| entry.intervention.as_str());
        let top_delta = self
            .top_intervention()
            .map_or(0, |entry| entry.delta_p99_us);
        let _ = write!(
            out,
            "{{\"schema\":\"{}\",\"causal_mode\":\"{}\",\"outcome\":\"{}\",\"causal_identifiability\":\"{}\",\"fallback_triggered\":{},\"auto_repaired\":{},\"samples\":{},\"min_samples\":{},\"observed_mean_p99_us\":{},\"dag_edges\":{},\"backdoor_verified_count\":{},\"identified_count\":{},\"ope_refusal_count\":{},\"max_sheaf_obstruction_rank\":{},\"total_lyapunov_throttled_background\":{},\"total_cas_retries\":{},\"top_intervention\":\"{}\",\"top_delta_p99_us\":{},\"ranked_interventions\":[",
            self.schema,
            self.causal_mode.as_str(),
            self.outcome.as_str(),
            self.causal_identifiability.as_str(),
            self.fallback_triggered,
            self.auto_repaired,
            self.samples,
            self.min_samples,
            self.observed_mean_p99_us,
            self.dag_edges,
            self.backdoor_verified_count,
            self.identified_count,
            self.ope_refusal_count,
            self.max_sheaf_obstruction_rank,
            self.total_lyapunov_throttled_background,
            self.total_cas_retries,
            top_name,
            top_delta,
        );
        for (idx, item) in self.ranked_interventions.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "{{\"rank\":{},\"intervention\":\"{}\",\"treatment_node\":\"{}\",\"status\":\"{}\",\"delta_p99_us\":{},\"counterfactual_p99_us\":{},\"ate_us\":{},\"associative_delta_us\":{},\"associative_contrast_us\":{},\"effective_sample_size\":{},\"strata_count\":{},\"active_samples\":{},\"inactive_samples\":{},\"backdoor_verified\":{},\"mutilated_edges_removed\":{},\"adjustment_set\":[",
                idx + 1,
                item.intervention.as_str(),
                item.backdoor.treatment.as_str(),
                item.status.as_str(),
                item.delta_p99_us,
                option_i64_json(item.counterfactual_p99_us),
                option_i64_json(item.ate_us),
                item.associative_delta_us,
                item.associative_contrast_us,
                item.effective_sample_size,
                item.strata_count,
                item.active_samples,
                item.inactive_samples,
                item.backdoor.verified,
                item.backdoor.mutilated_edges_removed,
            );
            for (n_idx, node_name) in item.backdoor.adjustment_nodes().iter().enumerate() {
                if n_idx > 0 {
                    out.push(',');
                }
                let _ = write!(out, "\"{node_name}\"");
            }
            out.push_str("],\"ope_refusal\":");
            match item.ope_refusal {
                Some(tag) => {
                    let _ = write!(out, "\"{tag}\"");
                }
                None => out.push_str("null"),
            }
            out.push_str(",\"operator_hint\":\"");
            out.push_str(item.intervention.operator_hint());
            out.push_str("\"}");
        }
        out.push(']');
        if include_digest {
            let _ = write!(out, ",\"report_sha256\":\"{}\"", self.report_sha256);
        }
        out.push('}');
    }
}

fn option_i64_json(value: Option<i64>) -> String {
    value.map_or_else(|| "null".to_owned(), |v| v.to_string())
}

const fn ope_refusal_tag(refusal: OpeRefusal) -> &'static str {
    match refusal {
        OpeRefusal::Empty => "empty",
        OpeRefusal::OutsideSupport { .. } => "outside_support",
        OpeRefusal::TargetAboveOne { .. } => "target_above_one",
        OpeRefusal::EffectiveSampleTooSmall { .. } => "effective_sample_too_small",
        OpeRefusal::AccumulatorOverflow => "accumulator_overflow",
        OpeRefusal::ZeroTotalWeight => "zero_total_weight",
    }
}

#[derive(Clone, Copy, Default)]
struct StratumCounts {
    total: u64,
    ctrl: u64,
    trt: u64,
}

/// Evaluates counterfactual latency recovery `Delta_p99_us(do(a))` for all five
/// candidate FrankenGit operator interventions using Pearl's backdoor criterion
/// and [`OffPolicyEvaluator`].
///
/// # Errors
///
/// Refuses invalid [`OffPolicyConfig`], zero `min_samples`, excessive batch
/// sizes, DAG verification failures, or checked arithmetic overflow. Runtime
/// positivity / ESS / small-sample failures are NOT fatal errors — they trigger
/// deterministic fail-closed fallback to
/// [`CausalIdentifiability::InsufficientOverlapAssociativeOnly`].
pub fn diagnose_causal_latency(
    observations: &[CausalObservation],
    config: CausalScmConfig,
) -> Result<CausalDiagnosisReport, CausalScmRefusal> {
    let evaluator =
        OffPolicyEvaluator::new(config.ope_config).map_err(CausalScmRefusal::InvalidOpeConfig)?;
    if config.min_samples == 0 {
        return Err(CausalScmRefusal::MinSamplesZero);
    }
    if observations.len() > MAX_CAUSAL_OBSERVATIONS {
        return Err(CausalScmRefusal::ObservationBudgetExceeded {
            observed: observations.len(),
            limit: MAX_CAUSAL_OBSERVATIONS,
        });
    }

    let dag = SubsystemCausalDag::canonical();
    let mut sum_outcome: i128 = 0;
    let mut max_sheaf_rank: u32 = 0;
    let mut total_lyapunov_throttled: u64 = 0;
    let mut total_cas_retries: u64 = 0;

    for obs in observations {
        sum_outcome = sum_outcome
            .checked_add(i128::from(obs.outcome_us(config.outcome)))
            .ok_or(CausalScmRefusal::ArithmeticOverflow)?;
        if obs.sheaf_obstruction_rank > max_sheaf_rank {
            max_sheaf_rank = obs.sheaf_obstruction_rank;
        }
        total_lyapunov_throttled =
            total_lyapunov_throttled.saturating_add(obs.lyapunov_throttled_background);
        total_cas_retries = total_cas_retries.saturating_add(obs.cas_retries);
    }

    let observed_mean_p99_us = if observations.is_empty() {
        0
    } else {
        let denom =
            i128::try_from(observations.len()).map_err(|_| CausalScmRefusal::ArithmeticOverflow)?;
        i64::try_from(sum_outcome / denom).map_err(|_| CausalScmRefusal::ArithmeticOverflow)?
    };

    let sample_floor_met = observations.len() >= config.min_samples;
    let mut ranked = Vec::with_capacity(CausalIntervention::ALL.len());
    let mut identified_count = 0usize;
    let mut ope_refusal_count = 0usize;

    for intervention in CausalIntervention::ALL {
        let treatment = intervention.treatment_node();
        let z_mask = intervention.canonical_backdoor_mask();
        let backdoor = dag.verify_backdoor_set(treatment, config.outcome, z_mask)?;

        let mut strata: BTreeMap<u16, StratumCounts> = BTreeMap::new();
        let mut active_count: u64 = 0;
        let mut inactive_count: u64 = 0;
        let mut sum_active: i128 = 0;
        let mut sum_inactive: i128 = 0;

        for obs in observations {
            let y = obs.outcome_us(config.outcome);
            let is_active = obs.node_active(treatment);
            let key = obs.stratum_key(z_mask);
            let entry = strata.entry(key).or_default();
            entry.total = entry
                .total
                .checked_add(1)
                .ok_or(CausalScmRefusal::ArithmeticOverflow)?;
            if is_active {
                entry.trt = entry
                    .trt
                    .checked_add(1)
                    .ok_or(CausalScmRefusal::ArithmeticOverflow)?;
                active_count = active_count
                    .checked_add(1)
                    .ok_or(CausalScmRefusal::ArithmeticOverflow)?;
                sum_active = sum_active
                    .checked_add(i128::from(y))
                    .ok_or(CausalScmRefusal::ArithmeticOverflow)?;
            } else {
                entry.ctrl = entry
                    .ctrl
                    .checked_add(1)
                    .ok_or(CausalScmRefusal::ArithmeticOverflow)?;
                inactive_count = inactive_count
                    .checked_add(1)
                    .ok_or(CausalScmRefusal::ArithmeticOverflow)?;
                sum_inactive = sum_inactive
                    .checked_add(i128::from(y))
                    .ok_or(CausalScmRefusal::ArithmeticOverflow)?;
            }
        }

        let (associative_delta_us, associative_contrast_us) =
            if active_count > 0 && inactive_count > 0 {
                let mean_active = i64::try_from(sum_active / i128::from(active_count)).unwrap_or(0);
                let mean_inactive =
                    i64::try_from(sum_inactive / i128::from(inactive_count)).unwrap_or(0);
                (
                    observed_mean_p99_us.saturating_sub(mean_inactive),
                    mean_active.saturating_sub(mean_inactive),
                )
            } else {
                (0, 0)
            };

        let strata_count = u32::try_from(strata.len()).unwrap_or(u32::MAX);
        let active_u32 = u32::try_from(active_count).unwrap_or(u32::MAX);
        let inactive_u32 = u32::try_from(inactive_count).unwrap_or(u32::MAX);

        if config.mode == CausalMode::Associative {
            ranked.push(InterventionEstimate {
                intervention,
                status: InterventionStatus::AssociativeOnly,
                backdoor,
                delta_p99_us: associative_delta_us,
                counterfactual_p99_us: None,
                ate_us: None,
                associative_delta_us,
                associative_contrast_us,
                effective_sample_size: 0,
                strata_count,
                active_samples: active_u32,
                inactive_samples: inactive_u32,
                ope_refusal: None,
            });
            continue;
        }

        if observations.is_empty() {
            ope_refusal_count += 1;
            ranked.push(InterventionEstimate {
                intervention,
                status: InterventionStatus::InsufficientOverlap(OpeRefusal::Empty),
                backdoor,
                delta_p99_us: 0,
                counterfactual_p99_us: None,
                ate_us: None,
                associative_delta_us,
                associative_contrast_us,
                effective_sample_size: 0,
                strata_count,
                active_samples: active_u32,
                inactive_samples: inactive_u32,
                ope_refusal: Some(ope_refusal_tag(OpeRefusal::Empty)),
            });
            continue;
        }

        if active_count == 0 {
            ranked.push(InterventionEstimate {
                intervention,
                status: InterventionStatus::InactiveStressor,
                backdoor,
                delta_p99_us: 0,
                counterfactual_p99_us: Some(observed_mean_p99_us),
                ate_us: Some(0),
                associative_delta_us: 0,
                associative_contrast_us: 0,
                effective_sample_size: 0,
                strata_count,
                active_samples: 0,
                inactive_samples: inactive_u32,
                ope_refusal: None,
            });
            continue;
        }

        // Build exact backdoor-stratified LoggedSample batches for BOTH
        // do(X = 0) (mitigated counterfactual) and do(X = 1) (active counterfactual)
        // and evaluate them strictly through existing OffPolicyEvaluator.
        let mut do_zero_samples = Vec::with_capacity(observations.len());
        let mut do_one_samples = Vec::with_capacity(observations.len());

        for obs in observations {
            let key = obs.stratum_key(z_mask);
            let counts = strata[&key];
            let e_ctrl_ppm = u32::try_from(counts.ctrl * CAUSAL_PPM_SCALE / counts.total)
                .unwrap_or(CAUSAL_PPM_SCALE as u32);
            let e_trt_ppm = u32::try_from(counts.trt * CAUSAL_PPM_SCALE / counts.total)
                .unwrap_or(CAUSAL_PPM_SCALE as u32);
            let reward = obs.outcome_us(config.outcome);
            if obs.node_active(treatment) {
                do_zero_samples.push(LoggedSample {
                    behavior_parts_per_million: e_trt_ppm,
                    target_parts_per_million: 0,
                    reward,
                });
                do_one_samples.push(LoggedSample {
                    behavior_parts_per_million: e_trt_ppm,
                    target_parts_per_million: CAUSAL_PPM_SCALE as u32,
                    reward,
                });
            } else {
                do_zero_samples.push(LoggedSample {
                    behavior_parts_per_million: e_ctrl_ppm,
                    target_parts_per_million: CAUSAL_PPM_SCALE as u32,
                    reward,
                });
                do_one_samples.push(LoggedSample {
                    behavior_parts_per_million: e_ctrl_ppm,
                    target_parts_per_million: 0,
                    reward,
                });
            }
        }

        let eval_zero = evaluator.evaluate(&do_zero_samples);
        let eval_one = evaluator.evaluate(&do_one_samples);

        match (sample_floor_met, eval_zero, eval_one) {
            (true, Ok(est_zero), Ok(est_one)) => {
                identified_count += 1;
                let delta_p99_us = observed_mean_p99_us.saturating_sub(est_zero.value);
                let ate_us = est_one.value.saturating_sub(est_zero.value);
                ranked.push(InterventionEstimate {
                    intervention,
                    status: InterventionStatus::Identified,
                    backdoor,
                    delta_p99_us,
                    counterfactual_p99_us: Some(est_zero.value),
                    ate_us: Some(ate_us),
                    associative_delta_us,
                    associative_contrast_us,
                    effective_sample_size: est_zero
                        .effective_sample_size
                        .min(est_one.effective_sample_size),
                    strata_count,
                    active_samples: active_u32,
                    inactive_samples: inactive_u32,
                    ope_refusal: None,
                });
            }
            (false, Ok(est_zero), Ok(_)) => {
                let refusal = OpeRefusal::EffectiveSampleTooSmall {
                    effective: est_zero.effective_sample_size,
                    required: u32::try_from(config.min_samples).unwrap_or(u32::MAX),
                };
                ope_refusal_count += 1;
                ranked.push(InterventionEstimate {
                    intervention,
                    status: InterventionStatus::InsufficientOverlap(refusal),
                    backdoor,
                    delta_p99_us: 0,
                    counterfactual_p99_us: None,
                    ate_us: None,
                    associative_delta_us,
                    associative_contrast_us,
                    effective_sample_size: est_zero.effective_sample_size,
                    strata_count,
                    active_samples: active_u32,
                    inactive_samples: inactive_u32,
                    ope_refusal: Some(ope_refusal_tag(refusal)),
                });
            }
            (_, Err(refusal), _) | (_, Ok(_), Err(refusal)) => {
                ope_refusal_count += 1;
                ranked.push(InterventionEstimate {
                    intervention,
                    status: InterventionStatus::InsufficientOverlap(refusal),
                    backdoor,
                    delta_p99_us: 0,
                    counterfactual_p99_us: None,
                    ate_us: None,
                    associative_delta_us,
                    associative_contrast_us,
                    effective_sample_size: 0,
                    strata_count,
                    active_samples: active_u32,
                    inactive_samples: inactive_u32,
                    ope_refusal: Some(ope_refusal_tag(refusal)),
                });
            }
        }
    }

    let (causal_identifiability, fallback_triggered) = match config.mode {
        CausalMode::Associative => (CausalIdentifiability::AssociativeRollbackRequested, true),
        CausalMode::Scm => {
            if sample_floor_met && identified_count > 0 {
                (CausalIdentifiability::IdentifiedBackdoorIps, false)
            } else {
                (
                    CausalIdentifiability::InsufficientOverlapAssociativeOnly,
                    true,
                )
            }
        }
    };

    // Deterministic closed tie-break ordering:
    // - When causally identified: Identified interventions first by descending
    //   counterfactual `delta_p99_us`, then descending `effective_sample_size`,
    //   then canonical intervention ordinal.
    // - When associative rollback or insufficient-overlap fallback: sort by
    //   descending `associative_delta_us`, then descending `associative_contrast_us`,
    //   then canonical intervention ordinal (never claiming causal deltas).
    if causal_identifiability == CausalIdentifiability::IdentifiedBackdoorIps {
        ranked.sort_by(|a, b| {
            let a_prio: u8 = match a.status {
                InterventionStatus::Identified => 0,
                InterventionStatus::InactiveStressor => 1,
                InterventionStatus::InsufficientOverlap(_)
                | InterventionStatus::AssociativeOnly => 2,
            };
            let b_prio: u8 = match b.status {
                InterventionStatus::Identified => 0,
                InterventionStatus::InactiveStressor => 1,
                InterventionStatus::InsufficientOverlap(_)
                | InterventionStatus::AssociativeOnly => 2,
            };
            a_prio
                .cmp(&b_prio)
                .then_with(|| b.delta_p99_us.cmp(&a.delta_p99_us))
                .then_with(|| b.effective_sample_size.cmp(&a.effective_sample_size))
                .then_with(|| a.intervention.cmp(&b.intervention))
        });
    } else {
        ranked.sort_by(|a, b| {
            b.associative_delta_us
                .cmp(&a.associative_delta_us)
                .then_with(|| b.associative_contrast_us.cmp(&a.associative_contrast_us))
                .then_with(|| a.intervention.cmp(&b.intervention))
        });
    }

    let mut report = CausalDiagnosisReport {
        schema: CAUSAL_DIAGNOSIS_SCHEMA,
        causal_mode: config.mode,
        outcome: config.outcome,
        causal_identifiability,
        fallback_triggered,
        auto_repaired: false,
        samples: observations.len(),
        min_samples: config.min_samples,
        observed_mean_p99_us,
        dag_edges: dag.edge_count(),
        backdoor_verified_count: CausalIntervention::ALL.len(),
        identified_count,
        ope_refusal_count,
        max_sheaf_obstruction_rank: max_sheaf_rank,
        total_lyapunov_throttled_background: total_lyapunov_throttled,
        total_cas_retries,
        ranked_interventions: ranked,
        report_sha256: String::new(),
    };

    let mut preimage = String::with_capacity(2048);
    preimage.push_str("frankengit/causal-scm-diagnosis/v1\0");
    report.write_json_body(&mut preimage, false);
    report.report_sha256 = encode_sha256_hex(&sha256_digest(preimage.as_bytes()));
    Ok(report)
}

fn encode_sha256_hex(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Parses a bounded flat-JSON NDJSON evidence ledger of [`CausalObservation`]
/// records with zero external JSON parser dependencies.
///
/// Blank lines are skipped. Each non-empty line must be a flat JSON object
/// carrying integer/boolean fields (`push_p99_us` is required; omitted
/// indicators default to `false`/`0`).
///
/// # Errors
///
/// Refuses oversized ledgers, excess record counts, or malformed JSON lines.
pub fn parse_causal_observations_ndjson(
    raw: &str,
) -> Result<Vec<CausalObservation>, CausalScmRefusal> {
    if raw.len() > MAX_CAUSAL_LEDGER_BYTES {
        return Err(CausalScmRefusal::LedgerBytesExceeded {
            observed: raw.len(),
            limit: MAX_CAUSAL_LEDGER_BYTES,
        });
    }
    let mut rows = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if rows.len() >= MAX_CAUSAL_OBSERVATIONS {
            return Err(CausalScmRefusal::ObservationBudgetExceeded {
                observed: rows.len() + 1,
                limit: MAX_CAUSAL_OBSERVATIONS,
            });
        }
        rows.push(parse_flat_observation_line(trimmed, idx + 1)?);
    }
    Ok(rows)
}

fn parse_flat_observation_line(
    line: &str,
    line_no: usize,
) -> Result<CausalObservation, CausalScmRefusal> {
    let body = line
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .ok_or(CausalScmRefusal::MalformedLedgerLine {
            line: line_no,
            reason: "expected flat JSON object delimited by { ... }",
        })?
        .trim();
    if body.is_empty() {
        return Err(CausalScmRefusal::MalformedLedgerLine {
            line: line_no,
            reason: "empty JSON object missing push_p99_us",
        });
    }

    let mut obs = CausalObservation {
        seq: u64::try_from(line_no).unwrap_or(0),
        active_nodes: CausalNodeSignals::EMPTY,
        push_p99_us: 0,
        clone_duration_us: 0,
        sheaf_obstruction_rank: 0,
        lyapunov_throttled_background: 0,
        cas_retries: 0,
    };
    let mut saw_push_p99 = false;

    for pair in split_top_level_pairs(body, line_no)? {
        let (raw_key, raw_val) =
            pair.split_once(':')
                .ok_or(CausalScmRefusal::MalformedLedgerLine {
                    line: line_no,
                    reason: "expected key:value pair",
                })?;
        let key = raw_key
            .trim()
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .ok_or(CausalScmRefusal::MalformedLedgerLine {
                line: line_no,
                reason: "expected double-quoted JSON key",
            })?;
        let val = raw_val.trim();
        match key {
            "seq" => obs.seq = parse_u64_field(val, line_no)?,
            "arrival_rate_high" => {
                obs.active_nodes
                    .set(CausalNode::ArrivalRate, parse_bool_field(val, line_no)?);
            }
            "repo_size_large" => {
                obs.active_nodes
                    .set(CausalNode::RepoSize, parse_bool_field(val, line_no)?);
            }
            "pack_work_high" => {
                obs.active_nodes
                    .set(CausalNode::PackWork, parse_bool_field(val, line_no)?);
            }
            "combiner_window_high" => {
                obs.active_nodes
                    .set(CausalNode::CombinerBatch, parse_bool_field(val, line_no)?);
            }
            "index_maint_active" => {
                obs.active_nodes
                    .set(CausalNode::IndexMaintLoad, parse_bool_field(val, line_no)?);
            }
            "repair_active" => {
                obs.active_nodes
                    .set(CausalNode::RepairLoad, parse_bool_field(val, line_no)?);
            }
            "cpu_pressure_high" => {
                obs.active_nodes
                    .set(CausalNode::CpuPressure, parse_bool_field(val, line_no)?);
            }
            "fsync_queue_high" => {
                obs.active_nodes
                    .set(CausalNode::FsyncQueue, parse_bool_field(val, line_no)?);
            }
            "cache_misses_high" => {
                obs.active_nodes
                    .set(CausalNode::CacheMisses, parse_bool_field(val, line_no)?);
            }
            "push_p99_us" => {
                obs.push_p99_us = parse_i64_field(val, line_no)?;
                saw_push_p99 = true;
            }
            "clone_duration_us" => obs.clone_duration_us = parse_i64_field(val, line_no)?,
            "sheaf_obstruction_rank" => {
                obs.sheaf_obstruction_rank = parse_u32_field(val, line_no)?;
            }
            "lyapunov_throttled_background" => {
                obs.lyapunov_throttled_background = parse_u64_field(val, line_no)?;
            }
            "cas_retries" => obs.cas_retries = parse_u64_field(val, line_no)?,
            _ => {
                // Ignore auxiliary metadata keys (e.g. schema/ts/scenario), rejecting
                // unclosed strings or non-scalar structural corruption via split_top_level_pairs.
            }
        }
    }

    if !saw_push_p99 {
        return Err(CausalScmRefusal::MalformedLedgerLine {
            line: line_no,
            reason: "missing required integer field push_p99_us",
        });
    }
    Ok(obs)
}

fn split_top_level_pairs(body: &str, line_no: usize) -> Result<Vec<&str>, CausalScmRefusal> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    let mut depth: u32 = 0;

    for (idx, ch) in body.char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => in_string = true,
            '{' | '[' => depth = depth.saturating_add(1),
            '}' | ']' => {
                if depth == 0 {
                    return Err(CausalScmRefusal::MalformedLedgerLine {
                        line: line_no,
                        reason: "unbalanced closing delimiter",
                    });
                }
                depth -= 1;
            }
            ',' if depth == 0 => {
                parts.push(&body[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if in_string || depth != 0 {
        return Err(CausalScmRefusal::MalformedLedgerLine {
            line: line_no,
            reason: "unterminated string or nested container",
        });
    }
    parts.push(&body[start..]);
    Ok(parts)
}

fn parse_bool_field(val: &str, line_no: usize) -> Result<bool, CausalScmRefusal> {
    match val {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(CausalScmRefusal::MalformedLedgerLine {
            line: line_no,
            reason: "expected boolean true/false or 0/1",
        }),
    }
}

fn parse_i64_field(val: &str, line_no: usize) -> Result<i64, CausalScmRefusal> {
    val.parse::<i64>()
        .map_err(|_| CausalScmRefusal::MalformedLedgerLine {
            line: line_no,
            reason: "expected signed 64-bit integer",
        })
}

fn parse_u64_field(val: &str, line_no: usize) -> Result<u64, CausalScmRefusal> {
    val.parse::<u64>()
        .map_err(|_| CausalScmRefusal::MalformedLedgerLine {
            line: line_no,
            reason: "expected unsigned 64-bit integer",
        })
}

fn parse_u32_field(val: &str, line_no: usize) -> Result<u32, CausalScmRefusal> {
    val.parse::<u32>()
        .map_err(|_| CausalScmRefusal::MalformedLedgerLine {
            line: line_no,
            reason: "expected unsigned 32-bit integer",
        })
}
