#![forbid(unsafe_code)]

//! Submodular CELF & Leskovec Knapsack-CELF Commit-Bitmap Placement (`frankengit-zewke`, `A12`).
//!
//! Strictly `L1` inside `fgit-pack` (ZERO `L1 -> L2` dependency on `fgit-graph`),
//! pure safe Rust (`#![forbid(unsafe_code)]`), integer-only (`u64`/`u128`, ZERO
//! floating-point arithmetic), and deterministic across platforms.
//!
//! # Mathematical Formulation
//!
//! Given a commit DAG `G = (V, E)` and a weighted query distribution
//! `W = [(q, w_q)]` (branch tips, release tags, recent heads), placing
//! precomputed reachability bitmaps on a subset `S ⊆ V` avoids walking all
//! commits reachable from `S ∩ Anc(q)` during `upload-pack` negotiation:
//!
//! ```text
//! f(S) = Σ_{(q, w_q) ∈ W} w_q · | ⋃_{u ∈ S ∩ Anc(q)} Anc(u) |
//! ```
//!
//! Because `f(S)` is a non-negative weighted coverage function over finite
//! ancestor sets, `f` is **monotone** (`A ⊆ B => f(A) <= f(B)`) and
//! **submodular** (`A ⊆ B => Δ(u|A) >= Δ(u|B)` for every `u ∉ B`).
//!
//! # Provable Approximation Modes (No Overclaiming per AGENTS.md §10)
//!
//! 1. **Uniform-Cardinality CELF (`|S| <= k`):** lazy-evaluated greedy
//!    selection guaranteeing `f(S) >= (1 - 1/e) · OPT` (`>= 632_120 / 1_000_000`).
//! 2. **Leskovec Knapsack-CELF (`Σ bytes(v) <= B_max`):** computes both the
//!    unit-gain budgeted greedy set `S_unit` and the cost-normalized density
//!    greedy set `S_density` using **exact `u128` cross-multiplication**
//!    (`delta_a * cost_b` vs `delta_b * cost_a`, `cost >= 1`, skipping single
//!    candidates exceeding `B_max`), returning `arg max { f(S_unit), f(S_density) }`
//!    which provably guarantees `f(S) >= (1 - 1/sqrt(e)) · OPT`
//!    (`>= 393_469 / 1_000_000`).
//! 3. **Topological Stride Fallback:** deterministic rollback (`--bitmap-selector
//!    stride`) and automatic fallback when DAG size exceeds `MAX_CELF_EVAL_BUDGET`.

use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::fmt::{self, Write as _};

use fgit_crypto::sha256_digest;
use fgit_git_object::ObjectType;

use crate::reachability::ReachabilityGraphNode;
use crate::roaring::RoaringBitmap;
use crate::{ObjectFormat, ObjectId};

/// Pre-allocation ceiling on commit DAG nodes accepted by CELF selection.
pub const MAX_CELF_COMMITS: usize = 262_144;

/// Default maximum marginal-gain evaluations before falling back to deterministic
/// topological stride selection.
pub const MAX_CELF_EVAL_BUDGET: usize = 2_000_000;

/// Exact `(1 - 1/e)` lower bound scaled to parts-per-million (`632_120 / 1_000_000`).
pub const UNIFORM_CELF_GUARANTEE_PPM: u64 = 632_120;

/// Exact `(1 - 1/sqrt(e))` lower bound scaled to parts-per-million (`393_469 / 1_000_000`).
pub const KNAPSACK_CELF_GUARANTEE_PPM: u64 = 393_469;

/// Schema identifier for CELF marginal-gain certificates.
pub const CELF_CERT_SCHEMA: &str = "frankengit.celf-bitmap-cert.v1";

/// One commit node in the `L1` bitmap placement DAG.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CelfCommitNode {
    /// Native Git commit OID (`SHA-1` or `SHA-256`).
    pub oid: ObjectId,
    /// Dense indices of parent commits in the same slice (`0..commits.len()`).
    pub parents: Vec<u32>,
    /// Estimated or exact encoded Roaring bitmap byte cost for this commit.
    pub bitmap_cost_bytes: u64,
}

/// One weighted `upload-pack` query tip in the query distribution `W`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CelfQueryTip {
    /// Dense commit index of the queried tip (`0..commits.len()`).
    pub commit_idx: u32,
    /// Positive integer weight (e.g., query frequency / recency weight).
    pub weight: u64,
}

/// Bitmap placement policy selecting between exact CELF theorems and stride rollback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BitmapSelectionPolicy {
    /// Uniform-cardinality CELF (`|S| <= max_commits`), guaranteeing `>= (1 - 1/e) · OPT`.
    UniformCardinality {
        max_commits: usize,
        eval_budget: usize,
    },
    /// Leskovec Knapsack-CELF (`Σ cost_bytes <= max_bytes` and `|S| <= max_commits`),
    /// guaranteeing `>= (1 - 1/sqrt(e)) · OPT` via exact `u128` cross-multiplication.
    KnapsackByteBudget {
        max_bytes: u64,
        max_commits: usize,
        eval_budget: usize,
    },
    /// Deterministic topological stride selection (`--bitmap-selector stride` rollback).
    TopologicalStride { stride: usize, max_commits: usize },
}

/// Effective mode actually executed (recorded honestly in the certificate).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EffectiveSelectionMode {
    UniformCardinalityCelf,
    KnapsackCelfUnitWinner,
    KnapsackCelfDensityWinner,
    TopologicalStrideRequested,
    TopologicalStrideBudgetFallback,
}

impl EffectiveSelectionMode {
    /// Canonical lowercase wire slug.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::UniformCardinalityCelf => "celf_uniform_cardinality",
            Self::KnapsackCelfUnitWinner => "knapsack_celf_unit_winner",
            Self::KnapsackCelfDensityWinner => "knapsack_celf_density_winner",
            Self::TopologicalStrideRequested => "topological_stride_requested",
            Self::TopologicalStrideBudgetFallback => "topological_stride_budget_fallback",
        }
    }

    /// Provable approximation guarantee in ppm (`0` for heuristic stride).
    #[must_use]
    pub const fn guarantee_ppm(self) -> u64 {
        match self {
            Self::UniformCardinalityCelf => UNIFORM_CELF_GUARANTEE_PPM,
            Self::KnapsackCelfUnitWinner | Self::KnapsackCelfDensityWinner => {
                KNAPSACK_CELF_GUARANTEE_PPM
            }
            Self::TopologicalStrideRequested | Self::TopologicalStrideBudgetFallback => 0,
        }
    }

    /// Human-readable guarantee description (never overclaiming `(1 - 1/e)` for knapsack).
    #[must_use]
    pub const fn guarantee_label(self) -> &'static str {
        match self {
            Self::UniformCardinalityCelf => ">=(1-1/e) uniform cardinality",
            Self::KnapsackCelfUnitWinner | Self::KnapsackCelfDensityWinner => {
                ">=(1-1/sqrt(e)) Leskovec knapsack-CELF"
            }
            Self::TopologicalStrideRequested | Self::TopologicalStrideBudgetFallback => {
                "heuristic topological stride (no submodular guarantee)"
            }
        }
    }
}

/// Typed refusal returned on invalid DAGs, cycles, budget breaches, or cancellation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CelfRefusal {
    /// Commit DAG exceeded [`MAX_CELF_COMMITS`].
    TooManyCommits { observed: usize, max: usize },
    /// Commit parent index fell outside `0..commits.len()`.
    InvalidParentIndex { commit_idx: u32, parent_idx: u32 },
    /// Query tip index fell outside `0..commits.len()`.
    InvalidQueryTipIndex { commit_idx: u32 },
    /// Commit DAG contained a cycle (malformed/corrupt commit parent graph).
    CycleDetected { commit_idx: u32 },
    /// Mixed SHA-1 / SHA-256 commit OIDs inside one DAG.
    MixedHashFormat {
        expected: ObjectFormat,
        observed: ObjectFormat,
    },
    /// Stride was zero in `TopologicalStride`.
    ZeroStride,
    /// Caller cancelled selection cleanly between rounds.
    Cancelled,
}

impl fmt::Display for CelfRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyCommits { observed, max } => {
                write!(
                    f,
                    "commit count {observed} exceeds MAX_CELF_COMMITS ({max})"
                )
            }
            Self::InvalidParentIndex {
                commit_idx,
                parent_idx,
            } => write!(
                f,
                "commit {commit_idx} references out-of-bounds parent {parent_idx}"
            ),
            Self::InvalidQueryTipIndex { commit_idx } => {
                write!(f, "query tip index {commit_idx} is out of bounds")
            }
            Self::CycleDetected { commit_idx } => write!(
                f,
                "malformed commit DAG contains a cycle reachable from commit {commit_idx}"
            ),
            Self::MixedHashFormat { expected, observed } => write!(
                f,
                "mixed hash domains in CELF DAG: expected {}, observed {}",
                expected.as_str(),
                observed.as_str()
            ),
            Self::ZeroStride => f.write_str("topological stride must be >= 1"),
            Self::Cancelled => f.write_str("CELF bitmap placement cancelled cleanly"),
        }
    }
}

impl std::error::Error for CelfRefusal {}

/// One selected commit step recorded in [`SubmodularMarginalGainCertificate`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SelectedBitmapCommit {
    pub step_index: usize,
    pub dense_idx: u32,
    pub commit_oid: ObjectId,
    pub cost_bytes: u64,
    pub marginal_gain: u128,
    pub cumulative_objective: u128,
    pub lazy_revalidations: usize,
}

/// Verifiable Submodular Marginal-Gain Certificate emitted by CELF selection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubmodularMarginalGainCertificate {
    pub object_format: ObjectFormat,
    pub mode: EffectiveSelectionMode,
    pub commit_count: usize,
    pub query_count: usize,
    pub guarantee_ppm: u64,
    pub guarantee_label: &'static str,
    pub selected: Vec<SelectedBitmapCommit>,
    pub total_objective: u128,
    pub total_cost_bytes: u64,
    pub total_universe_weighted_walks: u128,
    pub celf_evaluations: usize,
    pub diminishing_returns_monotone: bool,
    pub certificate_sha256_hex: String,
}

impl SubmodularMarginalGainCertificate {
    /// Returns the selected commit OIDs in selection order.
    #[must_use]
    pub fn selected_oids(&self) -> Vec<ObjectId> {
        self.selected.iter().map(|s| s.commit_oid).collect()
    }

    /// Recomputes and verifies certificate internal monotonicity, cumulative sums,
    /// diminishing-returns invariant (for uniform-cardinality CELF), and SHA-256 digest.
    #[must_use]
    pub fn verify(&self) -> bool {
        let mut running_obj: u128 = 0;
        let mut running_cost: u64 = 0;
        let mut prev_gain: Option<u128> = None;
        for (idx, step) in self.selected.iter().enumerate() {
            if step.step_index != idx {
                return false;
            }
            running_obj = running_obj.saturating_add(step.marginal_gain);
            if running_obj != step.cumulative_objective {
                return false;
            }
            running_cost = running_cost.saturating_add(step.cost_bytes);
            if self.mode == EffectiveSelectionMode::UniformCardinalityCelf
                && let Some(prev) = prev_gain
                && step.marginal_gain > prev
            {
                return false;
            }
            prev_gain = Some(step.marginal_gain);
        }
        if running_obj != self.total_objective || running_cost != self.total_cost_bytes {
            return false;
        }
        let expected_digest = compute_certificate_digest(
            self.object_format,
            self.mode,
            self.commit_count,
            self.query_count,
            &self.selected,
            self.total_objective,
            self.total_cost_bytes,
        );
        expected_digest == self.certificate_sha256_hex
    }

    /// Renders a canonical `frankengit.celf-bitmap-cert.v1` JSON receipt.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(512);
        let _ = write!(
            out,
            "{{\"schema\":\"{CELF_CERT_SCHEMA}\",\"schema_version\":1,\"object_format\":\"{}\",\"mode\":\"{}\",\"guarantee_ppm\":{},\"guarantee_label\":\"{}\",\"commit_count\":{},\"query_count\":{},\"celf_selected\":{},\"total_objective\":{},\"total_cost_bytes\":{},\"total_universe_weighted_walks\":{},\"celf_evaluations\":{},\"diminishing_returns_monotone\":{},\"marginal_gain_cert_sha256\":\"{}\"}}",
            self.object_format.as_str(),
            self.mode.slug(),
            self.guarantee_ppm,
            self.guarantee_label,
            self.commit_count,
            self.query_count,
            self.selected.len(),
            self.total_objective,
            self.total_cost_bytes,
            self.total_universe_weighted_walks,
            self.celf_evaluations,
            self.diminishing_returns_monotone,
            self.certificate_sha256_hex,
        );
        out
    }
}

/// Converts [`ReachabilityGraphNode`] slices from `A1` into `L1` [`CelfCommitNode`] inputs
/// (filtering strictly to [`ObjectType::Commit`] nodes; missing external parent OIDs
/// from shallow grafts are safely ignored).
pub fn build_celf_nodes_from_commit_graph(
    entries: &[ReachabilityGraphNode],
    cost_estimator: impl Fn(&ReachabilityGraphNode) -> u64,
) -> Result<Vec<CelfCommitNode>, CelfRefusal> {
    let commits: Vec<&ReachabilityGraphNode> = entries
        .iter()
        .filter(|e| matches!(e.kind, ObjectType::Commit))
        .collect();
    if commits.len() > MAX_CELF_COMMITS {
        return Err(CelfRefusal::TooManyCommits {
            observed: commits.len(),
            max: MAX_CELF_COMMITS,
        });
    }
    let mut index_by_oid = std::collections::BTreeMap::new();
    for (idx, entry) in commits.iter().enumerate() {
        index_by_oid.insert(entry.oid, idx as u32);
    }
    let mut nodes = Vec::with_capacity(commits.len());
    for entry in commits {
        let mut parents = Vec::with_capacity(entry.commit_parents.len());
        for parent_oid in &entry.commit_parents {
            if let Some(&parent_idx) = index_by_oid.get(parent_oid) {
                parents.push(parent_idx);
            }
        }
        let cost = cost_estimator(entry).max(1);
        nodes.push(CelfCommitNode {
            oid: entry.oid,
            parents,
            bitmap_cost_bytes: cost,
        });
    }
    Ok(nodes)
}

/// Evaluates the exact monotone submodular walk-avoidance objective `f(S)` for any
/// arbitrary candidate commit subset `selected` on `(commits, queries)`.
///
/// Useful both as an independent oracle and for verifying submodularity inequalities.
pub fn evaluate_walk_avoidance_objective(
    commits: &[CelfCommitNode],
    queries: &[CelfQueryTip],
    selected: &[u32],
) -> Result<u128, CelfRefusal> {
    let prep = PreparedDag::build(commits, queries)?;
    Ok(prep.objective_of(selected))
}

/// Selects commit-graph bitmap placements using CELF, Leskovec Knapsack-CELF, or
/// topological stride rollback, emitting a verifiable [`SubmodularMarginalGainCertificate`].
///
/// Polls `is_live()` between selection rounds so Asupersync / operator cancellation
/// stops cleanly without leaking work.
pub fn select_bitmap_commits_celf(
    commits: &[CelfCommitNode],
    queries: &[CelfQueryTip],
    policy: BitmapSelectionPolicy,
    is_live: &mut dyn FnMut() -> bool,
) -> Result<SubmodularMarginalGainCertificate, CelfRefusal> {
    if !is_live() {
        return Err(CelfRefusal::Cancelled);
    }
    let prep = PreparedDag::build(commits, queries)?;
    if commits.is_empty() || queries.is_empty() {
        let mode = match policy {
            BitmapSelectionPolicy::UniformCardinality { .. } => {
                EffectiveSelectionMode::UniformCardinalityCelf
            }
            BitmapSelectionPolicy::KnapsackByteBudget { .. } => {
                EffectiveSelectionMode::KnapsackCelfUnitWinner
            }
            BitmapSelectionPolicy::TopologicalStride { stride, .. } => {
                if stride == 0 {
                    return Err(CelfRefusal::ZeroStride);
                }
                EffectiveSelectionMode::TopologicalStrideRequested
            }
        };
        return Ok(finalize_certificate(
            prep.object_format,
            mode,
            commits.len(),
            queries.len(),
            Vec::new(),
            prep.total_universe_weighted_walks,
            0,
        ));
    }

    match policy {
        BitmapSelectionPolicy::TopologicalStride {
            stride,
            max_commits,
        } => {
            if stride == 0 {
                return Err(CelfRefusal::ZeroStride);
            }
            let (selected, evals) =
                run_topological_stride(&prep, stride, max_commits, u64::MAX, is_live)?;
            Ok(finalize_certificate(
                prep.object_format,
                EffectiveSelectionMode::TopologicalStrideRequested,
                commits.len(),
                queries.len(),
                selected,
                prep.total_universe_weighted_walks,
                evals,
            ))
        }
        BitmapSelectionPolicy::UniformCardinality {
            max_commits,
            eval_budget,
        } => {
            if commits.len() > eval_budget || max_commits == 0 {
                let stride = (commits.len() / max_commits.max(1)).max(1);
                let (selected, evals) =
                    run_topological_stride(&prep, stride, max_commits, u64::MAX, is_live)?;
                let mode = if max_commits == 0 {
                    EffectiveSelectionMode::UniformCardinalityCelf
                } else {
                    EffectiveSelectionMode::TopologicalStrideBudgetFallback
                };
                return Ok(finalize_certificate(
                    prep.object_format,
                    mode,
                    commits.len(),
                    queries.len(),
                    selected,
                    prep.total_universe_weighted_walks,
                    evals,
                ));
            }
            match run_celf_pass(
                &prep,
                CelfPassKind::UnitGain,
                max_commits,
                u64::MAX,
                eval_budget,
                is_live,
            )? {
                CelfPassOutcome::Completed { selected, evals } => Ok(finalize_certificate(
                    prep.object_format,
                    EffectiveSelectionMode::UniformCardinalityCelf,
                    commits.len(),
                    queries.len(),
                    selected,
                    prep.total_universe_weighted_walks,
                    evals,
                )),
                CelfPassOutcome::BudgetExhausted => {
                    let stride = (commits.len() / max_commits.max(1)).max(1);
                    let (selected, evals) =
                        run_topological_stride(&prep, stride, max_commits, u64::MAX, is_live)?;
                    Ok(finalize_certificate(
                        prep.object_format,
                        EffectiveSelectionMode::TopologicalStrideBudgetFallback,
                        commits.len(),
                        queries.len(),
                        selected,
                        prep.total_universe_weighted_walks,
                        evals,
                    ))
                }
            }
        }
        BitmapSelectionPolicy::KnapsackByteBudget {
            max_bytes,
            max_commits,
            eval_budget,
        } => {
            if max_bytes == 0 || max_commits == 0 {
                return Ok(finalize_certificate(
                    prep.object_format,
                    EffectiveSelectionMode::KnapsackCelfUnitWinner,
                    commits.len(),
                    queries.len(),
                    Vec::new(),
                    prep.total_universe_weighted_walks,
                    0,
                ));
            }
            if commits.len().saturating_mul(2) > eval_budget {
                let stride = (commits.len() / max_commits.max(1)).max(1);
                let (selected, evals) =
                    run_topological_stride(&prep, stride, max_commits, max_bytes, is_live)?;
                return Ok(finalize_certificate(
                    prep.object_format,
                    EffectiveSelectionMode::TopologicalStrideBudgetFallback,
                    commits.len(),
                    queries.len(),
                    selected,
                    prep.total_universe_weighted_walks,
                    evals,
                ));
            }
            let half_budget = (eval_budget / 2).max(commits.len());
            let unit_pass = run_celf_pass(
                &prep,
                CelfPassKind::UnitGain,
                max_commits,
                max_bytes,
                half_budget,
                is_live,
            )?;
            let density_pass = run_celf_pass(
                &prep,
                CelfPassKind::DensityCrossMul,
                max_commits,
                max_bytes,
                eval_budget.saturating_sub(half_budget).max(commits.len()),
                is_live,
            )?;
            match (unit_pass, density_pass) {
                (
                    CelfPassOutcome::Completed {
                        selected: s_unit,
                        evals: e_unit,
                    },
                    CelfPassOutcome::Completed {
                        selected: s_density,
                        evals: e_density,
                    },
                ) => {
                    let obj_unit = s_unit.last().map_or(0, |s| s.cumulative_objective);
                    let obj_density = s_density.last().map_or(0, |s| s.cumulative_objective);
                    let total_evals = e_unit.saturating_add(e_density);
                    // Leskovec Knapsack-CELF: pick max(f(S_unit), f(S_density)); tie-break to density.
                    if obj_density >= obj_unit {
                        Ok(finalize_certificate(
                            prep.object_format,
                            EffectiveSelectionMode::KnapsackCelfDensityWinner,
                            commits.len(),
                            queries.len(),
                            s_density,
                            prep.total_universe_weighted_walks,
                            total_evals,
                        ))
                    } else {
                        Ok(finalize_certificate(
                            prep.object_format,
                            EffectiveSelectionMode::KnapsackCelfUnitWinner,
                            commits.len(),
                            queries.len(),
                            s_unit,
                            prep.total_universe_weighted_walks,
                            total_evals,
                        ))
                    }
                }
                _ => {
                    let stride = (commits.len() / max_commits.max(1)).max(1);
                    let (selected, evals) =
                        run_topological_stride(&prep, stride, max_commits, max_bytes, is_live)?;
                    Ok(finalize_certificate(
                        prep.object_format,
                        EffectiveSelectionMode::TopologicalStrideBudgetFallback,
                        commits.len(),
                        queries.len(),
                        selected,
                        prep.total_universe_weighted_walks,
                        evals,
                    ))
                }
            }
        }
    }
}

struct PreparedDag<'a> {
    commits: &'a [CelfCommitNode],
    queries: &'a [CelfQueryTip],
    object_format: ObjectFormat,
    topo_order_ancestors_first: Vec<u32>,
    ancestors: Vec<RoaringBitmap>,
    /// For each commit `u`, list of `(query_slot, weight)` where `u ∈ Anc(query)`.
    covering_queries: Vec<Vec<(usize, u64)>>,
    total_universe_weighted_walks: u128,
}

impl<'a> PreparedDag<'a> {
    fn build(
        commits: &'a [CelfCommitNode],
        queries: &'a [CelfQueryTip],
    ) -> Result<Self, CelfRefusal> {
        if commits.len() > MAX_CELF_COMMITS {
            return Err(CelfRefusal::TooManyCommits {
                observed: commits.len(),
                max: MAX_CELF_COMMITS,
            });
        }
        let object_format = commits
            .first()
            .map_or(ObjectFormat::Sha1, |c| c.oid.algorithm());
        for (idx, commit) in commits.iter().enumerate() {
            if commit.oid.algorithm() != object_format {
                return Err(CelfRefusal::MixedHashFormat {
                    expected: object_format,
                    observed: commit.oid.algorithm(),
                });
            }
            for &parent in &commit.parents {
                if parent as usize >= commits.len() {
                    return Err(CelfRefusal::InvalidParentIndex {
                        commit_idx: idx as u32,
                        parent_idx: parent,
                    });
                }
            }
        }
        for q in queries {
            if q.commit_idx as usize >= commits.len() {
                return Err(CelfRefusal::InvalidQueryTipIndex {
                    commit_idx: q.commit_idx,
                });
            }
        }

        // Explicit iterative 3-color DFS cycle detection + topological order (ancestors first).
        let n = commits.len();
        let mut color = vec![0u8; n]; // 0 = white, 1 = gray, 2 = black
        let mut topo = Vec::with_capacity(n);
        let mut stack: Vec<(u32, usize)> = Vec::new();
        for start in 0..n {
            if color[start] != 0 {
                continue;
            }
            color[start] = 1;
            stack.push((start as u32, 0));
            while let Some((node, next_parent_pos)) = stack.pop() {
                let parents = &commits[node as usize].parents;
                if next_parent_pos < parents.len() {
                    stack.push((node, next_parent_pos + 1));
                    let parent = parents[next_parent_pos];
                    match color[parent as usize] {
                        0 => {
                            color[parent as usize] = 1;
                            stack.push((parent, 0));
                        }
                        1 => {
                            return Err(CelfRefusal::CycleDetected { commit_idx: parent });
                        }
                        _ => {}
                    }
                } else {
                    color[node as usize] = 2;
                    topo.push(node);
                }
            }
        }

        // Compute exact ancestor Roaring bitmaps bottom-up in topological order.
        let mut ancestors = vec![RoaringBitmap::new(); n];
        for &node in &topo {
            let mut bm = RoaringBitmap::new();
            bm.insert(node);
            for &parent in &commits[node as usize].parents {
                bm = bm.union(&ancestors[parent as usize]);
            }
            ancestors[node as usize] = bm;
        }

        let mut covering_queries: Vec<Vec<(usize, u64)>> = vec![Vec::new(); n];
        let mut total_universe_weighted_walks: u128 = 0;
        for (q_slot, q) in queries.iter().enumerate() {
            if q.weight == 0 {
                continue;
            }
            let q_anc = &ancestors[q.commit_idx as usize];
            total_universe_weighted_walks = total_universe_weighted_walks
                .saturating_add(u128::from(q.weight) * u128::from(q_anc.cardinality()));
            for u in q_anc.to_vec() {
                covering_queries[u as usize].push((q_slot, q.weight));
            }
        }

        Ok(Self {
            commits,
            queries,
            object_format,
            topo_order_ancestors_first: topo,
            ancestors,
            covering_queries,
            total_universe_weighted_walks,
        })
    }

    fn marginal_gain(&self, covered: &[RoaringBitmap], candidate: u32) -> u128 {
        let cand_anc = &self.ancestors[candidate as usize];
        let mut gain: u128 = 0;
        for &(q_slot, weight) in &self.covering_queries[candidate as usize] {
            let newly_covered = cand_anc.difference(&covered[q_slot]).cardinality();
            gain = gain.saturating_add(u128::from(weight) * u128::from(newly_covered));
        }
        gain
    }

    fn apply_commit(&self, covered: &mut [RoaringBitmap], candidate: u32) {
        let cand_anc = &self.ancestors[candidate as usize];
        for &(q_slot, _) in &self.covering_queries[candidate as usize] {
            covered[q_slot] = covered[q_slot].union(cand_anc);
        }
    }

    fn objective_of(&self, selected: &[u32]) -> u128 {
        let mut covered = vec![RoaringBitmap::new(); self.queries.len()];
        let mut total: u128 = 0;
        for &u in selected {
            if (u as usize) < self.commits.len() {
                total = total.saturating_add(self.marginal_gain(&covered, u));
                self.apply_commit(&mut covered, u);
            }
        }
        total
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum CelfPassKind {
    UnitGain,
    DensityCrossMul,
}

enum CelfPassOutcome {
    Completed {
        selected: Vec<SelectedBitmapCommit>,
        evals: usize,
    },
    BudgetExhausted,
}

#[derive(Clone, Eq, PartialEq)]
struct HeapItem {
    pass_kind: CelfPassKind,
    marginal_gain: u128,
    cost_bytes: u64,
    commit_oid: ObjectId,
    dense_idx: u32,
    evaluated_round: usize,
}

impl Ord for HeapItem {
    fn cmp(&self, other: &Self) -> Ordering {
        let score_cmp = match self.pass_kind {
            CelfPassKind::UnitGain => self.marginal_gain.cmp(&other.marginal_gain),
            // Exact integer cross-multiplication (ZERO floats, ZERO floor-division bias!):
            // compare delta_a / cost_a vs delta_b / cost_b <=> delta_a * cost_b vs delta_b * cost_a.
            CelfPassKind::DensityCrossMul => {
                let lhs = self
                    .marginal_gain
                    .saturating_mul(u128::from(other.cost_bytes.max(1)));
                let rhs = other
                    .marginal_gain
                    .saturating_mul(u128::from(self.cost_bytes.max(1)));
                lhs.cmp(&rhs)
            }
        };
        score_cmp
            .then_with(|| self.marginal_gain.cmp(&other.marginal_gain))
            // Deterministic canonical tie-break: lexicographically smaller CommitOid wins!
            .then_with(|| other.commit_oid.as_bytes().cmp(self.commit_oid.as_bytes()))
            .then_with(|| other.dense_idx.cmp(&self.dense_idx))
    }
}

impl PartialOrd for HeapItem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn run_celf_pass(
    prep: &PreparedDag<'_>,
    pass_kind: CelfPassKind,
    max_commits: usize,
    max_bytes: u64,
    eval_budget: usize,
    is_live: &mut dyn FnMut() -> bool,
) -> Result<CelfPassOutcome, CelfRefusal> {
    let mut covered = vec![RoaringBitmap::new(); prep.queries.len()];
    let mut heap = BinaryHeap::with_capacity(prep.commits.len());
    let mut evals = 0usize;

    // Initial round 0 marginal gains for all candidates fitting individually within max_bytes.
    for (idx, commit) in prep.commits.iter().enumerate() {
        if idx % 256 == 0 && !is_live() {
            return Err(CelfRefusal::Cancelled);
        }
        let cost = commit.bitmap_cost_bytes.max(1);
        if cost > max_bytes {
            continue;
        }
        evals = evals.saturating_add(1);
        if evals > eval_budget {
            return Ok(CelfPassOutcome::BudgetExhausted);
        }
        let gain = prep.marginal_gain(&covered, idx as u32);
        if gain > 0 {
            heap.push(HeapItem {
                pass_kind,
                marginal_gain: gain,
                cost_bytes: cost,
                commit_oid: commit.oid,
                dense_idx: idx as u32,
                evaluated_round: 0,
            });
        }
    }

    let mut selected = Vec::new();
    let mut used_bytes: u64 = 0;
    let mut cumulative_obj: u128 = 0;

    while selected.len() < max_commits && !heap.is_empty() {
        if !is_live() {
            return Err(CelfRefusal::Cancelled);
        }
        let current_round = selected.len();
        let mut revalidations = 0usize;

        while let Some(mut top) = heap.pop() {
            if used_bytes.saturating_add(top.cost_bytes) > max_bytes {
                continue;
            }
            if top.evaluated_round == current_round {
                if top.marginal_gain == 0 {
                    break;
                }
                prep.apply_commit(&mut covered, top.dense_idx);
                used_bytes = used_bytes.saturating_add(top.cost_bytes);
                cumulative_obj = cumulative_obj.saturating_add(top.marginal_gain);
                selected.push(SelectedBitmapCommit {
                    step_index: current_round,
                    dense_idx: top.dense_idx,
                    commit_oid: top.commit_oid,
                    cost_bytes: top.cost_bytes,
                    marginal_gain: top.marginal_gain,
                    cumulative_objective: cumulative_obj,
                    lazy_revalidations: revalidations,
                });
                break;
            }

            // Lazy re-evaluation (Leskovec CELF): by submodularity, the true gain
            // can only decrease or stay equal; if it still dominates the next heap
            // item, accept immediately without touching any other candidate!
            evals = evals.saturating_add(1);
            if evals > eval_budget {
                return Ok(CelfPassOutcome::BudgetExhausted);
            }
            revalidations = revalidations.saturating_add(1);
            top.marginal_gain = prep.marginal_gain(&covered, top.dense_idx);
            top.evaluated_round = current_round;
            if top.marginal_gain == 0 {
                continue;
            }
            let dominates_next = heap.peek().is_none_or(|next| top >= *next);
            if dominates_next {
                prep.apply_commit(&mut covered, top.dense_idx);
                used_bytes = used_bytes.saturating_add(top.cost_bytes);
                cumulative_obj = cumulative_obj.saturating_add(top.marginal_gain);
                selected.push(SelectedBitmapCommit {
                    step_index: current_round,
                    dense_idx: top.dense_idx,
                    commit_oid: top.commit_oid,
                    cost_bytes: top.cost_bytes,
                    marginal_gain: top.marginal_gain,
                    cumulative_objective: cumulative_obj,
                    lazy_revalidations: revalidations,
                });
                break;
            }
            heap.push(top);
        }
    }

    Ok(CelfPassOutcome::Completed { selected, evals })
}

fn run_topological_stride(
    prep: &PreparedDag<'_>,
    stride: usize,
    max_commits: usize,
    max_bytes: u64,
    is_live: &mut dyn FnMut() -> bool,
) -> Result<(Vec<SelectedBitmapCommit>, usize), CelfRefusal> {
    let mut covered = vec![RoaringBitmap::new(); prep.queries.len()];
    let mut selected = Vec::new();
    let mut used_bytes: u64 = 0;
    let mut cumulative_obj: u128 = 0;
    let mut evals = 0usize;

    // Walk newest-first (reverse of ancestors-first topological order) at fixed stride.
    for (pos, &node_idx) in prep.topo_order_ancestors_first.iter().rev().enumerate() {
        if selected.len() >= max_commits {
            break;
        }
        if pos % stride != 0 {
            continue;
        }
        if !is_live() {
            return Err(CelfRefusal::Cancelled);
        }
        let commit = &prep.commits[node_idx as usize];
        let cost = commit.bitmap_cost_bytes.max(1);
        if used_bytes.saturating_add(cost) > max_bytes {
            continue;
        }
        evals = evals.saturating_add(1);
        let gain = prep.marginal_gain(&covered, node_idx);
        prep.apply_commit(&mut covered, node_idx);
        used_bytes = used_bytes.saturating_add(cost);
        cumulative_obj = cumulative_obj.saturating_add(gain);
        selected.push(SelectedBitmapCommit {
            step_index: selected.len(),
            dense_idx: node_idx,
            commit_oid: commit.oid,
            cost_bytes: cost,
            marginal_gain: gain,
            cumulative_objective: cumulative_obj,
            lazy_revalidations: 0,
        });
    }

    Ok((selected, evals))
}

fn finalize_certificate(
    object_format: ObjectFormat,
    mode: EffectiveSelectionMode,
    commit_count: usize,
    query_count: usize,
    selected: Vec<SelectedBitmapCommit>,
    total_universe_weighted_walks: u128,
    celf_evaluations: usize,
) -> SubmodularMarginalGainCertificate {
    let total_objective = selected.last().map_or(0, |s| s.cumulative_objective);
    let total_cost_bytes = selected
        .iter()
        .fold(0u64, |acc, s| acc.saturating_add(s.cost_bytes));
    let diminishing_returns_monotone = selected
        .windows(2)
        .all(|w| w[0].marginal_gain >= w[1].marginal_gain);
    let certificate_sha256_hex = compute_certificate_digest(
        object_format,
        mode,
        commit_count,
        query_count,
        &selected,
        total_objective,
        total_cost_bytes,
    );
    SubmodularMarginalGainCertificate {
        object_format,
        mode,
        commit_count,
        query_count,
        guarantee_ppm: mode.guarantee_ppm(),
        guarantee_label: mode.guarantee_label(),
        selected,
        total_objective,
        total_cost_bytes,
        total_universe_weighted_walks,
        celf_evaluations,
        diminishing_returns_monotone,
        certificate_sha256_hex,
    }
}

fn compute_certificate_digest(
    object_format: ObjectFormat,
    mode: EffectiveSelectionMode,
    commit_count: usize,
    query_count: usize,
    selected: &[SelectedBitmapCommit],
    total_objective: u128,
    total_cost_bytes: u64,
) -> String {
    let mut preimage = Vec::with_capacity(256 + selected.len() * 64);
    preimage.extend_from_slice(b"frankengit/celf-bitmap-cert/v1\0");
    preimage.extend_from_slice(object_format.as_str().as_bytes());
    preimage.push(0);
    preimage.extend_from_slice(mode.slug().as_bytes());
    preimage.extend_from_slice(&(commit_count as u64).to_be_bytes());
    preimage.extend_from_slice(&(query_count as u64).to_be_bytes());
    preimage.extend_from_slice(&total_objective.to_be_bytes());
    preimage.extend_from_slice(&total_cost_bytes.to_be_bytes());
    for s in selected {
        preimage.extend_from_slice(&(s.step_index as u64).to_be_bytes());
        preimage.extend_from_slice(&s.dense_idx.to_be_bytes());
        preimage.extend_from_slice(s.commit_oid.as_bytes());
        preimage.extend_from_slice(&s.cost_bytes.to_be_bytes());
        preimage.extend_from_slice(&s.marginal_gain.to_be_bytes());
    }
    let digest = sha256_digest(&preimage);
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_oid(format: ObjectFormat, seed: u32) -> ObjectId {
        let h = sha256_digest(&seed.to_be_bytes());
        match format {
            ObjectFormat::Sha1 => crate::object_id_from_bytes(format, &h[..20]).unwrap(),
            ObjectFormat::Sha256 => crate::object_id_from_bytes(format, &h[..32]).unwrap(),
        }
    }

    fn build_branching_dag(format: ObjectFormat) -> (Vec<CelfCommitNode>, Vec<CelfQueryTip>) {
        // 12-node DAG with shared trunk (0..4), two branch hubs (4 -> 5..7, 4 -> 8..10),
        // and a merge release tip (11 merging 7 and 10) with non-uniform bitmap byte costs.
        let parents: [Vec<u32>; 12] = [
            vec![],
            vec![0],
            vec![1],
            vec![2],
            vec![3],
            vec![4],
            vec![5],
            vec![6],
            vec![4],
            vec![8],
            vec![9],
            vec![7, 10],
        ];
        let costs: [u64; 12] = [100, 120, 140, 160, 220, 260, 280, 320, 240, 260, 300, 650];
        let commits: Vec<CelfCommitNode> = (0..12)
            .map(|i| CelfCommitNode {
                oid: synthetic_oid(format, i as u32 + 1),
                parents: parents[i].clone(),
                bitmap_cost_bytes: costs[i],
            })
            .collect();
        let queries = vec![
            CelfQueryTip {
                commit_idx: 11,
                weight: 10,
            },
            CelfQueryTip {
                commit_idx: 7,
                weight: 6,
            },
            CelfQueryTip {
                commit_idx: 10,
                weight: 5,
            },
            CelfQueryTip {
                commit_idx: 4,
                weight: 4,
            },
        ];
        (commits, queries)
    }

    #[test]
    fn submodularity_diminishing_returns_and_exact_opt_ratios_both_formats() {
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let (commits, queries) = build_branching_dag(format);

            // 1. Direct diminishing-returns submodularity inequality: A ⊆ B => Δ(u|A) >= Δ(u|B).
            let set_a = [2u32];
            let set_b = [2u32, 6u32];
            let f_a = evaluate_walk_avoidance_objective(&commits, &queries, &set_a).unwrap();
            let f_b = evaluate_walk_avoidance_objective(&commits, &queries, &set_b).unwrap();
            assert!(f_b >= f_a, "objective must be monotone");
            for u in 0..(commits.len() as u32) {
                let mut a_u = set_a.to_vec();
                a_u.push(u);
                let mut b_u = set_b.to_vec();
                b_u.push(u);
                let delta_a =
                    evaluate_walk_avoidance_objective(&commits, &queries, &a_u).unwrap() - f_a;
                let delta_b =
                    evaluate_walk_avoidance_objective(&commits, &queries, &b_u).unwrap() - f_b;
                assert!(
                    delta_a >= delta_b,
                    "submodularity violated at commit {u}: Δ(u|A)={delta_a} < Δ(u|B)={delta_b}"
                );
            }

            // 2. Uniform-cardinality CELF (k=2) vs brute-force OPT >= (1 - 1/e) = 632_120 ppm!
            let k = 2usize;
            let mut brute_opt_k: u128 = 0;
            for i in 0..commits.len() {
                for j in (i + 1)..commits.len() {
                    let v = evaluate_walk_avoidance_objective(
                        &commits,
                        &queries,
                        &[i as u32, j as u32],
                    )
                    .unwrap();
                    brute_opt_k = brute_opt_k.max(v);
                }
            }
            let cert_k = select_bitmap_commits_celf(
                &commits,
                &queries,
                BitmapSelectionPolicy::UniformCardinality {
                    max_commits: k,
                    eval_budget: MAX_CELF_EVAL_BUDGET,
                },
                &mut || true,
            )
            .expect("uniform CELF");
            assert!(cert_k.verify());
            assert_eq!(cert_k.guarantee_ppm, UNIFORM_CELF_GUARANTEE_PPM);
            assert!(cert_k.diminishing_returns_monotone);
            assert!(
                cert_k.total_objective * 1_000_000
                    >= brute_opt_k * u128::from(UNIFORM_CELF_GUARANTEE_PPM),
                "uniform CELF {} below (1-1/e) of brute OPT {}",
                cert_k.total_objective,
                brute_opt_k
            );

            // 3. Non-uniform Knapsack-CELF (B_max = 600 B) vs brute-force knapsack OPT >= (1 - 1/sqrt(e))!
            let b_max = 600u64;
            let mut brute_opt_knap: u128 = 0;
            for mask in 1u32..(1u32 << commits.len()) {
                let mut subset = Vec::new();
                let mut cost = 0u64;
                for (i, c) in commits.iter().enumerate() {
                    if (mask & (1u32 << i)) != 0 {
                        cost += c.bitmap_cost_bytes;
                        subset.push(i as u32);
                    }
                }
                if cost <= b_max {
                    let v = evaluate_walk_avoidance_objective(&commits, &queries, &subset).unwrap();
                    brute_opt_knap = brute_opt_knap.max(v);
                }
            }
            let cert_knap = select_bitmap_commits_celf(
                &commits,
                &queries,
                BitmapSelectionPolicy::KnapsackByteBudget {
                    max_bytes: b_max,
                    max_commits: commits.len(),
                    eval_budget: MAX_CELF_EVAL_BUDGET,
                },
                &mut || true,
            )
            .expect("knapsack CELF");
            assert!(cert_knap.verify());
            assert_eq!(cert_knap.guarantee_ppm, KNAPSACK_CELF_GUARANTEE_PPM);
            assert!(cert_knap.total_cost_bytes <= b_max);
            assert!(
                cert_knap.total_objective * 1_000_000
                    >= brute_opt_knap * u128::from(KNAPSACK_CELF_GUARANTEE_PPM),
                "knapsack CELF {} below (1-1/sqrt(e)) of brute OPT {}",
                cert_knap.total_objective,
                brute_opt_knap
            );
            assert!(cert_knap.to_json().contains(CELF_CERT_SCHEMA));
        }
    }

    #[test]
    fn beats_fixed_stride_on_hot_merge_hub_and_honors_cycle_guard_budget_fallback_and_cancel() {
        // Hot hub at commit 25 with 5 weighted branches converging there, plus cold 40-commit tail.
        let mut commits = Vec::new();
        for i in 0u32..50 {
            let parents = if i == 0 { vec![] } else { vec![i - 1] };
            commits.push(CelfCommitNode {
                oid: synthetic_oid(ObjectFormat::Sha1, i + 100),
                parents,
                bitmap_cost_bytes: 128,
            });
        }
        // Queries heavily weight commit 25 (hot release tag), NOT the cold tip 49!
        let queries = vec![
            CelfQueryTip {
                commit_idx: 25,
                weight: 50,
            },
            CelfQueryTip {
                commit_idx: 49,
                weight: 1,
            },
        ];
        let cert_celf = select_bitmap_commits_celf(
            &commits,
            &queries,
            BitmapSelectionPolicy::UniformCardinality {
                max_commits: 2,
                eval_budget: MAX_CELF_EVAL_BUDGET,
            },
            &mut || true,
        )
        .unwrap();
        let cert_stride = select_bitmap_commits_celf(
            &commits,
            &queries,
            BitmapSelectionPolicy::TopologicalStride {
                stride: 20,
                max_commits: 2,
            },
            &mut || true,
        )
        .unwrap();
        assert!(
            cert_celf.total_objective > cert_stride.total_objective,
            "CELF ({}) must beat fixed stride ({}) on weighted hub workload",
            cert_celf.total_objective,
            cert_stride.total_objective
        );

        // Budget exhaustion falls back deterministically to topological stride!
        let cert_fb = select_bitmap_commits_celf(
            &commits,
            &queries,
            BitmapSelectionPolicy::UniformCardinality {
                max_commits: 2,
                eval_budget: 10,
            },
            &mut || true,
        )
        .unwrap();
        assert_eq!(
            cert_fb.mode,
            EffectiveSelectionMode::TopologicalStrideBudgetFallback
        );
        assert!(cert_fb.verify());

        // Malformed commit DAG cycle fails closed (never infinite loops!).
        let cyclic = vec![
            CelfCommitNode {
                oid: synthetic_oid(ObjectFormat::Sha1, 1),
                parents: vec![1],
                bitmap_cost_bytes: 64,
            },
            CelfCommitNode {
                oid: synthetic_oid(ObjectFormat::Sha1, 2),
                parents: vec![0],
                bitmap_cost_bytes: 64,
            },
        ];
        assert!(matches!(
            select_bitmap_commits_celf(
                &cyclic,
                &[CelfQueryTip {
                    commit_idx: 0,
                    weight: 1
                }],
                BitmapSelectionPolicy::UniformCardinality {
                    max_commits: 1,
                    eval_budget: 100
                },
                &mut || true,
            ),
            Err(CelfRefusal::CycleDetected { .. })
        ));

        // Cancellation between rounds stops cleanly.
        assert_eq!(
            select_bitmap_commits_celf(
                &commits,
                &queries,
                BitmapSelectionPolicy::UniformCardinality {
                    max_commits: 2,
                    eval_budget: MAX_CELF_EVAL_BUDGET
                },
                &mut || false,
            ),
            Err(CelfRefusal::Cancelled)
        );
    }
}
