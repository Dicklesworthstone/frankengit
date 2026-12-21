#![forbid(unsafe_code)]
//! Integer-only Monotone Submodular Knapsack-CELF Context Packet Selector
//! (`frankengit-6f16`, `27-COMBINATORICS-SUBMODULAR`).
//!
//! Maximizes exact integer monotone submodular coverage:
//!
//! `f(S) = sum_{u in U} w_u * concave_log_ppm(sum_{e in S} r(e, u))`
//!
//! subject to token budget `sum_{e in S} token_cost(e) <= B` and item cap
//! `|S| <= max_items`, via Leskovec's Lazy Accelerated Cost-Effective Greedy
//! (best of density-greedy and best feasible singleton):
//!
//! - The variable-cost knapsack floor applies when the item cap cannot bind.
//!   With both constraints active the receipt reports its instance-specific
//!   lower bound from the fractional and cardinality relaxations.
//! - Uniform-cost selection has the cardinality floor of `632_120 ppm`.
//! - **Zero floating point (`f32`/`f64`):** `concave_log_ppm` is a piecewise-
//!   linear integer spline with strictly decreasing positive integer slopes,
//!   giving an exact, rounding-error-free concave function over all `u64` and
//!   zero submodularity violations;
//! - **Permutation invariant:** candidate sorting, priority-queue tie-breaking,
//!   and canonical SHA-256 certificate digests are invariant to input order;
//! - **Deterministic fallback:** falls back cleanly to canonical lexical+graph
//!   top-K when `|V| < min_celf_candidates` or `budget_ms == 0`.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BinaryHeap};

use fgit_codec::{CodecRefusal, Encoder};
use fgit_types::Digest;

use super::refinement_digest;

/// Parts per million (`1_000_000`).
pub const CELF_PPM: u128 = 1_000_000;
/// Default minimum candidate pool size before running CELF instead of canonical top-K.
pub const DEFAULT_MIN_CELF_CANDIDATES: usize = 32;
/// Hard safety ceiling on candidates evaluated by CELF.
pub const HARD_MAX_CELF_CANDIDATES: usize = 1_024;
/// Hard safety ceiling on selected items in one Context Packet.
pub const HARD_MAX_CELF_SELECTED: usize = 128;
/// Theoretical `(1 - 1/sqrt(e))` knapsack guarantee floor in ppm.
pub const KNAPSACK_CELF_THEORY_FLOOR_PPM: u64 = 393_469;
/// Theoretical `(1 - 1/e)` uniform-cardinality guarantee floor in ppm.
pub const UNIFORM_CELF_THEORY_FLOOR_PPM: u64 = 632_120;

/// Piecewise-linear dyadic breakpoints `(width, slope_per_unit)` defining an
/// exact, strictly concave, monotonically increasing integer approximation to
/// `ln(1 + x / 1_000) * 1_000_000`.
///
/// Because `slope` is strictly non-increasing across consecutive intervals and
/// evaluated with pure exact integer multiplication (zero rounding division),
/// `concave_log_ppm(a + d) - concave_log_ppm(a) >= concave_log_ppm(b + d) - concave_log_ppm(b)`
/// holds identically for ALL `0 <= a <= b` and ALL `d >= 0`.
const CONCAVE_SEGMENTS: &[(u64, u128)] = &[
    (1_000, 693),
    (1_000, 405),
    (2_000, 255),
    (4_000, 147),
    (8_000, 79),
    (16_000, 41),
    (32_000, 21),
    (64_000, 10),
    (128_000, 5),
    (256_000, 2),
];
const CONCAVE_TAIL_SLOPE: u128 = 1;

/// Evaluates the exact concave integer log-coverage function `g(x)` with zero
/// floating-point operations and mathematically exact diminishing returns.
#[must_use]
pub fn concave_log_ppm(x: u64) -> u128 {
    let mut rem = x;
    let mut acc: u128 = 0;
    for &(width, slope) in CONCAVE_SEGMENTS {
        if rem <= width {
            return acc.saturating_add(u128::from(rem).saturating_mul(slope));
        }
        acc = acc.saturating_add(u128::from(width).saturating_mul(slope));
        rem -= width;
    }
    acc.saturating_add(u128::from(rem).saturating_mul(CONCAVE_TAIL_SLOPE))
}

/// One pre-authorized candidate eligible for Context Packet subset selection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CelfContextCandidate {
    /// Canonical path bytes uniquely identifying this authorized candidate.
    pub candidate_id: Vec<u8>,
    /// Positive integer token cost `c(e) >= 1` charged against `token_budget`.
    pub token_cost: u64,
    /// Refined lexical+graph+semantic score in Q16 (used for deterministic top-K fallback).
    pub base_rank_score_q16: u64,
    /// Non-negative integer relevance `r(e, u)` across semantic/structural units `u`.
    pub unit_relevances: BTreeMap<u32, u64>,
}

/// Configuration governing [`select_celf_context_packet`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CelfContextConfig {
    /// Maximum total token cost `B` across selected context items.
    pub token_budget: u64,
    /// Maximum number of selected context items (`1..=HARD_MAX_CELF_SELECTED`).
    pub max_items: usize,
    /// Minimum pool size required to engage CELF (below this, canonical top-K runs).
    pub min_celf_candidates: usize,
    /// Caller refinement wall/work budget in milliseconds (`0` triggers deterministic fallback).
    pub budget_ms: u64,
    /// Positive integer weight `w_u` for each unit `u` (missing units default to `1`).
    pub unit_weights: BTreeMap<u32, u64>,
}

impl Default for CelfContextConfig {
    fn default() -> Self {
        Self {
            token_budget: 8_192,
            max_items: 32,
            min_celf_candidates: DEFAULT_MIN_CELF_CANDIDATES,
            budget_ms: 50,
            unit_weights: BTreeMap::new(),
        }
    }
}

/// Explicit reason why CELF selected the deterministic lexical+graph top-K fallback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CelfFallbackReason {
    /// Candidate pool size was below `min_celf_candidates` (default 32).
    BelowCandidateThreshold {
        candidate_count: usize,
        min_candidates: usize,
    },
    /// Caller specified `budget_ms == 0`.
    ZeroTimeBudget,
    /// No candidate fit inside `token_budget`.
    NoFeasibleCandidates,
}

impl CelfFallbackReason {
    /// Canonical snake_case identifier for JSON witnesses.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BelowCandidateThreshold { .. } => "below_candidate_threshold",
            Self::ZeroTimeBudget => "zero_time_budget",
            Self::NoFeasibleCandidates => "no_feasible_candidates",
        }
    }
}

/// Which selection path produced the final Context Packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CelfSelectionMode {
    /// Knapsack-CELF density-greedy solution won (or tied best singleton).
    KnapsackCelfDensity,
    /// Knapsack-CELF best feasible singleton beat density-greedy (`max(S_g, {e*})`).
    KnapsackCelfBestSingleton,
    /// Deterministic canonical lexical+graph top-K fallback.
    DeterministicTopKFallback { reason: CelfFallbackReason },
}

impl CelfSelectionMode {
    /// Canonical snake_case identifier for JSON witnesses.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KnapsackCelfDensity => "knapsack_celf_density",
            Self::KnapsackCelfBestSingleton => "knapsack_celf_best_singleton",
            Self::DeterministicTopKFallback { .. } => "deterministic_topk_fallback",
        }
    }
}

/// One committed step in the lazy CELF greedy trace.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GreedySelectionStep {
    /// 1-based greedy selection ordinal.
    pub step: usize,
    /// Selected candidate path bytes.
    pub candidate_id: Vec<u8>,
    /// Token cost of this candidate.
    pub token_cost: u64,
    /// Exact marginal gain `f(S_{t-1} U {e}) - f(S_{t-1})`.
    pub marginal_gain_ppm: u128,
    /// Exact density `floor(marginal_gain_ppm * 1_000_000 / token_cost)`.
    pub gain_per_token_ppm: u128,
    /// Cumulative objective `f(S_t)` after adding this candidate.
    pub cumulative_value_ppm: u128,
    /// Number of lazy re-evaluations performed before committing this step.
    pub lazy_reevaluations: u32,
}

/// One empirical diminishing-returns verification record on nested sets `A subseteq B`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubmodularityCheckEntry {
    /// Cardinality of smaller set `A`.
    pub subset_a_size: usize,
    /// Cardinality of larger superset `B`.
    pub subset_b_size: usize,
    /// Probe candidate `e not in B`.
    pub candidate_id: Vec<u8>,
    /// Marginal gain `f(A U {e}) - f(A)`.
    pub gain_a_ppm: u128,
    /// Marginal gain `f(B U {e}) - f(B)`.
    pub gain_b_ppm: u128,
    /// `true` iff `gain_a_ppm >= gain_b_ppm`.
    pub holds: bool,
}

/// Typed refusal for invalid CELF configuration or candidate inputs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CelfSelectionRefusal {
    /// `token_budget` or `max_items` was zero or exceeded hard safety bounds.
    InvalidBudget { detail: &'static str },
    /// Invalid identity, conflicting candidate data, or an unrepresentable cost or score.
    InvalidCandidate { detail: &'static str },
    /// Canonical digest encoding failed.
    Codec(CodecRefusal),
}

/// Complete auditable receipt for one Context Packet subset selection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CelfContextSelectionReceipt {
    /// Selection path used (`knapsack_celf_*` or `deterministic_topk_fallback`).
    pub mode: CelfSelectionMode,
    /// Number of unique pre-authorized candidates considered.
    pub candidate_count: usize,
    /// Configured token budget `B`.
    pub token_budget: u64,
    /// Total tokens consumed by `selected_ids` (`<= token_budget`).
    pub total_tokens: u64,
    /// Selected candidate path bytes in selection order.
    pub selected_ids: Vec<Vec<u8>>,
    /// Achieved exact integer objective `f(S)`.
    pub achieved_ppm: u128,
    /// Exact integer online LP / marginal upper bound `UB >= OPT >= achieved_ppm`.
    pub upper_bound_ppm: u128,
    /// Exact integer ratio `floor(achieved_ppm * 1_000_000 / upper_bound_ppm)` (`0..=1_000_000`).
    pub guarantee_ratio_ppm: u64,
    /// Greedy trace emitted during density-CELF (empty on fallback).
    pub trace: Vec<GreedySelectionStep>,
    /// Empirical diminishing-returns audit checks (`f(A+e)-f(A) >= f(B+e)-f(B)`).
    pub submodularity_checks: Vec<SubmodularityCheckEntry>,
    /// Count of submodularity violations observed (invariant: always 0).
    pub submodularity_violations: usize,
    /// Canonical SHA-256 commitment over mode, budget, selection, trace, and bounds.
    pub certificate_digest: Digest,
}

/// Evaluates `f(coverage)` from an accumulated per-unit coverage map.
#[must_use]
pub fn evaluate_coverage_objective(
    coverage: &BTreeMap<u32, u64>,
    unit_weights: &BTreeMap<u32, u64>,
) -> u128 {
    let mut total: u128 = 0;
    for (&unit, &cov) in coverage {
        if cov == 0 {
            continue;
        }
        let w = u128::from(unit_weights.get(&unit).copied().unwrap_or(1).max(1));
        total = total.saturating_add(w.saturating_mul(concave_log_ppm(cov)));
    }
    total
}

/// Computes exact marginal gain `f(S U {cand}) - f(S)` without mutating `coverage`.
#[must_use]
pub fn marginal_gain_ppm(
    coverage: &BTreeMap<u32, u64>,
    cand: &CelfContextCandidate,
    unit_weights: &BTreeMap<u32, u64>,
) -> u128 {
    let mut gain: u128 = 0;
    for (&unit, &rel) in &cand.unit_relevances {
        if rel == 0 {
            continue;
        }
        let before = coverage.get(&unit).copied().unwrap_or(0);
        let after = before.saturating_add(rel);
        let delta = concave_log_ppm(after).saturating_sub(concave_log_ppm(before));
        let w = u128::from(unit_weights.get(&unit).copied().unwrap_or(1).max(1));
        gain = gain.saturating_add(w.saturating_mul(delta));
    }
    gain
}

fn add_candidate_coverage(coverage: &mut BTreeMap<u32, u64>, cand: &CelfContextCandidate) {
    for (&unit, &rel) in &cand.unit_relevances {
        if rel == 0 {
            continue;
        }
        let slot = coverage.entry(unit).or_insert(0);
        *slot = slot.saturating_add(rel);
    }
}

/// Monotonicity lets us check the score domain once before ranking. The
/// objective on the entire pool bounds every selected subset and marginal.
fn validate_score_range<E: From<CelfSelectionRefusal>>(
    candidates: &[CelfContextCandidate],
    weights: &BTreeMap<u32, u64>,
    checkpoint: &mut impl FnMut() -> Result<(), E>,
) -> Result<(), E> {
    let mut coverage = BTreeMap::new();
    for candidate in candidates {
        checkpoint()?;
        for (&unit, &relevance) in &candidate.unit_relevances {
            let total = coverage.entry(unit).or_insert(0_u64);
            *total =
                total
                    .checked_add(relevance)
                    .ok_or(CelfSelectionRefusal::InvalidCandidate {
                        detail: "candidate pool exceeds the unit coverage range",
                    })?;
        }
    }
    coverage
        .into_iter()
        .try_fold(0_u128, |sum, (unit, total)| {
            let w = u128::from(weights.get(&unit).copied().unwrap_or(1).max(1));
            sum.checked_add(w.checked_mul(concave_log_ppm(total))?)
        })
        .ok_or(CelfSelectionRefusal::InvalidCandidate {
            detail: "candidate pool exceeds the objective range",
        })?;
    Ok(())
}

/// Compare exact ratios. After division the cross products of remainders
/// and positive u64 costs always fit in u128, even for very large scores.
fn compare_density(a: u128, a_cost: u64, b: u128, b_cost: u64) -> Ordering {
    let (x, y) = (u128::from(a_cost), u128::from(b_cost));
    (a / x)
        .cmp(&(b / y))
        .then_with(|| ((a % x) * y).cmp(&((b % y) * x)))
}

fn density_ppm(gain: u128, token_cost: u64) -> Result<u128, CelfSelectionRefusal> {
    let cost = u128::from(token_cost);
    (gain / cost)
        .checked_mul(CELF_PPM)
        .and_then(|whole| whole.checked_add((gain % cost) * CELF_PPM / cost))
        .ok_or(CelfSelectionRefusal::InvalidCandidate {
            detail: "gain per token exceeds the receipt range",
        })
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct CelfHeapEntry {
    token_cost: u64,
    gain: u128,
    idx: usize,
    candidate_id: Vec<u8>,
    evaluated_round: usize,
}

impl Ord for CelfHeapEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        compare_density(self.gain, self.token_cost, other.gain, other.token_cost)
            .then_with(|| self.gain.cmp(&other.gain))
            // Smaller candidate_id wins ties deterministically (BinaryHeap is a max-heap).
            .then_with(|| other.candidate_id.cmp(&self.candidate_id))
            .then_with(|| other.idx.cmp(&self.idx))
            .then_with(|| self.token_cost.cmp(&other.token_cost))
            .then_with(|| self.evaluated_round.cmp(&other.evaluated_round))
    }
}

impl PartialOrd for CelfHeapEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Computes an exact integer online upper bound on `OPT` from the current
/// partial solution `S` and all unselected items' marginal gains `delta(e | S)`:
///
/// By submodularity, for every feasible `S*` (`cost(S*) <= B`, `|S*| <= K`):
/// `f(S*) <= f(S) + sum_{e in S* \ S} delta(e | S)`.
/// Solving the fractional relaxation over remaining candidates (bounded by
/// both total token budget `B` and cardinality `K`) gives a provable integer
/// upper bound `UB >= OPT`.
fn compute_online_upper_bound_ppm(
    current_value: u128,
    remaining_gains: &[(u128, u64)],
    token_budget: u64,
    max_items: usize,
) -> u128 {
    if remaining_gains.is_empty() || token_budget == 0 || max_items == 0 {
        return current_value;
    }
    // Bound 1: cardinality relaxation (top `max_items` gains).
    let mut by_gain: Vec<u128> = remaining_gains.iter().map(|&(g, _)| g).collect();
    by_gain.sort_unstable_by(|a, b| b.cmp(a));
    let card_add: u128 = by_gain
        .iter()
        .take(max_items)
        .copied()
        .fold(0_u128, u128::saturating_add);
    let card_ub = current_value.saturating_add(card_add);

    // Bound 2: fractional knapsack relaxation over full token budget `B`
    // (ceiling division guarantees the integer bound never underestimates).
    let mut by_density = remaining_gains.to_vec();
    by_density.sort_unstable_by(|&(a, x), &(b, y)| compare_density(b, y, a, x));
    let mut rem_tokens = token_budget;
    let mut knap_add: u128 = 0;
    for (gain, cost) in by_density {
        if rem_tokens == 0 {
            break;
        }
        if cost <= rem_tokens {
            knap_add = knap_add.saturating_add(gain);
            rem_tokens -= cost;
        } else {
            // The fractional contribution is at most gain. Splitting before
            // multiplication preserves its ceiling even when gain * rem overflows.
            let (rem, cost) = (u128::from(rem_tokens), u128::from(cost));
            let frac = (gain / cost) * rem + ((gain % cost) * rem).div_ceil(cost);
            knap_add = knap_add.saturating_add(frac);
            rem_tokens = 0;
        }
    }
    let knap_ub = current_value.saturating_add(knap_add);
    card_ub.min(knap_ub)
}

/// Selects a token-budgeted Context Packet from pre-authorized candidates using
/// Lazy Accelerated Cost-Effective Knapsack-CELF with exact integer submodular
/// guarantees, empirical diminishing-returns verification, and canonical digest.
///
/// # Errors
///
/// Returns [`CelfSelectionRefusal`] for invalid budgets, conflicting costs or
/// relevances for one identity, or a pool whose combined coverage, objective
/// or selected trace density cannot be represented exactly.
pub fn select_celf_context_packet(
    raw_candidates: &[CelfContextCandidate],
    config: &CelfContextConfig,
) -> Result<CelfContextSelectionReceipt, CelfSelectionRefusal> {
    select_celf_context_packet_with_checkpoint(raw_candidates, config, || Ok(()))
}

/// Selects the same packet while the caller's request remains live. All work
/// stays local until the final checkpoint, including the ranked fallback.
///
/// # Errors
///
/// Propagates the first checkpoint error or selection refusal without returning
/// a partial trace, recommendation or certificate.
pub fn select_celf_context_packet_with_checkpoint<E: From<CelfSelectionRefusal>>(
    raw_candidates: &[CelfContextCandidate],
    config: &CelfContextConfig,
    mut checkpoint: impl FnMut() -> Result<(), E>,
) -> Result<CelfContextSelectionReceipt, E> {
    checkpoint()?;
    if config.token_budget == 0 {
        return Err(CelfSelectionRefusal::InvalidBudget {
            detail: "token_budget must be positive",
        }
        .into());
    }
    if config.max_items == 0 || config.max_items > HARD_MAX_CELF_SELECTED {
        return Err(CelfSelectionRefusal::InvalidBudget {
            detail: "max_items must be within 1..=128",
        }
        .into());
    }
    if raw_candidates.len() > HARD_MAX_CELF_CANDIDATES {
        return Err(CelfSelectionRefusal::InvalidCandidate {
            detail: "candidate count exceeds HARD_MAX_CELF_CANDIDATES",
        }
        .into());
    }

    // Canonicalize candidate order and deduplicate by `candidate_id` so input
    // permutation can NEVER alter selection, traces, or certificate digests.
    let mut canonical: BTreeMap<Vec<u8>, CelfContextCandidate> = BTreeMap::new();
    for cand in raw_candidates {
        checkpoint()?;
        if cand.candidate_id.is_empty() {
            return Err(CelfSelectionRefusal::InvalidCandidate {
                detail: "candidate_id must be non-empty",
            }
            .into());
        }
        if cand.token_cost == 0 {
            return Err(CelfSelectionRefusal::InvalidCandidate {
                detail: "token_cost must be positive",
            }
            .into());
        }
        let Some(existing) = canonical.get_mut(&cand.candidate_id) else {
            canonical.insert(cand.candidate_id.clone(), cand.clone());
            continue;
        };
        if existing.token_cost != cand.token_cost
            || existing.unit_relevances != cand.unit_relevances
        {
            return Err(CelfSelectionRefusal::InvalidCandidate {
                detail: "same candidate_id has conflicting cost or unit relevances",
            }
            .into());
        }
        existing.base_rank_score_q16 = existing.base_rank_score_q16.max(cand.base_rank_score_q16);
    }
    let candidates: Vec<CelfContextCandidate> = canonical.into_values().collect();
    let candidate_count = candidates.len();
    validate_score_range(&candidates, &config.unit_weights, &mut checkpoint)?;
    checkpoint()?;

    // Check deterministic fallback triggers first (`budget_ms == 0` or `|V| < min`).
    let fallback_reason = if config.budget_ms == 0 {
        Some(CelfFallbackReason::ZeroTimeBudget)
    } else if candidate_count < config.min_celf_candidates {
        Some(CelfFallbackReason::BelowCandidateThreshold {
            candidate_count,
            min_candidates: config.min_celf_candidates,
        })
    } else if !candidates
        .iter()
        .any(|c| c.token_cost <= config.token_budget)
    {
        Some(CelfFallbackReason::NoFeasibleCandidates)
    } else {
        None
    };

    if let Some(reason) = fallback_reason {
        let mut ranked: Vec<_> = candidates.iter().collect();
        ranked.sort_by(|a, b| {
            b.base_rank_score_q16
                .cmp(&a.base_rank_score_q16)
                .then_with(|| a.candidate_id.cmp(&b.candidate_id))
        });
        let mut selected_ids = Vec::new();
        let mut coverage: BTreeMap<u32, u64> = BTreeMap::new();
        let mut total_tokens: u64 = 0;
        for cand in ranked {
            checkpoint()?;
            if selected_ids.len() >= config.max_items {
                break;
            }
            if cand.token_cost <= config.token_budget - total_tokens {
                total_tokens += cand.token_cost;
                add_candidate_coverage(&mut coverage, cand);
                selected_ids.push(cand.candidate_id.clone());
            }
        }
        let achieved_ppm = evaluate_coverage_objective(&coverage, &config.unit_weights);
        let mut initial_gains = Vec::with_capacity(candidate_count);
        let empty = BTreeMap::new();
        for candidate in &candidates {
            checkpoint()?;
            initial_gains.push((
                marginal_gain_ppm(&empty, candidate, &config.unit_weights),
                candidate.token_cost,
            ));
        }
        let upper_bound_ppm = compute_online_upper_bound_ppm(
            0,
            &initial_gains,
            config.token_budget,
            config.max_items,
        )
        .max(achieved_ppm);
        let guarantee_ratio_ppm = compute_ratio_ppm(achieved_ppm, upper_bound_ppm);
        let mode = CelfSelectionMode::DeterministicTopKFallback { reason };
        let digest = compute_certificate_digest(&CelfDigestInputs {
            mode,
            candidate_count,
            token_budget: config.token_budget,
            total_tokens,
            selected_ids: &selected_ids,
            achieved_ppm,
            upper_bound_ppm,
            trace: &[],
            submodularity_violations: 0,
        })?;
        checkpoint()?;
        return Ok(CelfContextSelectionReceipt {
            mode,
            candidate_count,
            token_budget: config.token_budget,
            total_tokens,
            selected_ids,
            achieved_ppm,
            upper_bound_ppm,
            guarantee_ratio_ppm,
            trace: Vec::new(),
            submodularity_checks: Vec::new(),
            submodularity_violations: 0,
            certificate_digest: digest,
        });
    }

    // Stage 1: Compute singleton objective f({e}) for every candidate, finding best feasible singleton e*.
    let empty_cov: BTreeMap<u32, u64> = BTreeMap::new();
    let mut heap: BinaryHeap<CelfHeapEntry> = BinaryHeap::with_capacity(candidate_count);
    let mut best_singleton: Option<(usize, u128)> = None;
    let mut initial_gains: Vec<(u128, u64)> = Vec::with_capacity(candidate_count);

    for (idx, cand) in candidates.iter().enumerate() {
        checkpoint()?;
        let g = marginal_gain_ppm(&empty_cov, cand, &config.unit_weights);
        initial_gains.push((g, cand.token_cost));
        if cand.token_cost <= config.token_budget {
            let better = match best_singleton {
                None => true,
                Some((prev_idx, prev_g)) => {
                    g > prev_g
                        || (g == prev_g && cand.candidate_id < candidates[prev_idx].candidate_id)
                }
            };
            if better {
                best_singleton = Some((idx, g));
            }
            heap.push(CelfHeapEntry {
                token_cost: cand.token_cost,
                gain: g,
                idx,
                candidate_id: cand.candidate_id.clone(),
                evaluated_round: 0,
            });
        }
    }

    let mut tightest_ub =
        compute_online_upper_bound_ppm(0, &initial_gains, config.token_budget, config.max_items);

    // Stage 2: Lazy Accelerated Cost-Effective Greedy (CELF).
    let mut coverage: BTreeMap<u32, u64> = BTreeMap::new();
    let mut selected_indices: Vec<usize> = Vec::new();
    let mut selected_mask = vec![false; candidate_count];
    let mut total_tokens: u64 = 0;
    let mut current_value: u128 = 0;
    let mut trace: Vec<GreedySelectionStep> = Vec::new();
    let mut round: usize = 0;
    let mut snapshot_coverages: Vec<(usize, BTreeMap<u32, u64>)> = vec![(0, BTreeMap::new())];

    while selected_indices.len() < config.max_items {
        let mut reevals: u32 = 0;
        let committed = loop {
            checkpoint()?;
            let Some(mut top) = heap.pop() else {
                break None;
            };
            if selected_mask[top.idx] {
                continue;
            }
            let cand = &candidates[top.idx];
            if cand.token_cost > config.token_budget - total_tokens {
                continue;
            }
            if top.evaluated_round == round {
                break Some(top);
            }
            top.gain = marginal_gain_ppm(&coverage, cand, &config.unit_weights);
            top.evaluated_round = round;
            reevals = reevals.saturating_add(1);
            // Compare exact ratios and resolve ties by gain and identity.
            let beats_next = heap.peek().is_none_or(|next| top >= *next);
            if beats_next {
                break Some(top);
            }
            heap.push(top);
        };

        let Some(chosen) = committed else {
            break;
        };
        let cand = &candidates[chosen.idx];
        total_tokens += cand.token_cost;
        add_candidate_coverage(&mut coverage, cand);
        current_value += chosen.gain;
        selected_mask[chosen.idx] = true;
        selected_indices.push(chosen.idx);
        round += 1;

        trace.push(GreedySelectionStep {
            step: round,
            candidate_id: cand.candidate_id.clone(),
            token_cost: cand.token_cost,
            marginal_gain_ppm: chosen.gain,
            gain_per_token_ppm: density_ppm(chosen.gain, cand.token_cost)?,
            cumulative_value_ppm: current_value,
            lazy_reevaluations: reevals,
        });

        // Capture a bounded prefix of nested subset snapshots for empirical submodularity verification.
        if snapshot_coverages.len() < 4 {
            snapshot_coverages.push((selected_indices.len(), coverage.clone()));
        }

        // Refine online submodular upper bound at the current solution S_round.
        if round <= 8 {
            let mut rem: Vec<(u128, u64)> = Vec::new();
            for (idx, other) in candidates.iter().enumerate() {
                checkpoint()?;
                if !selected_mask[idx] {
                    rem.push((
                        marginal_gain_ppm(&coverage, other, &config.unit_weights),
                        other.token_cost,
                    ));
                }
            }
            let ub_now = compute_online_upper_bound_ppm(
                current_value,
                &rem,
                config.token_budget,
                config.max_items,
            );
            tightest_ub = tightest_ub.min(ub_now);
        }
    }

    // Stage 3: Empirical submodularity audit: check f(A U {e}) - f(A) >= f(B U {e}) - f(B)
    // across nested prefix sets A subseteq B and remaining probe elements e not in B.
    let mut submodularity_checks: Vec<SubmodularityCheckEntry> = Vec::new();
    let mut submodularity_violations: usize = 0;
    if snapshot_coverages.len() >= 2 {
        let (a_size, ref cov_a) = snapshot_coverages[0];
        let (b_size, ref cov_b) = snapshot_coverages[snapshot_coverages.len() - 1];
        for (idx, cand) in candidates.iter().enumerate() {
            checkpoint()?;
            if selected_mask[idx] {
                continue;
            }
            let gain_a = marginal_gain_ppm(cov_a, cand, &config.unit_weights);
            let gain_b = marginal_gain_ppm(cov_b, cand, &config.unit_weights);
            let holds = gain_a >= gain_b;
            if !holds {
                submodularity_violations += 1;
            }
            submodularity_checks.push(SubmodularityCheckEntry {
                subset_a_size: a_size,
                subset_b_size: b_size,
                candidate_id: cand.candidate_id.clone(),
                gain_a_ppm: gain_a,
                gain_b_ppm: gain_b,
                holds,
            });
            if submodularity_checks.len() >= 16 {
                break;
            }
        }
    }

    // Stage 4: Leskovec Knapsack-CELF comparison: max(density_greedy, best_singleton).
    let (mode, final_ids, final_tokens, achieved_ppm) = match best_singleton {
        Some((s_idx, s_val)) if s_val > current_value => (
            CelfSelectionMode::KnapsackCelfBestSingleton,
            vec![candidates[s_idx].candidate_id.clone()],
            candidates[s_idx].token_cost,
            s_val,
        ),
        _ => (
            CelfSelectionMode::KnapsackCelfDensity,
            selected_indices
                .iter()
                .map(|&idx| candidates[idx].candidate_id.clone())
                .collect(),
            total_tokens,
            current_value,
        ),
    };

    let upper_bound_ppm = tightest_ub.max(achieved_ppm);
    let guarantee_ratio_ppm = compute_ratio_ppm(achieved_ppm, upper_bound_ppm);
    let digest = compute_certificate_digest(&CelfDigestInputs {
        mode,
        candidate_count,
        token_budget: config.token_budget,
        total_tokens: final_tokens,
        selected_ids: &final_ids,
        achieved_ppm,
        upper_bound_ppm,
        trace: &trace,
        submodularity_violations,
    })?;
    checkpoint()?;
    Ok(CelfContextSelectionReceipt {
        mode,
        candidate_count,
        token_budget: config.token_budget,
        total_tokens: final_tokens,
        selected_ids: final_ids,
        achieved_ppm,
        upper_bound_ppm,
        guarantee_ratio_ppm,
        trace,
        submodularity_checks,
        submodularity_violations,
        certificate_digest: digest,
    })
}

fn compute_ratio_ppm(achieved: u128, upper_bound: u128) -> u64 {
    if upper_bound == 0 {
        return 1_000_000;
    }
    if let Some(product) = achieved.checked_mul(CELF_PPM) {
        return u64::try_from(product / upper_bound).unwrap_or(1_000_000);
    }
    // Find the largest ppm value p for which achieved / p >= upper / 1e6.
    // This uses at most 20 exact comparisons, with no wide product.
    let (mut low, mut high) = (0_u64, 1_000_000_u64);
    while low < high {
        let mid = low + (high - low).div_ceil(2);
        if compare_density(achieved, mid, upper_bound, 1_000_000).is_lt() {
            high = mid - 1;
        } else {
            low = mid;
        }
    }
    low
}

struct CelfDigestInputs<'a> {
    mode: CelfSelectionMode,
    candidate_count: usize,
    token_budget: u64,
    total_tokens: u64,
    selected_ids: &'a [Vec<u8>],
    achieved_ppm: u128,
    upper_bound_ppm: u128,
    trace: &'a [GreedySelectionStep],
    submodularity_violations: usize,
}

fn compute_certificate_digest(inp: &CelfDigestInputs<'_>) -> Result<Digest, CelfSelectionRefusal> {
    let mut enc = Encoder::new();
    enc.write_bytes("celf.mode", inp.mode.as_str().as_bytes())
        .map_err(CelfSelectionRefusal::Codec)?;
    enc.write_scalar(inp.candidate_count as u64);
    enc.write_scalar(inp.token_budget);
    enc.write_scalar(inp.total_tokens);
    enc.write_bytes("celf.achieved", &inp.achieved_ppm.to_be_bytes())
        .map_err(CelfSelectionRefusal::Codec)?;
    enc.write_bytes("celf.upper_bound", &inp.upper_bound_ppm.to_be_bytes())
        .map_err(CelfSelectionRefusal::Codec)?;
    enc.write_scalar(inp.submodularity_violations as u64);
    enc.write_sequence("celf.selected", inp.selected_ids, |out, id| {
        out.write_bytes("celf.id", id)
    })
    .map_err(CelfSelectionRefusal::Codec)?;
    enc.write_sequence("celf.trace", inp.trace, |out, step| {
        out.write_scalar(step.step as u64);
        out.write_bytes("step.id", &step.candidate_id)?;
        out.write_scalar(step.token_cost);
        out.write_bytes("step.gain", &step.marginal_gain_ppm.to_be_bytes())?;
        out.write_bytes("step.density", &step.gain_per_token_ppm.to_be_bytes())?;
        out.write_bytes("step.cum", &step.cumulative_value_ppm.to_be_bytes())
    })
    .map_err(CelfSelectionRefusal::Codec)?;
    refinement_digest(b"celf-context-packet-v1", enc.as_bytes())
        .map_err(CelfSelectionRefusal::Codec)
}
