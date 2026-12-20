#![forbid(unsafe_code)]

//! Lineage-Driven Fault Injection (LDFI) minimal-hitting-set solver, bounded
//! fault-cut explorer, and conservative seeded fallback (`frankengit-pqhf`,
//! `alien_cs_graveyard §13.13 / §6.15 / §6.20`).
//!
//! Strictly `L2`: trait-generic over [`LdfiSubject`], zero `L2 -> L4` imports,
//! zero floating point, deterministic under explicit seed and step/wall budgets.

use core::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use crate::lineage::{FaultHook, InvariantId, LineageFormula, LineageGraph, LineageOpKind};
use crate::minimize::minimize_hierarchical_pair;
use crate::rng::SeededEntropy;

/// Default maximum fault cut cardinality explored by LDFI (`1`, `2`, `3`-fault cuts).
pub const DEFAULT_MAX_CUT_SIZE: usize = 3;
/// Hard safety cap on hitting sets returned by one solver invocation.
pub const MAX_HITTING_SETS: usize = 256;
/// Hard safety cap on branch-and-bound solver nodes per invocation.
pub const MAX_SOLVER_STEPS: usize = 8_192;
/// Default oracle-call budget allocated to hierarchical delta debugging per violation.
pub const DEFAULT_SHRINK_ORACLE_BUDGET: usize = 256;

/// Execution mode reported in LDFI receipts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LdfiMode {
    /// Active lineage-driven minimal hitting-set exploration.
    LineageDriven,
    /// Conservative deterministic fallback activated when lineage capture is
    /// incomplete or hitting-set cuts exhaust before budget.
    SeededFallback,
}

impl LdfiMode {
    /// Stable lowercase token emitted in `frankengit.e2e.v1` NDJSON receipts.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LineageDriven => "lineage_driven",
            Self::SeededFallback => "seeded_fallback",
        }
    }
}

/// One concrete, exportable protocol step recorded during an LDFI run
/// (directly projectable onto `proofs/fg041/Refinement.lean` via
/// `fgit-proof-bridge::ldfi_export`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LdfiProtocolStep {
    pub concrete_index: u32,
    pub op: LineageOpKind,
    pub tx_slot: u32,
    pub predecessor_generation: u64,
    pub generation_after: u64,
    pub decision_sequence_after: u64,
    pub repository_sequence_after: u64,
    pub policy_epoch_after: u64,
    pub ref_effects: Vec<u32>,
    pub forge_effects: Vec<u32>,
    pub coupled_forge_required: bool,
    pub label: String,
}

/// One minimal hitting set (fault cut) ranked by integer expected invariant-risk
/// reduction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RankedFaultCut {
    /// Ordered set of faults to inject simultaneously (`1..=max_cut_size`).
    pub faults: Vec<FaultHook>,
    /// Deterministic integer risk-reduction score (higher = higher priority).
    pub risk_score: u64,
    /// Distinct core invariants touched by this fault cut.
    pub covered_invariants: Vec<InvariantId>,
}

/// Result of converting a [`LineageFormula`] into support clauses (sets of
/// fault hooks where hitting >=1 element in EVERY clause cuts the formula).
#[must_use]
pub fn formula_to_support_clauses(formula: &LineageFormula) -> Vec<BTreeSet<FaultHook>> {
    let raw = expand_clauses(formula, 64);
    minimize_clauses(raw)
}

fn expand_clauses(formula: &LineageFormula, max_clauses: usize) -> Vec<BTreeSet<FaultHook>> {
    match formula {
        LineageFormula::Atom(hook) => {
            let mut set = BTreeSet::new();
            set.insert(hook.clone());
            vec![set]
        }
        // `And([A, B])`: cutting EITHER A OR B cuts the whole conjunction!
        // Therefore every clause of A unions with every clause of B (cross-union).
        LineageFormula::And(children) => {
            let mut acc: Vec<BTreeSet<FaultHook>> = vec![BTreeSet::new()];
            for child in children {
                let child_clauses = expand_clauses(child, max_clauses);
                if child_clauses.is_empty() {
                    continue;
                }
                let mut next = Vec::new();
                for left in &acc {
                    for right in &child_clauses {
                        let mut merged = left.clone();
                        merged.extend(right.iter().cloned());
                        next.push(merged);
                        if next.len() >= max_clauses {
                            break;
                        }
                    }
                    if next.len() >= max_clauses {
                        break;
                    }
                }
                acc = minimize_clauses(next);
            }
            acc.into_iter().filter(|c| !c.is_empty()).collect()
        }
        // `Or([A, B])`: redundant derivations! Cutting the disjunction requires
        // cutting ALL children simultaneously -> concatenate their clause sets.
        LineageFormula::Or(children) => {
            let mut out = Vec::new();
            for child in children {
                for clause in expand_clauses(child, max_clauses) {
                    if !clause.is_empty() {
                        out.push(clause);
                    }
                    if out.len() >= max_clauses {
                        break;
                    }
                }
                if out.len() >= max_clauses {
                    break;
                }
            }
            minimize_clauses(out)
        }
    }
}

/// Removes duplicate and subsumed supersets from a list of clauses so the
/// hitting-set solver operates on minimal hyperedges.
fn minimize_clauses(mut clauses: Vec<BTreeSet<FaultHook>>) -> Vec<BTreeSet<FaultHook>> {
    clauses.retain(|c| !c.is_empty());
    clauses.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
    let mut minimal: Vec<BTreeSet<FaultHook>> = Vec::with_capacity(clauses.len());
    for candidate in clauses {
        if minimal
            .iter()
            .any(|existing| existing.is_subset(&candidate))
        {
            continue;
        }
        minimal.push(candidate);
    }
    minimal
}

/// Computes exact minimal hitting sets (up to `max_cut_size`) over `clauses`
/// using deterministic iterative-deepening branch-and-bound, ranked by integer
/// expected invariant-risk reduction (zero floating point).
#[must_use]
pub fn compute_minimal_hitting_sets(
    clauses: &[BTreeSet<FaultHook>],
    hook_invariants: &BTreeMap<FaultHook, BTreeSet<InvariantId>>,
    max_cut_size: usize,
    max_results: usize,
) -> (Vec<RankedFaultCut>, bool) {
    let minimal_clauses = minimize_clauses(clauses.to_vec());
    let limit = max_results.min(MAX_HITTING_SETS);
    if minimal_clauses.is_empty() || max_cut_size == 0 || limit == 0 {
        return (Vec::new(), false);
    }

    let mut found: Vec<BTreeSet<FaultHook>> = Vec::new();
    let mut steps = 0_usize;
    let mut truncated = false;

    // Iterative deepening by cut size 1, 2, ..., max_cut_size guarantees every
    // smaller minimal hitting set is discovered BEFORE any larger candidate,
    // making subset-minimality checks exact and fast!
    for target_size in 1..=max_cut_size {
        let mut current = BTreeSet::new();
        search_hitting_sets(
            &minimal_clauses,
            target_size,
            &mut current,
            &mut found,
            limit,
            &mut steps,
            &mut truncated,
        );
        if found.len() >= limit || truncated {
            break;
        }
    }

    let mut ranked: Vec<RankedFaultCut> = found
        .into_iter()
        .map(|set| rank_cut(set, hook_invariants))
        .collect();
    ranked.sort_by(|a, b| {
        a.faults
            .len()
            .cmp(&b.faults.len())
            .then_with(|| b.risk_score.cmp(&a.risk_score))
            .then_with(|| a.faults.cmp(&b.faults))
    });
    (ranked, truncated)
}

fn search_hitting_sets(
    clauses: &[BTreeSet<FaultHook>],
    remaining: usize,
    current: &mut BTreeSet<FaultHook>,
    found: &mut Vec<BTreeSet<FaultHook>>,
    limit: usize,
    steps: &mut usize,
    truncated: &mut bool,
) {
    if found.len() >= limit {
        return;
    }
    if *steps >= MAX_SOLVER_STEPS {
        *truncated = true;
        return;
    }
    *steps += 1;

    // Reject any branch already subsumed by an existing smaller hitting set.
    if found.iter().any(|existing| existing.is_subset(current)) {
        return;
    }

    // Pick the smallest uncovered clause (MRV heuristic, deterministic tie-break).
    let next_clause = clauses
        .iter()
        .filter(|clause| clause.is_disjoint(current))
        .min_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));

    let Some(clause) = next_clause else {
        // Every clause is hit! Check strict minimality (redundant elements impossible
        // when iterative deepening found all smaller sets, double-checked here).
        if !found.iter().any(|existing| existing.is_subset(current)) {
            found.push(current.clone());
        }
        return;
    };

    if remaining == 0 {
        return;
    }

    for hook in clause {
        if found.len() >= limit || *truncated {
            break;
        }
        if !current.insert(hook.clone()) {
            continue;
        }
        search_hitting_sets(
            clauses,
            remaining - 1,
            current,
            found,
            limit,
            steps,
            truncated,
        );
        current.remove(hook);
    }
}

fn rank_cut(
    set: BTreeSet<FaultHook>,
    hook_invariants: &BTreeMap<FaultHook, BTreeSet<InvariantId>>,
) -> RankedFaultCut {
    let mut invs = BTreeSet::new();
    let mut fault_weight_sum = 0_u64;
    for hook in &set {
        fault_weight_sum = fault_weight_sum.saturating_add(u64::from(hook.kind.priority_weight()));
        if let Some(covered) = hook_invariants.get(hook) {
            invs.extend(covered.iter().copied());
        }
    }
    let inv_weight_sum: u64 = invs.iter().map(|inv| u64::from(inv.risk_weight())).sum();
    // Smaller cuts earn higher risk-reduction per injected fault (exact integer arithmetic).
    let cut_len = u64::try_from(set.len().max(1)).unwrap_or(1);
    let risk_score =
        (inv_weight_sum.saturating_mul(100) + fault_weight_sum.saturating_mul(10)) / cut_len;
    RankedFaultCut {
        faults: set.into_iter().collect(),
        risk_score,
        covered_invariants: invs.into_iter().collect(),
    }
}

/// Configuration for one bounded, deterministic LDFI campaign.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LdfiConfig {
    pub seed: u64,
    pub max_injections: usize,
    pub max_wall_ms: u64,
    pub max_cut_size: usize,
    pub shrink_oracle_budget: usize,
    pub stop_on_first_violation: bool,
    pub target_invariants: Vec<InvariantId>,
}

impl Default for LdfiConfig {
    fn default() -> Self {
        Self {
            seed: 0x1DF1_0001,
            max_injections: 64,
            max_wall_ms: 15_000,
            max_cut_size: DEFAULT_MAX_CUT_SIZE,
            shrink_oracle_budget: DEFAULT_SHRINK_ORACLE_BUDGET,
            stop_on_first_violation: false,
            target_invariants: InvariantId::ALL.to_vec(),
        }
    }
}

/// Baseline observation returned by [`LdfiSubject::run_baseline`].
#[derive(Clone, Debug)]
pub struct BaselineObservation {
    pub trace_name: String,
    pub genesis_generation: u64,
    pub lineage: LineageGraph,
    /// Optional explicit AND/OR provenance formula; if `None`, clauses are
    /// derived automatically from [`LineageGraph::sink_support_clauses`].
    pub formula: Option<LineageFormula>,
    pub steps: Vec<LdfiProtocolStep>,
}

/// Observed invariant violation from executing a subject under a fault cut.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LdfiViolation {
    pub invariant: InvariantId,
    pub detail: String,
    pub trace_name: String,
    pub genesis_generation: u64,
    pub steps: Vec<LdfiProtocolStep>,
}

/// Outcome of executing one injected fault cut on an [`LdfiSubject`].
#[derive(Clone, Debug)]
pub enum FaultRunOutcome {
    /// All invariants held; optionally supplies a newly discovered alternative
    /// derivation clause (redundant path!) for the LDFI feedback loop.
    InvariantHeld {
        recovered_support_clause: Option<BTreeSet<FaultHook>>,
        steps: Vec<LdfiProtocolStep>,
    },
    /// At least one invariant failed under the injected fault cut.
    Violated(LdfiViolation),
}

/// Trait-generic (`L2`) system-under-test boundary for LDFI campaigns.
///
/// Live `OneNode` + `FsqliteAuthorityStore` + `fgit-admission` adapters live in
/// `crates/fgit-node` (`L4`) and implement this trait without inverting crate layers.
pub trait LdfiSubject {
    /// Runs the 0-fault baseline to capture the causal [`LineageGraph`] and
    /// initial derivation support clauses.
    fn run_baseline(&mut self, seed: u64) -> Result<BaselineObservation, String>;

    /// Executes the subject under the exact fault cut `faults` and verifies all
    /// configured invariants.
    fn execute_with_faults(
        &mut self,
        seed: u64,
        faults: &[FaultHook],
    ) -> Result<FaultRunOutcome, String>;

    /// Re-runs a candidate shrunk `(faults, steps)` pair during hierarchical
    /// delta debugging to test whether the exact `invariant` still violates.
    ///
    /// Default implementation re-executes `execute_with_faults` with the shrunk
    /// `faults` (preserving monotonicity when the subject is fault-driven);
    /// subjects supporting step-subset replay override this to jointly shrink
    /// the protocol operation trace as well.
    fn replays_violation(
        &mut self,
        seed: u64,
        invariant: InvariantId,
        faults: &[FaultHook],
        _steps: &[LdfiProtocolStep],
    ) -> bool {
        matches!(
            self.execute_with_faults(seed, faults),
            Ok(FaultRunOutcome::Violated(v)) if v.invariant == invariant
        )
    }

    /// Cooperative cancellation check invoked before every fault injection.
    fn is_cancelled(&self) -> bool {
        false
    }
}

/// A hierarchically delta-debugged, minimal reproducible counterexample
/// discovered by LDFI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShrunkLdfiCounterexample {
    pub seed: u64,
    pub invariant: InvariantId,
    pub detail: String,
    pub trace_name: String,
    pub genesis_generation: u64,
    pub original_fault_count: usize,
    pub original_step_count: usize,
    pub minimal_faults: Vec<FaultHook>,
    pub minimal_steps: Vec<LdfiProtocolStep>,
    pub shrink_oracle_calls: usize,
    pub shrink_budget_exhausted: bool,
    pub discovered_at_injection: usize,
    pub discovered_in_mode: LdfiMode,
}

/// Complete deterministic report from [`run_ldfi_campaign`].
#[derive(Clone, Debug)]
pub struct LdfiCampaignReport {
    pub seed: u64,
    pub mode: LdfiMode,
    pub fallback_reason: Option<&'static str>,
    pub lineage_complete: bool,
    pub baseline_trace_name: String,
    pub baseline_genesis_generation: u64,
    pub baseline_steps: Vec<LdfiProtocolStep>,
    pub baseline_lineage_canonical: String,
    pub clauses_accumulated: usize,
    pub injections_executed: usize,
    pub hitting_sets_evaluated: usize,
    pub fallback_injections_executed: usize,
    pub elapsed_ms: u64,
    pub cancelled: bool,
    pub violations: Vec<ShrunkLdfiCounterexample>,
}

/// Runs a bounded, deterministic Lineage-Driven Fault Injection campaign
/// against `subject` with automatic minimal-hitting-set synthesis, conservative
/// seeded fallback, and hierarchical delta-debugging counterexample shrinking.
pub fn run_ldfi_campaign<S: LdfiSubject>(
    subject: &mut S,
    config: &LdfiConfig,
) -> Result<LdfiCampaignReport, String> {
    let started = Instant::now();
    let baseline = subject.run_baseline(config.seed)?;
    let lineage_complete = baseline.lineage.is_lineage_complete();
    let hook_invariants = baseline.lineage.hook_invariant_map();
    let all_hooks = baseline.lineage.all_fault_hooks();

    let mut clauses: Vec<BTreeSet<FaultHook>> = match &baseline.formula {
        Some(formula) => formula_to_support_clauses(formula),
        None => baseline.lineage.sink_support_clauses(),
    };
    let mut mode = if lineage_complete && !clauses.is_empty() {
        LdfiMode::LineageDriven
    } else {
        LdfiMode::SeededFallback
    };
    let mut fallback_reason = if !lineage_complete {
        Some("incomplete_lineage_capture")
    } else if clauses.is_empty() {
        Some("empty_lineage_clauses")
    } else {
        None
    };

    let mut tested_cuts: BTreeSet<Vec<FaultHook>> = BTreeSet::new();
    let mut violations: Vec<ShrunkLdfiCounterexample> = Vec::new();
    let mut injections_executed = 0_usize;
    let mut hitting_sets_evaluated = 0_usize;
    let mut fallback_injections_executed = 0_usize;
    let mut cancelled = false;

    // Phase 1: Lineage-driven minimal hitting-set loop (Alvaro et al. LDFI).
    if mode == LdfiMode::LineageDriven {
        while injections_executed < config.max_injections {
            if subject.is_cancelled() {
                cancelled = true;
                break;
            }
            if elapsed_ms_since(started) >= config.max_wall_ms {
                break;
            }
            let (ranked, solver_truncated) = compute_minimal_hitting_sets(
                &clauses,
                &hook_invariants,
                config.max_cut_size.max(1),
                MAX_HITTING_SETS,
            );
            let next_cut = ranked
                .into_iter()
                .find(|cut| !tested_cuts.contains(&cut.faults));
            let Some(cut) = next_cut else {
                // Hitting sets exhausted before injection budget -> fall back
                // conservatively to seeded round-robin sweep if budget remains.
                if injections_executed < config.max_injections && !all_hooks.is_empty() {
                    mode = LdfiMode::SeededFallback;
                    fallback_reason = Some(if solver_truncated {
                        "hitting_set_solver_budget_exhausted"
                    } else {
                        "hitting_sets_exhausted"
                    });
                }
                break;
            };
            tested_cuts.insert(cut.faults.clone());
            injections_executed += 1;
            hitting_sets_evaluated += 1;

            match subject.execute_with_faults(config.seed, &cut.faults)? {
                FaultRunOutcome::InvariantHeld {
                    recovered_support_clause,
                    ..
                } => {
                    if let Some(new_clause) = recovered_support_clause
                        && !new_clause.is_empty()
                        && !clauses.contains(&new_clause)
                    {
                        clauses.push(new_clause);
                        clauses = minimize_clauses(clauses);
                    }
                }
                FaultRunOutcome::Violated(violation) => {
                    if !config.target_invariants.is_empty()
                        && !config.target_invariants.contains(&violation.invariant)
                    {
                        continue;
                    }
                    let shrunk = shrink_violation(
                        subject,
                        config,
                        &cut.faults,
                        violation,
                        injections_executed,
                        LdfiMode::LineageDriven,
                    );
                    violations.push(shrunk);
                    if config.stop_on_first_violation {
                        break;
                    }
                }
            }
        }
    }

    // Phase 2: Deterministic conservative seeded round-robin fallback.
    if mode == LdfiMode::SeededFallback
        && !cancelled
        && !(config.stop_on_first_violation && !violations.is_empty())
        && !all_hooks.is_empty()
    {
        let mut rng = SeededEntropy::from_seed(config.seed ^ 0x5EED_FA11_BACE_0001);
        let fallback_cuts = build_seeded_fallback_cuts(
            &all_hooks,
            config.max_cut_size.max(1),
            config.max_injections.saturating_sub(injections_executed),
            &tested_cuts,
            &mut rng,
        );
        for cut in fallback_cuts {
            if injections_executed >= config.max_injections
                || elapsed_ms_since(started) >= config.max_wall_ms
            {
                break;
            }
            if subject.is_cancelled() {
                cancelled = true;
                break;
            }
            if !tested_cuts.insert(cut.clone()) {
                continue;
            }
            injections_executed += 1;
            fallback_injections_executed += 1;
            if let FaultRunOutcome::Violated(violation) =
                subject.execute_with_faults(config.seed, &cut)?
            {
                if !config.target_invariants.is_empty()
                    && !config.target_invariants.contains(&violation.invariant)
                {
                    continue;
                }
                let shrunk = shrink_violation(
                    subject,
                    config,
                    &cut,
                    violation,
                    injections_executed,
                    LdfiMode::SeededFallback,
                );
                violations.push(shrunk);
                if config.stop_on_first_violation {
                    break;
                }
            }
        }
    }

    Ok(LdfiCampaignReport {
        seed: config.seed,
        mode,
        fallback_reason,
        lineage_complete,
        baseline_trace_name: baseline.trace_name,
        baseline_genesis_generation: baseline.genesis_generation,
        baseline_steps: baseline.steps,
        baseline_lineage_canonical: baseline.lineage.encode_canonical(),
        clauses_accumulated: clauses.len(),
        injections_executed,
        hitting_sets_evaluated,
        fallback_injections_executed,
        elapsed_ms: elapsed_ms_since(started),
        cancelled,
        violations,
    })
}

fn shrink_violation<S: LdfiSubject>(
    subject: &mut S,
    config: &LdfiConfig,
    cut: &[FaultHook],
    violation: LdfiViolation,
    discovered_at_injection: usize,
    discovered_in_mode: LdfiMode,
) -> ShrunkLdfiCounterexample {
    let inv = violation.invariant;
    let reduced = minimize_hierarchical_pair(
        cut,
        &violation.steps,
        config.shrink_oracle_budget,
        &mut |cand_faults, cand_steps| {
            if cand_faults.is_empty() || cand_steps.is_empty() || subject.is_cancelled() {
                return false;
            }
            subject.replays_violation(config.seed, inv, cand_faults, cand_steps)
        },
    );
    ShrunkLdfiCounterexample {
        seed: config.seed,
        invariant: inv,
        detail: violation.detail,
        trace_name: violation.trace_name,
        genesis_generation: violation.genesis_generation,
        original_fault_count: cut.len(),
        original_step_count: violation.steps.len(),
        minimal_faults: reduced.minimized_coarse,
        minimal_steps: reduced.minimized_fine,
        shrink_oracle_calls: reduced.total_oracle_calls,
        shrink_budget_exhausted: reduced.budget_exhausted,
        discovered_at_injection,
        discovered_in_mode,
    }
}

fn build_seeded_fallback_cuts(
    all_hooks: &[FaultHook],
    max_cut_size: usize,
    budget: usize,
    already_tested: &BTreeSet<Vec<FaultHook>>,
    rng: &mut SeededEntropy,
) -> Vec<Vec<FaultHook>> {
    if budget == 0 || all_hooks.is_empty() {
        return Vec::new();
    }
    let mut order: Vec<FaultHook> = all_hooks.to_vec();
    // Deterministic Fisher-Yates shuffle seeded via SplitMix64.
    for idx in (1..order.len()).rev() {
        let pick =
            usize::try_from(rng.next_u64() % u64::try_from(idx + 1).unwrap_or(1)).unwrap_or(0);
        order.swap(idx, pick);
    }
    let mut cuts = Vec::new();
    // Round 1: singletons.
    for hook in &order {
        let cand = vec![hook.clone()];
        if !already_tested.contains(&cand) && !cuts.contains(&cand) {
            cuts.push(cand);
            if cuts.len() >= budget {
                return cuts;
            }
        }
    }
    // Round 2: pairs if max_cut_size >= 2.
    if max_cut_size >= 2 {
        for i in 0..order.len() {
            for j in (i + 1)..order.len() {
                let mut cand = vec![order[i].clone(), order[j].clone()];
                cand.sort();
                if !already_tested.contains(&cand) && !cuts.contains(&cand) {
                    cuts.push(cand);
                    if cuts.len() >= budget {
                        return cuts;
                    }
                }
            }
        }
    }
    cuts.sort_by(|a, b| match a.len().cmp(&b.len()) {
        Ordering::Equal => Ordering::Equal,
        other => other,
    });
    cuts
}

fn elapsed_ms_since(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lineage::FaultKind;

    #[test]
    fn minimal_hitting_set_solver_handles_and_or_provenance_exactness() {
        // Formula: Or([And([A, B]), Atom(C)])
        // Path 1 needs A AND B intact (so either A or B cuts Path 1).
        // Path 2 needs C intact (so C cuts Path 2).
        // Exact minimal hitting sets to cut BOTH paths: {A, C} and {B, C}!
        let a = FaultHook::new(0, FaultKind::LoseResponse, "primary:rpc");
        let b = FaultHook::new(1, FaultKind::CrashAfterCommit, "primary:wal");
        let c = FaultHook::new(2, FaultKind::DelayReply, "backup:retry");

        let formula = LineageFormula::Or(vec![
            LineageFormula::And(vec![
                LineageFormula::Atom(a.clone()),
                LineageFormula::Atom(b.clone()),
            ]),
            LineageFormula::Atom(c.clone()),
        ]);
        let clauses = formula_to_support_clauses(&formula);
        assert_eq!(clauses.len(), 2);

        let mut inv_map = BTreeMap::new();
        inv_map.insert(
            a.clone(),
            BTreeSet::from([InvariantId::Inv002AtMostOnceTerminal]),
        );
        inv_map.insert(
            b.clone(),
            BTreeSet::from([InvariantId::Inv001ExactPredecessorCas]),
        );
        inv_map.insert(
            c.clone(),
            BTreeSet::from([InvariantId::Inv005AntiRollbackHigherRoot]),
        );

        let (cuts, truncated) = compute_minimal_hitting_sets(&clauses, &inv_map, 3, 32);
        assert!(!truncated);
        let sets: BTreeSet<Vec<FaultHook>> = cuts.into_iter().map(|r| r.faults).collect();
        let expected = BTreeSet::from([vec![a, c.clone()], vec![b, c]]);
        assert_eq!(sets, expected);
    }

    struct RedundantPathBugSubject {
        a: FaultHook,
        b: FaultHook,
        c: FaultHook,
        incomplete_lineage: bool,
    }

    impl LdfiSubject for RedundantPathBugSubject {
        fn run_baseline(&mut self, _seed: u64) -> Result<BaselineObservation, String> {
            let mut lineage = LineageGraph::new();
            lineage.set_lineage_complete(!self.incomplete_lineage);
            let n0 = lineage
                .record_node(
                    0,
                    LineageOpKind::SealRequest,
                    1,
                    0,
                    1,
                    "seal",
                    vec![InvariantId::Inv002AtMostOnceTerminal],
                    vec![self.a.clone()],
                )
                .map_err(|e| e.to_string())?;
            let n1 = lineage
                .record_node(
                    1,
                    LineageOpKind::PublishBatch,
                    2,
                    0,
                    1,
                    "publish",
                    vec![InvariantId::Inv001ExactPredecessorCas],
                    vec![self.b.clone(), self.c.clone()],
                )
                .map_err(|e| e.to_string())?;
            lineage
                .record_edge(n0, n1, 1, "cas", 2, None)
                .map_err(|e| e.to_string())?;
            Ok(BaselineObservation {
                trace_name: "redundant_path_bug".to_owned(),
                genesis_generation: 1,
                lineage,
                // Initially baseline only observes Path 1 = {a}!
                formula: Some(LineageFormula::Atom(self.a.clone())),
                steps: vec![
                    LdfiProtocolStep {
                        concrete_index: 0,
                        op: LineageOpKind::SealRequest,
                        tx_slot: 0,
                        predecessor_generation: 1,
                        generation_after: 1,
                        decision_sequence_after: 0,
                        repository_sequence_after: 0,
                        policy_epoch_after: 1,
                        ref_effects: vec![],
                        forge_effects: vec![],
                        coupled_forge_required: false,
                        label: "seal".to_owned(),
                    },
                    LdfiProtocolStep {
                        concrete_index: 1,
                        op: LineageOpKind::PublishBatch,
                        tx_slot: 0,
                        predecessor_generation: 1,
                        generation_after: 2,
                        decision_sequence_after: 1,
                        repository_sequence_after: 1,
                        policy_epoch_after: 1,
                        ref_effects: vec![0],
                        forge_effects: vec![0, 1],
                        coupled_forge_required: true,
                        label: "publish".to_owned(),
                    },
                ],
            })
        }

        fn execute_with_faults(
            &mut self,
            _seed: u64,
            faults: &[FaultHook],
        ) -> Result<FaultRunOutcome, String> {
            let has_a = faults.contains(&self.a);
            let has_b = faults.contains(&self.b);
            if has_a && has_b {
                // Hidden 2-fault bug triggers ONLY when both `a` and `b` fire!
                return Ok(FaultRunOutcome::Violated(LdfiViolation {
                    invariant: InvariantId::Inv002AtMostOnceTerminal,
                    detail: "duplicate terminal decision after LoseResponse + CrashAfterCommit"
                        .to_owned(),
                    trace_name: "redundant_path_bug".to_owned(),
                    genesis_generation: 1,
                    steps: vec![
                        LdfiProtocolStep {
                            concrete_index: 0,
                            op: LineageOpKind::SealRequest,
                            tx_slot: 0,
                            predecessor_generation: 1,
                            generation_after: 1,
                            decision_sequence_after: 0,
                            repository_sequence_after: 0,
                            policy_epoch_after: 1,
                            ref_effects: vec![],
                            forge_effects: vec![],
                            coupled_forge_required: false,
                            label: "seal".to_owned(),
                        },
                        LdfiProtocolStep {
                            concrete_index: 1,
                            op: LineageOpKind::ReadHead,
                            tx_slot: 0,
                            predecessor_generation: 1,
                            generation_after: 1,
                            decision_sequence_after: 0,
                            repository_sequence_after: 0,
                            policy_epoch_after: 1,
                            ref_effects: vec![],
                            forge_effects: vec![],
                            coupled_forge_required: false,
                            label: "noise-read".to_owned(),
                        },
                        LdfiProtocolStep {
                            concrete_index: 2,
                            op: LineageOpKind::PublishBatch,
                            tx_slot: 0,
                            predecessor_generation: 1,
                            generation_after: 2,
                            decision_sequence_after: 1,
                            repository_sequence_after: 1,
                            policy_epoch_after: 1,
                            ref_effects: vec![0],
                            forge_effects: vec![],
                            coupled_forge_required: false,
                            label: "publish-first".to_owned(),
                        },
                        LdfiProtocolStep {
                            concrete_index: 3,
                            op: LineageOpKind::LostResponse,
                            tx_slot: 0,
                            predecessor_generation: 2,
                            generation_after: 2,
                            decision_sequence_after: 1,
                            repository_sequence_after: 1,
                            policy_epoch_after: 1,
                            ref_effects: vec![],
                            forge_effects: vec![],
                            coupled_forge_required: false,
                            label: "lost-response".to_owned(),
                        },
                        LdfiProtocolStep {
                            concrete_index: 4,
                            op: LineageOpKind::PublishBatch,
                            tx_slot: 0,
                            predecessor_generation: 2,
                            generation_after: 3,
                            decision_sequence_after: 2,
                            repository_sequence_after: 2,
                            policy_epoch_after: 1,
                            ref_effects: vec![0],
                            forge_effects: vec![],
                            coupled_forge_required: false,
                            label: "duplicate-decide-bug".to_owned(),
                        },
                    ],
                }));
            }
            if has_a {
                // When only `a` fires, retry path `b` recovers! LDFI learns clause `{b}`!
                return Ok(FaultRunOutcome::InvariantHeld {
                    recovered_support_clause: Some(BTreeSet::from([self.b.clone()])),
                    steps: Vec::new(),
                });
            }
            Ok(FaultRunOutcome::InvariantHeld {
                recovered_support_clause: None,
                steps: Vec::new(),
            })
        }

        fn replays_violation(
            &mut self,
            _seed: u64,
            invariant: InvariantId,
            faults: &[FaultHook],
            steps: &[LdfiProtocolStep],
        ) -> bool {
            invariant == InvariantId::Inv002AtMostOnceTerminal
                && faults.contains(&self.a)
                && faults.contains(&self.b)
                && steps.iter().any(|s| s.label == "seal")
                && steps.iter().any(|s| s.label == "publish-first")
                && steps.iter().any(|s| s.label == "duplicate-decide-bug")
        }
    }

    #[test]
    fn ldfi_feedback_loop_discovers_2_fault_bug_in_2_injections_and_shrinks_1_minimally() {
        let mut subj = RedundantPathBugSubject {
            a: FaultHook::new(0, FaultKind::LoseResponse, "rpc:0"),
            b: FaultHook::new(1, FaultKind::CrashAfterCommit, "wal:0"),
            c: FaultHook::new(2, FaultKind::DelayReply, "unused:0"),
            incomplete_lineage: false,
        };
        let cfg = LdfiConfig {
            seed: 42,
            max_injections: 16,
            max_wall_ms: 5_000,
            max_cut_size: 3,
            shrink_oracle_budget: 128,
            stop_on_first_violation: true,
            target_invariants: InvariantId::ALL.to_vec(),
        };
        let report = run_ldfi_campaign(&mut subj, &cfg).unwrap();
        assert_eq!(report.mode, LdfiMode::LineageDriven);
        // Injection 1: {a} -> recovered via {b}; Injection 2: {a, b} -> VIOLATION!
        assert_eq!(report.injections_executed, 2);
        assert_eq!(report.violations.len(), 1);
        let v = &report.violations[0];
        assert_eq!(v.minimal_faults, vec![subj.a.clone(), subj.b.clone()]);
        assert_eq!(v.minimal_steps.len(), 3);
        assert!(v.minimal_steps.iter().all(|s| s.label != "noise-read"));
        assert!(v.minimal_steps.iter().all(|s| s.label != "lost-response"));

        // Deterministic replay produces identical shrunk counterexample!
        let report2 = run_ldfi_campaign(&mut subj, &cfg).unwrap();
        assert_eq!(report2.violations, report.violations);
    }

    #[test]
    fn incomplete_lineage_triggers_conservative_seeded_fallback_and_still_finds_bug() {
        let mut subj = RedundantPathBugSubject {
            a: FaultHook::new(0, FaultKind::LoseResponse, "rpc:0"),
            b: FaultHook::new(1, FaultKind::CrashAfterCommit, "wal:0"),
            c: FaultHook::new(2, FaultKind::DelayReply, "unused:0"),
            incomplete_lineage: true,
        };
        let cfg = LdfiConfig {
            seed: 99,
            max_injections: 16,
            max_wall_ms: 5_000,
            max_cut_size: 2,
            shrink_oracle_budget: 64,
            stop_on_first_violation: true,
            target_invariants: InvariantId::ALL.to_vec(),
        };
        let report = run_ldfi_campaign(&mut subj, &cfg).unwrap();
        assert_eq!(report.mode, LdfiMode::SeededFallback);
        assert_eq!(report.fallback_reason, Some("incomplete_lineage_capture"));
        assert_eq!(report.violations.len(), 1);
        assert_eq!(
            report.violations[0].discovered_in_mode,
            LdfiMode::SeededFallback
        );
    }
}
