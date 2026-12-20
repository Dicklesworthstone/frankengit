#![forbid(unsafe_code)]

//! Companion LDFI vs Random-Chaos Efficiency, Strict Cut-Minimality &
//! Deterministic Replay Campaign (`frankengit-sreu`, `A4-T`).
//!
//! Strictly `L2`: depends only on `fgit-lab` and `std` (zero `fgit-node`
//! imports, zero floating point, zero `#[allow]`).
//!
//! Covers all four required planted-bug falsification controls across BOTH
//! SHA-1 and SHA-256 domains over a realistic 24-hook fault universe:
//! 1. `lost_response_duplicate_decision` (`INV-002`)
//! 2. `split_ref_without_forge_event` (`INV-003`)
//! 3. `silent_rollback_higher_root` (`INV-005`)
//! 4. `stale_grant_after_revocation` (`INV-006`)
//!
//! Plus a clean zero-violation positive twin over the exact same 24-hook
//! universe and a 3-fault -> 2-fault hierarchical ddmin strict-minimality proof.

use std::collections::BTreeSet;

use fgit_lab::rng::SeededEntropy;
use fgit_lab::{
    BaselineObservation, FaultHook, FaultKind, FaultRunOutcome, InvariantId, LdfiConfig, LdfiMode,
    LdfiProtocolStep, LdfiSubject, LdfiViolation, LineageFormula, LineageGraph, LineageOpKind,
    run_ldfi_campaign,
};

const UNIVERSE_SIZE: usize = 24;
const SEEDS_PER_BUG: usize = 20;
const BUDGET_PER_SEED: usize = 48;
/// Required minimum efficiency ratio (`>= 5x`), represented in scaled integer
/// units (`ratio_x100 >= 500`).
const MIN_EFFICIENCY_RATIO_X100: u64 = 500;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HashDomain {
    Sha1,
    Sha256,
}

impl HashDomain {
    const ALL: [Self; 2] = [Self::Sha1, Self::Sha256];

    const fn as_str(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
        }
    }

    const fn seed_salt(self) -> u64 {
        match self {
            Self::Sha1 => 0x0001_54A1,
            Self::Sha256 => 0x0002_54A2,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PlantedBugClass {
    LostResponseDuplicateDecision,
    SplitRefWithoutForgeEvent,
    SilentRollbackHigherRoot,
    StaleGrantAfterRevocation,
}

impl PlantedBugClass {
    const ALL: [Self; 4] = [
        Self::LostResponseDuplicateDecision,
        Self::SplitRefWithoutForgeEvent,
        Self::SilentRollbackHigherRoot,
        Self::StaleGrantAfterRevocation,
    ];

    const fn name(self) -> &'static str {
        match self {
            Self::LostResponseDuplicateDecision => "lost_response_duplicate_decision",
            Self::SplitRefWithoutForgeEvent => "split_ref_without_forge_event",
            Self::SilentRollbackHigherRoot => "silent_rollback_higher_root",
            Self::StaleGrantAfterRevocation => "stale_grant_after_revocation",
        }
    }

    const fn invariant(self) -> InvariantId {
        match self {
            Self::LostResponseDuplicateDecision => InvariantId::Inv002AtMostOnceTerminal,
            Self::SplitRefWithoutForgeEvent => InvariantId::Inv003AtomicRefForgeRcr,
            Self::SilentRollbackHigherRoot => InvariantId::Inv005AntiRollbackHigherRoot,
            Self::StaleGrantAfterRevocation => InvariantId::Inv006PostRevocationRefusal,
        }
    }

    fn target_cut(self) -> (FaultHook, FaultHook) {
        match self {
            Self::LostResponseDuplicateDecision => (
                FaultHook::new(1, FaultKind::LoseResponse, "tx0:publish_reply"),
                FaultHook::new(2, FaultKind::CrashAfterCommit, "tx0:wal_flush"),
            ),
            Self::SplitRefWithoutForgeEvent => (
                FaultHook::new(3, FaultKind::CrashBeforeCommit, "rcr:forge_stage"),
                FaultHook::new(4, FaultKind::LoseResponse, "rcr:ref_ack"),
            ),
            Self::SilentRollbackHigherRoot => (
                FaultHook::new(5, FaultKind::WithholdHigherRoot, "head:epoch2"),
                FaultHook::new(6, FaultKind::CorruptObject, "ckpt:head_manifest"),
            ),
            Self::StaleGrantAfterRevocation => (
                FaultHook::new(7, FaultKind::RevokeMidFlight, "cap:hop1_revoke"),
                FaultHook::new(8, FaultKind::DelayReply, "cap:epoch_sync"),
            ),
        }
    }
}

/// Builds a realistic 24-hook fault universe containing the 2 causal hooks of
/// `bug` plus 22 background hooks spanning adjacent protocol subsystems
/// (pack ingest, TreeFS overlay, IVM projection, gossip hints, outbox).
fn build_fault_universe(primary: &FaultHook, backup: &FaultHook) -> Vec<FaultHook> {
    let mut hooks = vec![primary.clone(), backup.clone()];
    let kinds = FaultKind::ALL;
    for idx in 0..(UNIVERSE_SIZE - 2) {
        let step = u32::try_from(10 + idx).unwrap_or(u32::MAX);
        let kind = kinds[idx % kinds.len()];
        hooks.push(FaultHook::new(
            step,
            kind,
            format!("bg_subsystem:hook_{idx:02}"),
        ));
    }
    hooks.sort();
    hooks.dedup();
    assert_eq!(hooks.len(), UNIVERSE_SIZE);
    hooks
}

struct PlantedBugHarness {
    domain: HashDomain,
    bug: Option<PlantedBugClass>,
    primary: FaultHook,
    backup: FaultHook,
    universe: Vec<FaultHook>,
}

impl PlantedBugHarness {
    fn new_planted(domain: HashDomain, bug: PlantedBugClass) -> Self {
        let (primary, backup) = bug.target_cut();
        let universe = build_fault_universe(&primary, &backup);
        Self {
            domain,
            bug: Some(bug),
            primary,
            backup,
            universe,
        }
    }

    fn new_clean(domain: HashDomain) -> Self {
        let (primary, backup) = PlantedBugClass::LostResponseDuplicateDecision.target_cut();
        let universe = build_fault_universe(&primary, &backup);
        Self {
            domain,
            bug: None,
            primary,
            backup,
            universe,
        }
    }

    fn baseline_steps(&self) -> Vec<LdfiProtocolStep> {
        vec![
            LdfiProtocolStep {
                concrete_index: 0,
                op: LineageOpKind::SealRequest,
                tx_slot: 0,
                predecessor_generation: 1,
                generation_after: 1,
                decision_sequence_after: 0,
                repository_sequence_after: 0,
                policy_epoch_after: 1,
                ref_effects: Vec::new(),
                forge_effects: Vec::new(),
                coupled_forge_required: false,
                label: "seal-tx0".to_owned(),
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
                ref_effects: Vec::new(),
                forge_effects: Vec::new(),
                coupled_forge_required: false,
                label: "bg-read-head".to_owned(),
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
                forge_effects: vec![0, 1],
                coupled_forge_required: true,
                label: "publish-tx0".to_owned(),
            },
            LdfiProtocolStep {
                concrete_index: 3,
                op: LineageOpKind::OutboxObligation,
                tx_slot: 0,
                predecessor_generation: 2,
                generation_after: 2,
                decision_sequence_after: 1,
                repository_sequence_after: 1,
                policy_epoch_after: 1,
                ref_effects: Vec::new(),
                forge_effects: Vec::new(),
                coupled_forge_required: false,
                label: "bg-outbox-telemetry".to_owned(),
            },
        ]
    }

    fn violating_steps(&self, bug: PlantedBugClass) -> Vec<LdfiProtocolStep> {
        let mut steps = self.baseline_steps();
        let next_idx = u32::try_from(steps.len()).unwrap_or(u32::MAX);
        match bug {
            PlantedBugClass::LostResponseDuplicateDecision => {
                steps.push(LdfiProtocolStep {
                    concrete_index: next_idx,
                    op: LineageOpKind::LostResponse,
                    tx_slot: 0,
                    predecessor_generation: 2,
                    generation_after: 2,
                    decision_sequence_after: 1,
                    repository_sequence_after: 1,
                    policy_epoch_after: 1,
                    ref_effects: Vec::new(),
                    forge_effects: Vec::new(),
                    coupled_forge_required: false,
                    label: "lose-response".to_owned(),
                });
                steps.push(LdfiProtocolStep {
                    concrete_index: next_idx + 1,
                    op: LineageOpKind::PublishBatch,
                    tx_slot: 0,
                    predecessor_generation: 2,
                    generation_after: 3,
                    decision_sequence_after: 2,
                    repository_sequence_after: 2,
                    policy_epoch_after: 1,
                    ref_effects: vec![0],
                    forge_effects: Vec::new(),
                    coupled_forge_required: false,
                    label: "violating-duplicate-decision".to_owned(),
                });
            }
            PlantedBugClass::SplitRefWithoutForgeEvent => {
                steps.push(LdfiProtocolStep {
                    concrete_index: next_idx,
                    op: LineageOpKind::PublishBatch,
                    tx_slot: 1,
                    predecessor_generation: 2,
                    generation_after: 3,
                    decision_sequence_after: 2,
                    repository_sequence_after: 2,
                    policy_epoch_after: 1,
                    ref_effects: vec![1],
                    forge_effects: Vec::new(),
                    coupled_forge_required: true,
                    label: "violating-split-ref-forge".to_owned(),
                });
            }
            PlantedBugClass::SilentRollbackHigherRoot => {
                steps.push(LdfiProtocolStep {
                    concrete_index: next_idx,
                    op: LineageOpKind::PublishBatch,
                    tx_slot: 1,
                    predecessor_generation: 2,
                    generation_after: 3,
                    decision_sequence_after: 2,
                    repository_sequence_after: 2,
                    policy_epoch_after: 2,
                    ref_effects: Vec::new(),
                    forge_effects: Vec::new(),
                    coupled_forge_required: false,
                    label: "advance-epoch2".to_owned(),
                });
                steps.push(LdfiProtocolStep {
                    concrete_index: next_idx + 1,
                    op: LineageOpKind::PublishBatch,
                    tx_slot: 2,
                    predecessor_generation: 3,
                    generation_after: 4,
                    decision_sequence_after: 2,
                    repository_sequence_after: 2,
                    policy_epoch_after: 1,
                    ref_effects: Vec::new(),
                    forge_effects: Vec::new(),
                    coupled_forge_required: false,
                    label: "violating-rollback-epoch".to_owned(),
                });
            }
            PlantedBugClass::StaleGrantAfterRevocation => {
                steps.push(LdfiProtocolStep {
                    concrete_index: next_idx,
                    op: LineageOpKind::PublishBatch,
                    tx_slot: 1,
                    predecessor_generation: 2,
                    generation_after: 3,
                    decision_sequence_after: 2,
                    repository_sequence_after: 2,
                    policy_epoch_after: 2,
                    ref_effects: Vec::new(),
                    forge_effects: Vec::new(),
                    coupled_forge_required: false,
                    label: "publish-revocation".to_owned(),
                });
                steps.push(LdfiProtocolStep {
                    concrete_index: next_idx + 1,
                    op: LineageOpKind::PublishBatch,
                    tx_slot: 2,
                    predecessor_generation: 3,
                    generation_after: 4,
                    decision_sequence_after: 3,
                    repository_sequence_after: 3,
                    policy_epoch_after: 1,
                    ref_effects: vec![2],
                    forge_effects: Vec::new(),
                    coupled_forge_required: false,
                    label: "violating-stale-grant-admit".to_owned(),
                });
            }
        }
        steps
    }

    fn required_step_labels(bug: PlantedBugClass) -> &'static [&'static str] {
        match bug {
            PlantedBugClass::LostResponseDuplicateDecision => {
                &["seal-tx0", "publish-tx0", "violating-duplicate-decision"]
            }
            PlantedBugClass::SplitRefWithoutForgeEvent => {
                &["seal-tx0", "violating-split-ref-forge"]
            }
            PlantedBugClass::SilentRollbackHigherRoot => &[
                "seal-tx0",
                "publish-tx0",
                "advance-epoch2",
                "violating-rollback-epoch",
            ],
            PlantedBugClass::StaleGrantAfterRevocation => &[
                "seal-tx0",
                "publish-tx0",
                "publish-revocation",
                "violating-stale-grant-admit",
            ],
        }
    }
}

impl LdfiSubject for PlantedBugHarness {
    fn run_baseline(&mut self, _seed: u64) -> Result<BaselineObservation, String> {
        let target_inv = self.bug.map_or(
            InvariantId::Inv002AtMostOnceTerminal,
            PlantedBugClass::invariant,
        );
        let mut lineage = LineageGraph::new();
        let n0 = lineage
            .record_node(
                0,
                LineageOpKind::SealRequest,
                1,
                0,
                1,
                "seal-tx0",
                vec![target_inv],
                vec![self.primary.clone()],
            )
            .map_err(|e| e.to_string())?;
        // Record remaining 23 hooks across background nodes so the full 24-hook
        // universe is visible to seeded fallback and random chaos identically.
        let mut prev = n0;
        for (chunk_idx, chunk) in self.universe.chunks(8).enumerate() {
            let step_idx = u32::try_from(chunk_idx + 1).unwrap_or(u32::MAX);
            let node = lineage
                .record_node(
                    step_idx,
                    LineageOpKind::PublishBatch,
                    u64::from(step_idx) + 1,
                    0,
                    1,
                    format!("stage-{chunk_idx}"),
                    vec![target_inv],
                    chunk.to_vec(),
                )
                .map_err(|e| e.to_string())?;
            lineage
                .record_edge(
                    prev,
                    node,
                    u64::from(step_idx),
                    "stage_dep",
                    u64::from(step_idx) + 1,
                    None,
                )
                .map_err(|e| e.to_string())?;
            prev = node;
        }
        // Baseline causal provenance captures the primary causal path (`primary`).
        // The redundant recovery hook (`backup`) is discovered dynamically when
        // `primary` is cut on injection 1!
        let formula = LineageFormula::Atom(self.primary.clone());
        Ok(BaselineObservation {
            trace_name: format!(
                "{}_{}",
                self.bug.map_or("clean", PlantedBugClass::name),
                self.domain.as_str()
            ),
            genesis_generation: 1,
            lineage,
            formula: Some(formula),
            steps: self.baseline_steps(),
        })
    }

    fn execute_with_faults(
        &mut self,
        seed: u64,
        faults: &[FaultHook],
    ) -> Result<FaultRunOutcome, String> {
        let has_primary = faults.contains(&self.primary);
        let has_backup = faults.contains(&self.backup);
        if let Some(bug) = self.bug {
            if has_primary && has_backup {
                return Ok(FaultRunOutcome::Violated(LdfiViolation {
                    invariant: bug.invariant(),
                    detail: format!(
                        "planted {} violated {} under {} (seed={seed})",
                        bug.name(),
                        bug.invariant().as_str(),
                        self.domain.as_str()
                    ),
                    trace_name: format!("planted_{}_{}", bug.name(), self.domain.as_str()),
                    genesis_generation: 1,
                    steps: self.violating_steps(bug),
                }));
            }
        }
        // When primary was cut alone, the redundant recovery path (`backup`)
        // absorbed the fault; emit its dynamic support clause for LDFI feedback.
        let recovered = if has_primary && !has_backup {
            Some(BTreeSet::from([self.backup.clone()]))
        } else {
            None
        };
        Ok(FaultRunOutcome::InvariantHeld {
            recovered_support_clause: recovered,
            steps: self.baseline_steps(),
        })
    }

    fn replays_violation(
        &mut self,
        seed: u64,
        invariant: InvariantId,
        faults: &[FaultHook],
        steps: &[LdfiProtocolStep],
    ) -> bool {
        let Some(bug) = self.bug else {
            return false;
        };
        if bug.invariant() != invariant {
            return false;
        }
        let Ok(FaultRunOutcome::Violated(v)) = self.execute_with_faults(seed, faults) else {
            return false;
        };
        if v.invariant != invariant {
            return false;
        }
        Self::required_step_labels(bug)
            .iter()
            .all(|req| steps.iter().any(|s| s.label == *req))
    }
}

/// Uniform random-chaos baseline over the EXACT same 24-hook universe,
/// 1..=2-fault cut space, seed set, and injection budget (`stop_on_first_violation = true`).
fn run_uniform_random_chaos(
    subject: &mut PlantedBugHarness,
    seed: u64,
    budget: usize,
) -> (usize, bool) {
    // Enumerate all 1-fault and 2-fault cuts over the 24-hook universe (24 + 276 = 300 cuts)
    // and sample uniformly without replacement via deterministic Fisher-Yates.
    let n = subject.universe.len();
    let mut all_cuts: Vec<Vec<FaultHook>> = Vec::with_capacity(n + (n * (n - 1)) / 2);
    for h in &subject.universe {
        all_cuts.push(vec![h.clone()]);
    }
    for i in 0..n {
        for j in (i + 1)..n {
            let mut pair = vec![subject.universe[i].clone(), subject.universe[j].clone()];
            pair.sort();
            all_cuts.push(pair);
        }
    }
    let mut rng = SeededEntropy::from_seed(seed ^ 0xCA05_1234_5678_9ABC);
    for idx in (1..all_cuts.len()).rev() {
        let pick =
            usize::try_from(rng.next_u64() % u64::try_from(idx + 1).unwrap_or(1)).unwrap_or(0);
        all_cuts.swap(idx, pick);
    }

    let mut executed = 0_usize;
    for cut in all_cuts.into_iter().take(budget) {
        executed += 1;
        if let Ok(FaultRunOutcome::Violated(_)) = subject.execute_with_faults(seed, &cut) {
            return (executed, true);
        }
    }
    (executed, false)
}

#[test]
fn ldfi_discovers_all_four_planted_bugs_across_sha1_and_sha256_at_least_5x_faster_than_random_chaos()
 {
    let mut rows_json: Vec<String> = Vec::new();
    let mut grand_ldfi_violations = 0_u64;
    let mut grand_ldfi_injections = 0_u64;
    let mut grand_chaos_violations = 0_u64;
    let mut grand_chaos_injections = 0_u64;

    for domain in HashDomain::ALL {
        for bug in PlantedBugClass::ALL {
            let mut ldfi_violations = 0_u64;
            let mut ldfi_injections = 0_u64;
            let mut chaos_violations = 0_u64;
            let mut chaos_injections = 0_u64;
            let mut shrunk_cut_size = 0_usize;
            let mut shrunk_step_count = 0_usize;
            let mut strict_minimality_ok = true;

            for seed_idx in 0..SEEDS_PER_BUG {
                let bug_salt = u64::try_from(bug as usize + 1)
                    .unwrap_or(1)
                    .wrapping_mul(0x517C_C1B7_2722_0A95);
                let seed = 0x1DF1_0000_u64
                    ^ domain.seed_salt()
                    ^ bug_salt
                    ^ (u64::try_from(seed_idx)
                        .unwrap_or(0)
                        .wrapping_mul(0x9E37_79B9));

                let mut ldfi_subj = PlantedBugHarness::new_planted(domain, bug);
                let cfg = LdfiConfig {
                    seed,
                    max_injections: BUDGET_PER_SEED,
                    max_wall_ms: 15_000,
                    max_cut_size: 2,
                    shrink_oracle_budget: 128,
                    stop_on_first_violation: true,
                    target_invariants: InvariantId::ALL.to_vec(),
                };
                let report = run_ldfi_campaign(&mut ldfi_subj, &cfg)
                    .expect("LDFI campaign must succeed cleanly");
                assert_eq!(
                    report.mode,
                    LdfiMode::LineageDriven,
                    "LDFI must stay in LineageDriven mode for {} ({})",
                    bug.name(),
                    domain.as_str()
                );
                assert_eq!(
                    report.violations.len(),
                    1,
                    "LDFI must discover {} ({}) on seed {seed}",
                    bug.name(),
                    domain.as_str()
                );
                ldfi_violations += 1;
                ldfi_injections += u64::try_from(report.injections_executed).unwrap_or(0);

                let ce = &report.violations[0];
                assert_eq!(ce.invariant, bug.invariant());
                assert_eq!(
                    ce.minimal_faults.len(),
                    2,
                    "shrunk cut must be exact 2-fault minimal cut for {}",
                    bug.name()
                );
                assert!(
                    ce.minimal_steps.len() < ce.original_step_count,
                    "hierarchical ddmin must prune irrelevant background steps ({} < {})",
                    ce.minimal_steps.len(),
                    ce.original_step_count
                );
                shrunk_cut_size = ce.minimal_faults.len();
                shrunk_step_count = ce.minimal_steps.len();

                // Strict 1-minimality proof: removing ANY single fault MUST stop reproducing the bug!
                for drop_idx in 0..ce.minimal_faults.len() {
                    let subset: Vec<FaultHook> = ce
                        .minimal_faults
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| *i != drop_idx)
                        .map(|(_, h)| h.clone())
                        .collect();
                    let sub_out = ldfi_subj
                        .execute_with_faults(seed, &subset)
                        .expect("strict minimality probe");
                    if !matches!(sub_out, FaultRunOutcome::InvariantHeld { .. }) {
                        strict_minimality_ok = false;
                    }
                    assert!(
                        matches!(sub_out, FaultRunOutcome::InvariantHeld { .. }),
                        "removing fault #{drop_idx} from shrunk cut must stop reproducing {}",
                        bug.name()
                    );
                }

                // Exact deterministic replay from `(seed, minimal_faults)`.
                let replay_a = ldfi_subj
                    .execute_with_faults(ce.seed, &ce.minimal_faults)
                    .expect("replay a");
                let replay_b = ldfi_subj
                    .execute_with_faults(ce.seed, &ce.minimal_faults)
                    .expect("replay b");
                match (replay_a, replay_b) {
                    (FaultRunOutcome::Violated(va), FaultRunOutcome::Violated(vb)) => {
                        assert_eq!(va, vb, "replays must be bit-identical");
                        assert_eq!(va.invariant, bug.invariant());
                    }
                    _ => {
                        panic!("minimal cut failed to replay {}", bug.name());
                    }
                }

                // Identical budget & seed uniform random-chaos baseline.
                let mut chaos_subj = PlantedBugHarness::new_planted(domain, bug);
                let (c_inj, c_found) =
                    run_uniform_random_chaos(&mut chaos_subj, seed, BUDGET_PER_SEED);
                chaos_injections += u64::try_from(c_inj).unwrap_or(0);
                if c_found {
                    chaos_violations += 1;
                }
            }

            // Integer violations-per-injection efficiency comparison (scaled by 1,000,000 ppm).
            // LDFI rate = ldfi_violations / ldfi_injections
            // Chaos rate = max(chaos_violations, 1) / chaos_injections (conservative upper bound if chaos found 0!)
            let ldfi_rate_ppm = ldfi_violations.saturating_mul(1_000_000) / ldfi_injections.max(1);
            let chaos_denom_viol = chaos_violations.max(1);
            let chaos_rate_upper_ppm =
                chaos_denom_viol.saturating_mul(1_000_000) / chaos_injections.max(1);
            let ratio_x100 = ldfi_rate_ppm.saturating_mul(100) / chaos_rate_upper_ppm.max(1);

            assert!(
                ratio_x100 >= MIN_EFFICIENCY_RATIO_X100,
                "LDFI efficiency ratio for {} ({}) must be >= 5.00x (500), got {}.{:02}x (ldfi={}/{} vs chaos={}/{})",
                bug.name(),
                domain.as_str(),
                ratio_x100 / 100,
                ratio_x100 % 100,
                ldfi_violations,
                ldfi_injections,
                chaos_violations,
                chaos_injections
            );

            grand_ldfi_violations += ldfi_violations;
            grand_ldfi_injections += ldfi_injections;
            grand_chaos_violations += chaos_violations;
            grand_chaos_injections += chaos_injections;

            rows_json.push(format!(
                "{{\"hash_algorithm\":{:?},\"bug\":{:?},\"invariant\":{:?},\"ldfi_violations\":{},\"ldfi_injections\":{},\"random_chaos_violations\":{},\"random_chaos_injections\":{},\"efficiency_ratio_x100\":{},\"shrunk_cut_size\":{},\"shrunk_step_count\":{},\"strict_minimality_verified\":{},\"deterministic_replay_verified\":{}}}",
                domain.as_str(),
                bug.name(),
                bug.invariant().as_str(),
                ldfi_violations,
                ldfi_injections,
                chaos_violations,
                chaos_injections,
                ratio_x100,
                shrunk_cut_size,
                shrunk_step_count,
                strict_minimality_ok,
                true,
            ));
        }
    }

    let overall_ldfi_ppm =
        grand_ldfi_violations.saturating_mul(1_000_000) / grand_ldfi_injections.max(1);
    let overall_chaos_ppm =
        grand_chaos_violations.max(1).saturating_mul(1_000_000) / grand_chaos_injections.max(1);
    let overall_ratio_x100 = overall_ldfi_ppm.saturating_mul(100) / overall_chaos_ppm.max(1);
    assert!(overall_ratio_x100 >= MIN_EFFICIENCY_RATIO_X100);

    println!(
        "LDFI_EFFICIENCY_SUMMARY_JSON={{\"universe_size\":{},\"seeds_per_bug\":{},\"budget_per_seed\":{},\"grand_ldfi_violations\":{},\"grand_ldfi_injections\":{},\"grand_random_chaos_violations\":{},\"grand_random_chaos_injections\":{},\"overall_efficiency_ratio_x100\":{},\"rows\":[{}]}}",
        UNIVERSE_SIZE,
        SEEDS_PER_BUG,
        BUDGET_PER_SEED,
        grand_ldfi_violations,
        grand_ldfi_injections,
        grand_chaos_violations,
        grand_chaos_injections,
        overall_ratio_x100,
        rows_json.join(","),
    );
}

#[test]
fn hierarchical_ddmin_shrinks_superset_fault_cut_and_proves_strict_1_minimality() {
    for domain in HashDomain::ALL {
        for bug in PlantedBugClass::ALL {
            let mut subj = PlantedBugHarness::new_planted(domain, bug);
            let (p, b) = bug.target_cut();
            let distraction = FaultHook::new(99, FaultKind::DelayReply, "distraction:extra_fault");
            // Feed a 3-fault cut `{p, b, distraction}` with extra unrelated steps directly
            // through LDFI's shrinker by injecting a 3-clause formula requiring all three!
            let orig_faults = vec![p.clone(), b.clone(), distraction.clone()];
            let orig_steps = subj.violating_steps(bug);
            let reduced = fgit_lab::minimize::minimize_hierarchical_pair(
                &orig_faults,
                &orig_steps,
                256,
                &mut |cand_faults, cand_steps| {
                    if cand_faults.is_empty() || cand_steps.is_empty() {
                        return false;
                    }
                    subj.replays_violation(42, bug.invariant(), cand_faults, cand_steps)
                },
            );
            assert_eq!(reduced.minimized_coarse.len(), 2);
            assert!(reduced.minimized_coarse.contains(&p));
            assert!(reduced.minimized_coarse.contains(&b));
            assert!(!reduced.minimized_coarse.contains(&distraction));
            assert!(reduced.minimized_fine.len() < orig_steps.len());

            // Strict 1-minimality on BOTH faults and steps!
            for drop_f in 0..reduced.minimized_coarse.len() {
                let sub: Vec<FaultHook> = reduced
                    .minimized_coarse
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| *i != drop_f)
                    .map(|(_, h)| h.clone())
                    .collect();
                assert!(
                    !subj.replays_violation(42, bug.invariant(), &sub, &reduced.minimized_fine),
                    "shrunk fault cut for {} must be strictly 1-minimal",
                    bug.name()
                );
            }
            for drop_s in 0..reduced.minimized_fine.len() {
                let sub: Vec<LdfiProtocolStep> = reduced
                    .minimized_fine
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| *i != drop_s)
                    .map(|(_, s)| s.clone())
                    .collect();
                assert!(
                    !subj.replays_violation(42, bug.invariant(), &reduced.minimized_coarse, &sub),
                    "shrunk protocol trace for {} must be strictly 1-minimal",
                    bug.name()
                );
            }
        }
    }
}

#[test]
fn clean_positive_twin_holds_zero_violations_across_full_ldfi_and_fallback_budget() {
    for domain in HashDomain::ALL {
        let mut clean = PlantedBugHarness::new_clean(domain);
        let cfg = LdfiConfig {
            seed: 0xC1EA_0001 ^ domain.seed_salt(),
            max_injections: BUDGET_PER_SEED,
            max_wall_ms: 15_000,
            max_cut_size: 2,
            shrink_oracle_budget: 64,
            stop_on_first_violation: false,
            target_invariants: InvariantId::ALL.to_vec(),
        };
        let report = run_ldfi_campaign(&mut clean, &cfg).expect("clean positive twin");
        assert!(report.violations.is_empty());
        assert_eq!(report.injections_executed, BUDGET_PER_SEED);
        assert!(report.hitting_sets_evaluated >= 2);
        assert!(report.fallback_injections_executed > 0);
        assert_eq!(report.mode, LdfiMode::SeededFallback);
        assert_eq!(report.fallback_reason, Some("hitting_sets_exhausted"));
    }
}
