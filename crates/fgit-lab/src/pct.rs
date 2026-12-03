//! Probabilistic Concurrency Testing (PCT) scheduler and deterministic fault
//! schedule built on the laboratory's [`SeededEntropy`], [`VirtualClock`], and
//! [`LogicalTrace`].
//!
//! Implements the priority-change-point algorithm of Burckhardt, Kothari,
//! Musuvathi, and Nagarakatte (ASPLOS 2010): given `n` participants, bug depth
//! bound `d`, and at most `k` scheduling steps, each seeded run draws a random
//! initial priority permutation and `d - 1` priority-lowering points in `0..k`,
//! catching any concurrency bug of depth `<= d` with per-run probability at
//! least `1 / (n * k^(d - 1))`.

use core::fmt;
use std::collections::BTreeSet;

use crate::journal::{LogicalTrace, TraceEvent};
use crate::plan::StepId;
use crate::rng::SeededEntropy;
use crate::tick::VirtualClock;

/// Why a PCT configuration was refused before execution began.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PctConfigRefusal {
    /// Declared bug depth bound must be at least 1.
    ZeroDepth,
    /// At least one participant must be declared.
    EmptyParticipants,
    /// Step bound must be at least 1.
    ZeroMaxSteps,
    /// Two participants shared the same canonical identifier.
    DuplicateParticipant(StepId),
}

impl fmt::Display for PctConfigRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroDepth => formatter.write_str("PCT depth bound must be >= 1"),
            Self::EmptyParticipants => formatter.write_str("PCT requires at least one participant"),
            Self::ZeroMaxSteps => formatter.write_str("PCT max_steps must be >= 1"),
            Self::DuplicateParticipant(id) => {
                write!(formatter, "PCT participant declared twice: {id}")
            }
        }
    }
}

impl std::error::Error for PctConfigRefusal {}

/// Honest coverage denominator for a PCT simulation campaign.
///
/// Never reported as exhaustive verification: records the exact seed budget,
/// depth bound `d`, participant count `n`, step bound `k`, and theoretical
/// per-seed lower bound denominator `n * k^(d - 1)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PctDenominator {
    /// Number of distinct seeded runs executed.
    pub seed_budget: usize,
    /// Declared bug depth bound `d`.
    pub depth: usize,
    /// Number of concurrent participants `n`.
    pub participants: usize,
    /// Maximum scheduling steps per run `k`.
    pub max_steps: usize,
    /// `n * k^(d - 1)` (saturating `u128`): theoretical per-seed inverse bound.
    pub per_seed_bound_denominator: u128,
}

impl PctDenominator {
    /// Computes the exact PCT denominator for the declared parameters.
    #[must_use]
    pub fn compute(
        seed_budget: usize,
        depth: usize,
        participants: usize,
        max_steps: usize,
    ) -> Self {
        let mut denom = u128::try_from(participants).unwrap_or(u128::MAX);
        let k = u128::try_from(max_steps).unwrap_or(u128::MAX);
        for _ in 1..depth {
            denom = denom.saturating_mul(k);
        }
        Self {
            seed_budget,
            depth,
            participants,
            max_steps,
            per_seed_bound_denominator: denom,
        }
    }

    /// Stable single-line canonical summary for receipts and logs.
    #[must_use]
    pub fn canonical_summary(&self) -> String {
        format!(
            "pct_denominator\tseeds={}\tdepth={}\tparticipants={}\tmax_steps={}\tper_seed_bound_denom={}",
            self.seed_budget,
            self.depth,
            self.participants,
            self.max_steps,
            self.per_seed_bound_denominator
        )
    }
}

/// Deterministic input to one PCT run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PctConfig {
    seed: u64,
    depth: usize,
    participants: Vec<StepId>,
    max_steps: usize,
}

impl PctConfig {
    /// Validates and builds one deterministic PCT schedule configuration.
    pub fn new(
        seed: u64,
        depth: usize,
        participants: Vec<StepId>,
        max_steps: usize,
    ) -> Result<Self, PctConfigRefusal> {
        if depth == 0 {
            return Err(PctConfigRefusal::ZeroDepth);
        }
        if participants.is_empty() {
            return Err(PctConfigRefusal::EmptyParticipants);
        }
        if max_steps == 0 {
            return Err(PctConfigRefusal::ZeroMaxSteps);
        }
        let mut seen = BTreeSet::new();
        for participant in &participants {
            if !seen.insert(participant.clone()) {
                return Err(PctConfigRefusal::DuplicateParticipant(participant.clone()));
            }
        }
        Ok(Self {
            seed,
            depth,
            participants,
            max_steps,
        })
    }

    /// Run seed.
    #[must_use]
    pub const fn seed(&self) -> u64 {
        self.seed
    }

    /// Declared bug depth bound `d`.
    #[must_use]
    pub const fn depth(&self) -> usize {
        self.depth
    }

    /// Ordered participants.
    #[must_use]
    pub fn participants(&self) -> &[StepId] {
        &self.participants
    }

    /// Maximum scheduled steps `k`.
    #[must_use]
    pub const fn max_steps(&self) -> usize {
        self.max_steps
    }

    /// Denominator for a campaign running `seed_budget` seeds with this shape.
    #[must_use]
    pub fn denominator(&self, seed_budget: usize) -> PctDenominator {
        PctDenominator::compute(
            seed_budget,
            self.depth,
            self.participants.len(),
            self.max_steps,
        )
    }
}

/// Deterministic PCT priority-change-point scheduler.
#[derive(Debug, Clone)]
pub struct PctScheduler {
    config: PctConfig,
    priorities: Vec<usize>,
    change_points: Vec<usize>,
    steps_taken: usize,
    entropy: SeededEntropy,
}

impl PctScheduler {
    /// Initializes initial participant priorities and `d - 1` priority change
    /// points strictly from [`SeededEntropy::from_seed`].
    #[must_use]
    pub fn new(config: PctConfig) -> Self {
        let mut entropy = SeededEntropy::from_seed(config.seed);
        let n = config.participants.len();
        let d = config.depth;

        // Initial priorities occupy `[d .. d + n)` so lowered priorities
        // `(0 .. d - 1)` always fall strictly below every un-lowered participant.
        let mut priorities: Vec<usize> = (0..n).map(|i| d.saturating_add(i)).collect();
        // Fisher-Yates shuffle driven exclusively by seeded entropy.
        for i in (1..n).rev() {
            if let Some(j) = entropy.choose_index(i + 1) {
                priorities.swap(i, j);
            }
        }

        // Draw `d - 1` priority-lowering points in `0..max_steps`.
        let mut change_points = Vec::with_capacity(d.saturating_sub(1));
        for _ in 1..d {
            let point = usize::try_from(entropy.next_below(config.max_steps as u64)).unwrap_or(0);
            change_points.push(point);
        }

        Self {
            config,
            priorities,
            change_points,
            steps_taken: 0,
            entropy,
        }
    }

    /// Configuration driving this scheduler.
    #[must_use]
    pub const fn config(&self) -> &PctConfig {
        &self.config
    }

    /// Current priorities by participant index.
    #[must_use]
    pub fn priorities(&self) -> &[usize] {
        &self.priorities
    }

    /// Drawn priority change points (`d - 1` entries).
    #[must_use]
    pub fn change_points(&self) -> &[usize] {
        &self.change_points
    }

    /// Total scheduling steps taken so far.
    #[must_use]
    pub const fn steps_taken(&self) -> usize {
        self.steps_taken
    }

    /// Entropy draws consumed so far (including forked fault streams if called on `fork_entropy`).
    #[must_use]
    pub const fn entropy_draws(&self) -> u64 {
        self.entropy.draws()
    }

    /// Forks a deterministic sub-stream (e.g. for fault scheduling) while
    /// advancing the scheduler's recorded entropy draw counter.
    #[must_use]
    pub fn fork_entropy(&mut self, tag: &str) -> SeededEntropy {
        self.entropy.fork(tag)
    }

    /// Selects the highest-priority runnable participant, advances logical time
    /// by 1 tick, records `ClockAdvanced` + `Stepped` into `trace`, and applies
    /// any priority lowering scheduled at this step.
    ///
    /// Returns `None` when `runnable` is empty or `max_steps` is exhausted.
    pub fn pick_runnable(
        &mut self,
        runnable: &[usize],
        clock: &mut VirtualClock,
        trace: &mut LogicalTrace,
    ) -> Option<usize> {
        if runnable.is_empty() || self.steps_taken >= self.config.max_steps {
            return None;
        }
        // Choose highest priority; break ties canonically by lowest participant index.
        let mut chosen = None;
        let mut best_priority = 0_usize;
        for &idx in runnable {
            if idx >= self.priorities.len() {
                continue;
            }
            let prio = self.priorities[idx];
            match chosen {
                None => {
                    chosen = Some(idx);
                    best_priority = prio;
                }
                Some(current)
                    if prio > best_priority || (prio == best_priority && idx < current) =>
                {
                    chosen = Some(idx);
                    best_priority = prio;
                }
                Some(_) => {}
            }
        }
        let participant_idx = chosen?;
        let step_ordinal = self.steps_taken;
        let at = clock.advance(1);
        trace.record(TraceEvent::ClockAdvanced { to: at, ticks: 1 });
        trace.record(TraceEvent::Stepped {
            at,
            participant: self.config.participants[participant_idx].clone(),
            position: step_ordinal,
        });

        // Apply priority lowering if this step matches any drawn change point.
        for (cp_idx, &cp_step) in self.change_points.iter().enumerate() {
            if cp_step == step_ordinal {
                let lowered = self.config.depth.saturating_sub(1).saturating_sub(cp_idx);
                self.priorities[participant_idx] = lowered;
            }
        }
        self.steps_taken = self.steps_taken.saturating_add(1);
        Some(participant_idx)
    }
}

/// Fault classes composable with PCT schedules against admission & authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PctFaultKind {
    /// Transient retryable store contention / throttling before effect.
    StoreBusy,
    /// CAS committed on authority, but response was lost (`NoResponse`).
    LostCasResponseAfterCommit,
    /// CAS did not commit on authority, and response was lost (`NoResponse`).
    LostCasResponseBeforeCommit,
    /// Cooperative caller cancellation injected at an await boundary.
    CancelAtAwait,
    /// Simulated process crash between immutable staging and CAS publication.
    CrashBetweenStageAndCas,
}

impl PctFaultKind {
    /// Stable canonical machine code for traces and receipts.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::StoreBusy => "store_busy",
            Self::LostCasResponseAfterCommit => "lost_cas_response_after_commit",
            Self::LostCasResponseBeforeCommit => "lost_cas_response_before_commit",
            Self::CancelAtAwait => "cancel_at_await",
            Self::CrashBetweenStageAndCas => "crash_between_stage_and_cas",
        }
    }
}

/// One deterministic fault trigger attached to a `(participant, op_ordinal)` slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScheduledPctFault {
    /// Zero-based participant index.
    pub participant: usize,
    /// Zero-based operation ordinal for that participant.
    pub op_ordinal: usize,
    /// Fault class to inject once when that slot fires.
    pub kind: PctFaultKind,
    /// Whether this scheduled fault already fired.
    pub fired: bool,
}

/// Bounded deterministic fault plan drawn from a forked [`SeededEntropy`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PctFaultPlan {
    faults: Vec<ScheduledPctFault>,
}

impl PctFaultPlan {
    /// An empty fault plan (pure interleaving search without injected faults).
    #[must_use]
    pub const fn empty() -> Self {
        Self { faults: Vec::new() }
    }

    /// Explicit deterministic fault plan (for targeted replay/unit probes).
    #[must_use]
    pub const fn from_faults(faults: Vec<ScheduledPctFault>) -> Self {
        Self { faults }
    }

    /// Generates a bounded deterministic fault plan from seeded entropy.
    #[must_use]
    pub fn sample(
        entropy: &mut SeededEntropy,
        participants: usize,
        max_ops_per_participant: usize,
        allowed: &[PctFaultKind],
        max_faults: usize,
    ) -> Self {
        if participants == 0
            || max_ops_per_participant == 0
            || allowed.is_empty()
            || max_faults == 0
        {
            return Self::empty();
        }
        let count = usize::try_from(entropy.next_below((max_faults + 1) as u64)).unwrap_or(0);
        let mut faults = Vec::with_capacity(count);
        let mut used_slots = BTreeSet::new();
        for _ in 0..count {
            let participant = entropy.choose_index(participants).unwrap_or(0);
            let op_ordinal = entropy.choose_index(max_ops_per_participant).unwrap_or(0);
            let kind = allowed[entropy.choose_index(allowed.len()).unwrap_or(0)];
            if used_slots.insert((participant, op_ordinal)) {
                faults.push(ScheduledPctFault {
                    participant,
                    op_ordinal,
                    kind,
                    fired: false,
                });
            }
        }
        Self { faults }
    }

    /// Consumes and returns a scheduled fault at `(participant, op_ordinal)` if
    /// present and not yet fired, recording it into `trace`.
    pub fn take_at(
        &mut self,
        participant: usize,
        op_ordinal: usize,
        clock: &VirtualClock,
        trace: &mut LogicalTrace,
    ) -> Option<PctFaultKind> {
        for slot in &mut self.faults {
            if !slot.fired && slot.participant == participant && slot.op_ordinal == op_ordinal {
                slot.fired = true;
                trace.record(TraceEvent::FaultInjected {
                    at: clock.now(),
                    fault: format!(
                        "{}:p{}:op{}",
                        slot.kind.code(),
                        slot.participant,
                        slot.op_ordinal
                    ),
                });
                return Some(slot.kind);
            }
        }
        None
    }

    /// Number of faults that actually fired during execution.
    #[must_use]
    pub fn fired_count(&self) -> usize {
        self.faults.iter().filter(|f| f.fired).count()
    }

    /// All scheduled fault entries.
    #[must_use]
    pub fn entries(&self) -> &[ScheduledPctFault] {
        &self.faults
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn participants(count: usize) -> Vec<StepId> {
        (0..count)
            .map(|i| StepId::new(format!("writer-{i}")))
            .collect()
    }

    #[test]
    fn invalid_pct_configs_refuse_and_boundary_twin_admits() {
        assert_eq!(
            PctConfig::new(1, 0, participants(2), 10),
            Err(PctConfigRefusal::ZeroDepth)
        );
        assert_eq!(
            PctConfig::new(1, 2, Vec::new(), 10),
            Err(PctConfigRefusal::EmptyParticipants)
        );
        assert_eq!(
            PctConfig::new(1, 2, participants(2), 0),
            Err(PctConfigRefusal::ZeroMaxSteps)
        );
        let dup = vec![StepId::new("w0"), StepId::new("w0")];
        assert_eq!(
            PctConfig::new(1, 2, dup, 10),
            Err(PctConfigRefusal::DuplicateParticipant(StepId::new("w0")))
        );

        let valid = PctConfig::new(1, 1, participants(1), 1).expect("minimum boundary valid");
        let denom = valid.denominator(64);
        assert_eq!(denom.per_seed_bound_denominator, 1);
    }

    #[test]
    fn identical_seed_produces_byte_identical_schedule_and_trace() {
        let run = |seed: u64| {
            let cfg = PctConfig::new(seed, 3, participants(3), 12).expect("cfg");
            let mut sched = PctScheduler::new(cfg);
            let mut fault_rng = sched.fork_entropy("faults");
            let mut faults = PctFaultPlan::sample(
                &mut fault_rng,
                3,
                4,
                &[
                    PctFaultKind::StoreBusy,
                    PctFaultKind::LostCasResponseAfterCommit,
                    PctFaultKind::CancelAtAwait,
                ],
                3,
            );
            let mut clock = VirtualClock::new();
            let mut trace = LogicalTrace::new();
            let mut remaining = [4_usize; 3];
            let mut order = Vec::new();
            while let Some(p) = {
                let runnable: Vec<usize> = (0..3).filter(|&i| remaining[i] > 0).collect();
                sched.pick_runnable(&runnable, &mut clock, &mut trace)
            } {
                let op = 4 - remaining[p];
                let _ = faults.take_at(p, op, &clock, &mut trace);
                remaining[p] -= 1;
                order.push(p);
            }
            (order, trace.canonical_bytes(), trace.fingerprint())
        };

        let first = run(0xC0FFEE_47);
        let second = run(0xC0FFEE_47);
        assert_eq!(first, second, "same seed must yield byte-identical trace");

        let other = run(0xC0FFEE_48);
        assert_ne!(
            first.1, other.1,
            "distinct seeds must explore distinct schedules"
        );
    }

    #[test]
    fn depth_two_priority_inversion_fires_deterministically() {
        let mut saw_preemption = false;
        for seed in 0..32_u64 {
            let cfg = PctConfig::new(seed, 2, participants(2), 6).expect("cfg");
            let mut sched = PctScheduler::new(cfg);
            let mut clock = VirtualClock::new();
            let mut trace = LogicalTrace::new();
            let mut remaining = [3_usize; 2];
            let mut order = Vec::new();
            while let Some(p) = {
                let runnable: Vec<usize> = (0..2).filter(|&i| remaining[i] > 0).collect();
                sched.pick_runnable(&runnable, &mut clock, &mut trace)
            } {
                remaining[p] -= 1;
                order.push(p);
            }
            // A preemption occurred if participant 0 and 1 interleaved (not strictly [0,0,0,1,1,1] or [1,1,1,0,0,0]).
            if order.windows(2).filter(|w| w[0] != w[1]).count() >= 2 {
                saw_preemption = true;
                break;
            }
        }
        assert!(
            saw_preemption,
            "depth-2 PCT must produce real interleaving preemptions"
        );
    }
}
