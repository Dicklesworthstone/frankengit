#![forbid(unsafe_code)]
//! Certified FG-095 Workflow DAG Dead-Step & Duplicate-Capsule Fusion
//! (`frankengit-a2e66`, zero-overlap complement to `frankengit-po3tr` & `8j8t`).
//!
//! Optimizes lowered workflow DAGs strictly under closed, sound, independently
//! verified rewrite rules:
//! 1. **Guard Certification (`CertifyGuardRewrite`):** simplifies every step's
//!    [`PolicyQueryExpr`] guard through `fgit-policy`'s bounded e-graph
//!    saturator and attaches its SHA-256 [`RewriteCertificate`] verified by
//!    `fgit_policy::egraph_cert::verify_rewrite_certificate`.
//! 2. **Dead-Step Elimination (`EliminateDeadStep`):** removes only provably
//!    unreachable, `side_effect_free` steps that are not required workflow
//!    goals and have no transitive path to any live/goal step.
//! 3. **Duplicate-Capsule Fusion (`FuseDuplicateCapsule`):** merges duplicate
//!    step `victim` into canonical representative `keeper` ONLY when ALL 6
//!    soundness invariants hold:
//!    - both are [`DeterminismDeclaration::DeclaredDeterministic`];
//!    - both are `side_effect_free == true`;
//!    - exact equal [`CapsuleId`] (`BuildInputCapsule::id()`, `8j8t`);
//!    - exact equal [`TrustDomain`] (never fuse across trust boundaries);
//!    - exact equal normalized guard [`PolicyQueryExpr`];
//!    - exact equal canonical `depends_on` dependency sets.
//!
//! # Fail-Closed Contract (`AGENTS.md §8-9`)
//! - Every proposed rewrite MUST clear [`verify_workflow_fusion_certificate`]
//!   BEFORE execution. The independent verifier trusts NOTHING from the
//!   optimizer: it replays every proof step, checks the unbroken SHA-256 chain,
//!   re-verifies every attached guard [`RewriteCertificate`] via
//!   `fgit_policy::egraph_cert::verify_rewrite_certificate`, and enforces
//!   monotonic step count non-increase.
//! - Any unsound fusion mutant, budget overflow (`max_steps > 1024`), or
//!   verification failure falls back cleanly to the unrewritten canonical DAG
//!   (or refuses explicitly when invoked through the verifier directly).
//! - Operators can bypass fusion instantaneously via `--dag-fusion off`.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use fgit_crypto::{DigestHasher, Sha256Hasher};
use fgit_policy::{
    CertifiedRewriteMode, PolicyQueryExpr, RewriteCertRefusal, RewriteCertificate,
    SaturationConfig, optimize_and_certify, verify_rewrite_certificate,
};
use fgit_runner::{CapsuleId, DeterminismDeclaration, TrustDomain};

/// Hard constitutional ceiling on workflow DAG steps admitted for fusion.
pub const MAX_FUSION_STEPS: usize = 1_024;

/// Hard ceiling on proof steps permitted in one [`WorkflowFusionCertificate`].
pub const MAX_FUSION_PROOF_STEPS: usize = 2_048;

/// Domain-separation prefix for canonical DAG hashes.
pub const WORKFLOW_DAG_HASH_DOMAIN: &[u8] = b"frankengit/workflow-fusion-dag/v1\0";

/// Domain-separation prefix for [`WorkflowFusionCertificate::cert_sha256`].
pub const WORKFLOW_FUSION_CERT_DOMAIN: &[u8] = b"frankengit/workflow-fusion-cert/v1\0";

/// Explicit operator selector (`--dag-fusion certified|off`, `frankengit-a2e66`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DagFusionMode {
    /// Run bounded dead-step / duplicate-capsule fusion + independent certificate check.
    #[default]
    Certified,
    /// Instant rollback: bypass fusion and execute the unrewritten canonical DAG.
    Off,
}

impl DagFusionMode {
    /// Canonical lowercase CLI/config token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Certified => "certified",
            Self::Off => "off",
        }
    }

    /// Parses `--dag-fusion certified|off`, failing closed on any unknown value.
    pub fn parse(raw: &str) -> Result<Self, WorkflowFusionRefusal> {
        match raw {
            "certified" => Ok(Self::Certified),
            "off" => Ok(Self::Off),
            other => Err(WorkflowFusionRefusal::UnknownDagFusionMode(
                other.to_owned(),
            )),
        }
    }
}

impl fmt::Display for DagFusionMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Bounded resource configuration for certified workflow DAG fusion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkflowFusionConfig {
    /// Maximum DAG steps admitted for fusion (`1..=1024`, default `1024`).
    pub max_steps: usize,
    /// Maximum proof steps emitted (`1..=2048`, default `2048`).
    pub max_proof_steps: usize,
    /// Bounded saturation configuration passed to `fgit-policy`'s e-graph rewriter.
    pub guard_saturation: SaturationConfig,
}

impl Default for WorkflowFusionConfig {
    fn default() -> Self {
        Self {
            max_steps: MAX_FUSION_STEPS,
            max_proof_steps: MAX_FUSION_PROOF_STEPS,
            guard_saturation: SaturationConfig::default(),
        }
    }
}

impl WorkflowFusionConfig {
    /// Validates all ceilings fail-closed before allocation.
    pub const fn validate(self) -> Result<(), WorkflowFusionRefusal> {
        if self.max_steps == 0 || self.max_steps > MAX_FUSION_STEPS {
            return Err(WorkflowFusionRefusal::StepBudgetExceeded {
                observed: self.max_steps,
                limit: MAX_FUSION_STEPS,
            });
        }
        if self.max_proof_steps == 0 || self.max_proof_steps > MAX_FUSION_PROOF_STEPS {
            return Err(WorkflowFusionRefusal::ProofBudgetExceeded {
                observed: self.max_proof_steps,
                limit: MAX_FUSION_PROOF_STEPS,
            });
        }
        Ok(())
    }
}

/// Typed fail-closed refusal for workflow DAG validation, fusion certification,
/// and independent certificate verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorkflowFusionRefusal {
    /// Unknown `--dag-fusion` flag value.
    UnknownDagFusionMode(String),
    /// DAG contained zero steps or an empty/invalid step identifier.
    InvalidStepId(String),
    /// Two steps shared the same `step_id`.
    DuplicateStepId(String),
    /// A step or goal referenced a `step_id` absent from the DAG.
    MissingStepReference { referrer: String, missing: String },
    /// A step depended on itself or participated in a dependency cycle.
    CycleDetected { step_id: String },
    /// Step count exceeded configured/constitutional ceiling (`<= 1024`).
    StepBudgetExceeded { observed: usize, limit: usize },
    /// Proof step count exceeded configured/constitutional ceiling.
    ProofBudgetExceeded { observed: usize, limit: usize },
    /// Underlying `fgit-policy` guard certificate failed independent verification!
    GuardCertificateRejected {
        step_id: String,
        cause: RewriteCertRefusal,
    },
    /// Attempted to eliminate a step that is a goal, has side effects, or has live consumers.
    UnsoundDeadStepElimination {
        step_id: String,
        reason: &'static str,
    },
    /// Attempted to fuse two steps violating capsule/trust/determinism/guard/dep equivalence!
    UnsoundDuplicateFusion {
        keeper: String,
        victim: String,
        reason: &'static str,
    },
    /// Certificate original DAG hash did not match `orig_dag`.
    OrigDagHashMismatch,
    /// Certificate fused DAG hash did not match `fused_dag`.
    FusedDagHashMismatch,
    /// Certificate commitment hash did not match recomputed digest.
    CertHashMismatch,
    /// Proof step hash chain broke before or after replay.
    ProofChainBroken { proof_index: usize },
    /// Replayed DAG disagreed with claimed `fused_dag`.
    FinalDagMismatch,
    /// Fused DAG increased step count instead of monotonically non-increasing.
    StepCountInflated { before: usize, after: usize },
    /// Redirect map disagreed with replayed duplicate-fusion mapping.
    RedirectMapMismatch,
    /// Cooperative cancellation interrupted fusion cleanly with zero partial state.
    Cancelled,
}

impl fmt::Display for WorkflowFusionRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownDagFusionMode(v) => write!(
                f,
                "invalid --dag-fusion {v:?}: expected \"certified\" or \"off\""
            ),
            Self::InvalidStepId(id) => write!(f, "invalid workflow step id {id:?}"),
            Self::DuplicateStepId(id) => write!(f, "duplicate workflow step id {id:?}"),
            Self::MissingStepReference { referrer, missing } => {
                write!(
                    f,
                    "workflow node {referrer:?} references missing step {missing:?}"
                )
            }
            Self::CycleDetected { step_id } => {
                write!(
                    f,
                    "dependency cycle detected involving workflow step {step_id:?}"
                )
            }
            Self::StepBudgetExceeded { observed, limit } => {
                write!(
                    f,
                    "workflow DAG step count {observed} exceeds limit {limit}"
                )
            }
            Self::ProofBudgetExceeded { observed, limit } => {
                write!(
                    f,
                    "workflow fusion proof length {observed} exceeds limit {limit}"
                )
            }
            Self::GuardCertificateRejected { step_id, cause } => {
                write!(
                    f,
                    "guard rewrite certificate rejected for step {step_id:?}: {cause}"
                )
            }
            Self::UnsoundDeadStepElimination { step_id, reason } => {
                write!(f, "unsound dead-step elimination of {step_id:?}: {reason}")
            }
            Self::UnsoundDuplicateFusion {
                keeper,
                victim,
                reason,
            } => write!(
                f,
                "unsound duplicate-capsule fusion ({victim:?} -> {keeper:?}): {reason}"
            ),
            Self::OrigDagHashMismatch => {
                f.write_str("workflow fusion cert orig_dag_sha256 mismatch")
            }
            Self::FusedDagHashMismatch => {
                f.write_str("workflow fusion cert fused_dag_sha256 mismatch")
            }
            Self::CertHashMismatch => f.write_str("workflow fusion cert_sha256 mismatch"),
            Self::ProofChainBroken { proof_index } => {
                write!(
                    f,
                    "workflow fusion proof hash chain broken at step {proof_index}"
                )
            }
            Self::FinalDagMismatch => f.write_str("replayed workflow DAG disagrees with fused DAG"),
            Self::StepCountInflated { before, after } => {
                write!(
                    f,
                    "workflow fusion inflated step count from {before} to {after}"
                )
            }
            Self::RedirectMapMismatch => {
                f.write_str("workflow fusion redirect_map disagrees with certified proof steps")
            }
            Self::Cancelled => f.write_str("workflow DAG fusion cancelled"),
        }
    }
}

impl Error for WorkflowFusionRefusal {}

/// One lowered workflow step eligible for certified DAG optimization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkflowFusionStep {
    /// Unique canonical step identifier (`job::step` or similar).
    pub step_id: String,
    /// Owning job identifier.
    pub job_id: String,
    /// Upstream step dependencies within the same workflow DAG.
    pub depends_on: BTreeSet<String>,
    /// Exact input-closure capsule identity from `fgit-runner` (`8j8t`).
    pub capsule_id: CapsuleId,
    /// Exact trust boundary partition from `fgit-runner` (`8j8t`).
    pub trust_domain: TrustDomain,
    /// Explicit author reproducibility declaration (`DeclaredDeterministic` required for fusion).
    pub determinism: DeterminismDeclaration,
    /// True ONLY when this step produces pure cached outputs with no external side effects.
    pub side_effect_free: bool,
    /// Policy/condition guard expression certified through `fgit-policy::egraph_cert`.
    pub guard_expr: PolicyQueryExpr,
}

/// Complete lowered FG-095 workflow DAG with explicit goal steps whose outputs
/// must be preserved by every sound rewrite.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkflowFusionDag {
    /// Canonical step table keyed by `step_id` (zero `HashMap` nondeterminism).
    pub steps: BTreeMap<String, WorkflowFusionStep>,
    /// Explicit goal step IDs whose outputs are observable externally.
    pub goal_steps: BTreeSet<String>,
}

impl WorkflowFusionDag {
    /// Validates structural well-formedness, acyclicity, valid step/goal
    /// references, and guard AST validity.
    pub fn validate(&self, max_steps: usize) -> Result<Vec<String>, WorkflowFusionRefusal> {
        if self.steps.len() > max_steps {
            return Err(WorkflowFusionRefusal::StepBudgetExceeded {
                observed: self.steps.len(),
                limit: max_steps,
            });
        }
        for (key, step) in &self.steps {
            if key.is_empty() || key != &step.step_id || step.job_id.is_empty() {
                return Err(WorkflowFusionRefusal::InvalidStepId(key.clone()));
            }
            if step.guard_expr.validate().is_err() {
                return Err(WorkflowFusionRefusal::GuardCertificateRejected {
                    step_id: key.clone(),
                    cause: RewriteCertRefusal::InvalidAst(step.guard_expr.validate().unwrap_err()),
                });
            }
            for dep in &step.depends_on {
                if dep == key {
                    return Err(WorkflowFusionRefusal::CycleDetected {
                        step_id: key.clone(),
                    });
                }
                if !self.steps.contains_key(dep) {
                    return Err(WorkflowFusionRefusal::MissingStepReference {
                        referrer: key.clone(),
                        missing: dep.clone(),
                    });
                }
            }
        }
        for goal in &self.goal_steps {
            if !self.steps.contains_key(goal) {
                return Err(WorkflowFusionRefusal::MissingStepReference {
                    referrer: "<goal_steps>".to_owned(),
                    missing: goal.clone(),
                });
            }
        }

        // Canonical Kahn topological ordering (BTreeSet tie-break) + cycle check.
        let mut in_degree: BTreeMap<&str, usize> = BTreeMap::new();
        let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (id, step) in &self.steps {
            in_degree.insert(id.as_str(), step.depends_on.len());
            for dep in &step.depends_on {
                dependents
                    .entry(dep.as_str())
                    .or_default()
                    .push(id.as_str());
            }
        }
        let mut ready: BTreeSet<&str> = in_degree
            .iter()
            .filter_map(|(&id, &deg)| (deg == 0).then_some(id))
            .collect();
        let mut topo = Vec::with_capacity(self.steps.len());
        while let Some(next) = ready.pop_first() {
            topo.push(next.to_owned());
            if let Some(children) = dependents.get(next) {
                for &child in children {
                    let deg = in_degree.get_mut(child).expect("child exists");
                    *deg -= 1;
                    if *deg == 0 {
                        ready.insert(child);
                    }
                }
            }
        }
        if topo.len() != self.steps.len() {
            let cyc = in_degree
                .into_iter()
                .find_map(|(id, deg)| (deg > 0).then(|| id.to_owned()))
                .unwrap_or_default();
            return Err(WorkflowFusionRefusal::CycleDetected { step_id: cyc });
        }
        Ok(topo)
    }

    /// Computes a deterministic domain-separated SHA-256 hash over the entire DAG.
    #[must_use]
    pub fn canonical_sha256(&self) -> [u8; 32] {
        let mut h = Sha256Hasher::new();
        h.update(WORKFLOW_DAG_HASH_DOMAIN);
        h.update(&(self.steps.len() as u64).to_be_bytes());
        for (id, step) in &self.steps {
            hash_str(&mut h, id);
            hash_str(&mut h, &step.job_id);
            h.update(step.capsule_id.commitment().digest().bytes().as_bytes());
            hash_str(&mut h, step.trust_domain.name().as_str());
            h.update(&[match step.determinism {
                DeterminismDeclaration::DeclaredDeterministic => 1,
                DeterminismDeclaration::DeclaredNondeterministic => 2,
            }]);
            h.update(&[u8::from(step.side_effect_free)]);
            h.update(&step.guard_expr.canonical_hash());
            h.update(&(step.depends_on.len() as u64).to_be_bytes());
            for dep in &step.depends_on {
                hash_str(&mut h, dep);
            }
        }
        h.update(&(self.goal_steps.len() as u64).to_be_bytes());
        for g in &self.goal_steps {
            hash_str(&mut h, g);
        }
        finalize_sha256(h)
    }
}

/// Closed, audited set of sound workflow DAG transformation rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FusionProofOp {
    /// Simplify `step_id`'s `guard_expr` to `new_guard` justified by `po3tr`'s
    /// independently verifiable [`RewriteCertificate`].
    CertifyGuardRewrite {
        step_id: String,
        new_guard: PolicyQueryExpr,
        guard_cert: RewriteCertificate,
    },
    /// Eliminate a provably unreachable `side_effect_free` non-goal step.
    EliminateDeadStep { step_id: String },
    /// Fuse duplicate deterministic `side_effect_free` step `victim` into
    /// canonical representative `keeper` sharing exact `(capsule_id, trust_domain,
    /// guard_expr, depends_on)`, rewiring all downstream consumers & goals.
    FuseDuplicateCapsule { keeper: String, victim: String },
}

/// One hash-chained step inside a [`WorkflowFusionCertificate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FusionProofStep {
    /// Canonical DAG SHA-256 immediately before applying `op`.
    pub before_dag_sha256: [u8; 32],
    /// Closed audited transformation rule applied.
    pub op: FusionProofOp,
    /// Canonical DAG SHA-256 immediately after applying `op`.
    pub after_dag_sha256: [u8; 32],
}

/// Self-contained proof-carrying certificate verifying every rewrite applied to
/// a workflow DAG (`frankengit-a2e66`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkflowFusionCertificate {
    /// Canonical SHA-256 of the unrewritten input DAG.
    pub orig_dag_sha256: [u8; 32],
    /// Canonical SHA-256 of the optimized output DAG.
    pub fused_dag_sha256: [u8; 32],
    /// Step count before fusion.
    pub steps_before: usize,
    /// Step count after fusion (`<= steps_before`).
    pub steps_after: usize,
    /// Ordered hash-chained proof steps.
    pub proof_steps: Vec<FusionProofStep>,
    /// Canonical map from every fused `victim` step ID to its surviving representative.
    pub redirect_map: BTreeMap<String, String>,
    /// Number of guard AST rewrites certified via `fgit-policy::egraph_cert`.
    pub guard_rewrites_certified: usize,
    /// Number of unreachable dead steps eliminated.
    pub dead_steps_eliminated: usize,
    /// Number of duplicate deterministic capsules fused.
    pub duplicate_capsules_fused: usize,
    /// Domain-separated SHA-256 commitment over all certificate fields.
    pub cert_sha256: [u8; 32],
}

impl WorkflowFusionCertificate {
    /// Recomputes the domain-separated SHA-256 commitment over this certificate.
    #[must_use]
    pub fn recompute_cert_hash(&self) -> [u8; 32] {
        let mut h = Sha256Hasher::new();
        h.update(WORKFLOW_FUSION_CERT_DOMAIN);
        h.update(&self.orig_dag_sha256);
        h.update(&self.fused_dag_sha256);
        h.update(&(self.steps_before as u64).to_be_bytes());
        h.update(&(self.steps_after as u64).to_be_bytes());
        h.update(&(self.guard_rewrites_certified as u64).to_be_bytes());
        h.update(&(self.dead_steps_eliminated as u64).to_be_bytes());
        h.update(&(self.duplicate_capsules_fused as u64).to_be_bytes());
        h.update(&(self.proof_steps.len() as u64).to_be_bytes());
        for ps in &self.proof_steps {
            h.update(&ps.before_dag_sha256);
            match &ps.op {
                FusionProofOp::CertifyGuardRewrite {
                    step_id,
                    new_guard,
                    guard_cert,
                } => {
                    h.update(&[1]);
                    hash_str(&mut h, step_id);
                    h.update(&new_guard.canonical_hash());
                    h.update(&guard_cert.cert_hash);
                }
                FusionProofOp::EliminateDeadStep { step_id } => {
                    h.update(&[2]);
                    hash_str(&mut h, step_id);
                }
                FusionProofOp::FuseDuplicateCapsule { keeper, victim } => {
                    h.update(&[3]);
                    hash_str(&mut h, keeper);
                    hash_str(&mut h, victim);
                }
            }
            h.update(&ps.after_dag_sha256);
        }
        h.update(&(self.redirect_map.len() as u64).to_be_bytes());
        for (victim, keeper) in &self.redirect_map {
            hash_str(&mut h, victim);
            hash_str(&mut h, keeper);
        }
        finalize_sha256(h)
    }
}

/// Applies ONE closed audited [`FusionProofOp`] to `dag`, failing closed on any
/// soundness violation. Shared strictly as the single sound transition relation
/// checked independently by [`verify_workflow_fusion_certificate`].
fn apply_sound_fusion_op(
    dag: &mut WorkflowFusionDag,
    op: &FusionProofOp,
    redirect_map: &mut BTreeMap<String, String>,
) -> Result<(), WorkflowFusionRefusal> {
    match op {
        FusionProofOp::CertifyGuardRewrite {
            step_id,
            new_guard,
            guard_cert,
        } => {
            let step = dag.steps.get_mut(step_id).ok_or_else(|| {
                WorkflowFusionRefusal::MissingStepReference {
                    referrer: "<CertifyGuardRewrite>".to_owned(),
                    missing: step_id.clone(),
                }
            })?;
            // Independently verify `po3tr`'s SHA-256 rewrite certificate BEFORE accepting!
            verify_rewrite_certificate(&step.guard_expr, new_guard, guard_cert).map_err(
                |cause| WorkflowFusionRefusal::GuardCertificateRejected {
                    step_id: step_id.clone(),
                    cause,
                },
            )?;
            step.guard_expr = new_guard.clone();
            Ok(())
        }
        FusionProofOp::EliminateDeadStep { step_id } => {
            let step = dag.steps.get(step_id).ok_or_else(|| {
                WorkflowFusionRefusal::MissingStepReference {
                    referrer: "<EliminateDeadStep>".to_owned(),
                    missing: step_id.clone(),
                }
            })?;
            if !step.side_effect_free {
                return Err(WorkflowFusionRefusal::UnsoundDeadStepElimination {
                    step_id: step_id.clone(),
                    reason: "step has external side effects",
                });
            }
            if dag.goal_steps.contains(step_id) {
                return Err(WorkflowFusionRefusal::UnsoundDeadStepElimination {
                    step_id: step_id.clone(),
                    reason: "step is an observable workflow goal",
                });
            }
            let live = compute_live_steps(dag);
            if live.contains(step_id) {
                return Err(WorkflowFusionRefusal::UnsoundDeadStepElimination {
                    step_id: step_id.clone(),
                    reason: "step is transitively required by a live or goal step",
                });
            }
            if dag.steps.values().any(|s| s.depends_on.contains(step_id)) {
                return Err(WorkflowFusionRefusal::UnsoundDeadStepElimination {
                    step_id: step_id.clone(),
                    reason: "another step still depends on this step",
                });
            }
            dag.steps.remove(step_id);
            Ok(())
        }
        FusionProofOp::FuseDuplicateCapsule { keeper, victim } => {
            if keeper == victim {
                return Err(WorkflowFusionRefusal::UnsoundDuplicateFusion {
                    keeper: keeper.clone(),
                    victim: victim.clone(),
                    reason: "cannot fuse a step with itself",
                });
            }
            let keeper_step = dag.steps.get(keeper).ok_or_else(|| {
                WorkflowFusionRefusal::MissingStepReference {
                    referrer: "<FuseDuplicateCapsule.keeper>".to_owned(),
                    missing: keeper.clone(),
                }
            })?;
            let victim_step = dag.steps.get(victim).ok_or_else(|| {
                WorkflowFusionRefusal::MissingStepReference {
                    referrer: "<FuseDuplicateCapsule.victim>".to_owned(),
                    missing: victim.clone(),
                }
            })?;
            if keeper_step.determinism != DeterminismDeclaration::DeclaredDeterministic
                || victim_step.determinism != DeterminismDeclaration::DeclaredDeterministic
            {
                return Err(WorkflowFusionRefusal::UnsoundDuplicateFusion {
                    keeper: keeper.clone(),
                    victim: victim.clone(),
                    reason: "nondeterministic step cannot be fused",
                });
            }
            if !keeper_step.side_effect_free || !victim_step.side_effect_free {
                return Err(WorkflowFusionRefusal::UnsoundDuplicateFusion {
                    keeper: keeper.clone(),
                    victim: victim.clone(),
                    reason: "side-effecting step cannot be fused",
                });
            }
            if keeper_step.capsule_id != victim_step.capsule_id {
                return Err(WorkflowFusionRefusal::UnsoundDuplicateFusion {
                    keeper: keeper.clone(),
                    victim: victim.clone(),
                    reason: "BuildInputCapsuleId mismatch",
                });
            }
            if keeper_step.trust_domain != victim_step.trust_domain {
                return Err(WorkflowFusionRefusal::UnsoundDuplicateFusion {
                    keeper: keeper.clone(),
                    victim: victim.clone(),
                    reason: "TrustDomain mismatch",
                });
            }
            if keeper_step.guard_expr != victim_step.guard_expr {
                return Err(WorkflowFusionRefusal::UnsoundDuplicateFusion {
                    keeper: keeper.clone(),
                    victim: victim.clone(),
                    reason: "normalized guard expression mismatch",
                });
            }
            if keeper_step.depends_on != victim_step.depends_on {
                return Err(WorkflowFusionRefusal::UnsoundDuplicateFusion {
                    keeper: keeper.clone(),
                    victim: victim.clone(),
                    reason: "upstream dependency set mismatch",
                });
            }

            // Rewire every downstream consumer and goal from `victim` -> `keeper`!
            dag.steps.remove(victim);
            for step in dag.steps.values_mut() {
                if step.depends_on.remove(victim) {
                    step.depends_on.insert(keeper.clone());
                }
            }
            if dag.goal_steps.remove(victim) {
                dag.goal_steps.insert(keeper.clone());
            }
            // Path-compress any prior redirects pointing to `victim` -> `keeper`.
            for target in redirect_map.values_mut() {
                if target == victim {
                    *target = keeper.clone();
                }
            }
            redirect_map.insert(victim.clone(), keeper.clone());
            Ok(())
        }
    }
}

/// Independent `O(|proof|)` certificate verifier trusting NOTHING from the
/// optimizer (`frankengit-a2e66`). Replays every [`FusionProofStep`] from
/// `orig_dag` and validates every guard [`RewriteCertificate`] through
/// `fgit_policy::egraph_cert::verify_rewrite_certificate`.
pub fn verify_workflow_fusion_certificate(
    orig_dag: &WorkflowFusionDag,
    fused_dag: &WorkflowFusionDag,
    cert: &WorkflowFusionCertificate,
) -> Result<(), WorkflowFusionRefusal> {
    orig_dag.validate(MAX_FUSION_STEPS)?;
    fused_dag.validate(MAX_FUSION_STEPS)?;
    if cert.proof_steps.len() > MAX_FUSION_PROOF_STEPS {
        return Err(WorkflowFusionRefusal::ProofBudgetExceeded {
            observed: cert.proof_steps.len(),
            limit: MAX_FUSION_PROOF_STEPS,
        });
    }
    let orig_hash = orig_dag.canonical_sha256();
    let fused_hash = fused_dag.canonical_sha256();
    if cert.orig_dag_sha256 != orig_hash {
        return Err(WorkflowFusionRefusal::OrigDagHashMismatch);
    }
    if cert.fused_dag_sha256 != fused_hash {
        return Err(WorkflowFusionRefusal::FusedDagHashMismatch);
    }
    if cert.cert_sha256 != cert.recompute_cert_hash() {
        return Err(WorkflowFusionRefusal::CertHashMismatch);
    }
    if fused_dag.steps.len() > orig_dag.steps.len()
        || cert.steps_before != orig_dag.steps.len()
        || cert.steps_after != fused_dag.steps.len()
    {
        return Err(WorkflowFusionRefusal::StepCountInflated {
            before: orig_dag.steps.len(),
            after: fused_dag.steps.len(),
        });
    }

    let mut current = orig_dag.clone();
    let mut current_hash = orig_hash;
    let mut replayed_redirects = BTreeMap::new();
    let mut guard_count = 0_usize;
    let mut dead_count = 0_usize;
    let mut fused_count = 0_usize;

    for (proof_index, ps) in cert.proof_steps.iter().enumerate() {
        if ps.before_dag_sha256 != current_hash {
            return Err(WorkflowFusionRefusal::ProofChainBroken { proof_index });
        }
        apply_sound_fusion_op(&mut current, &ps.op, &mut replayed_redirects)?;
        match &ps.op {
            FusionProofOp::CertifyGuardRewrite { .. } => guard_count += 1,
            FusionProofOp::EliminateDeadStep { .. } => dead_count += 1,
            FusionProofOp::FuseDuplicateCapsule { .. } => fused_count += 1,
        }
        let next_hash = current.canonical_sha256();
        if ps.after_dag_sha256 != next_hash {
            return Err(WorkflowFusionRefusal::ProofChainBroken { proof_index });
        }
        current_hash = next_hash;
    }

    if current != *fused_dag || current_hash != fused_hash {
        return Err(WorkflowFusionRefusal::FinalDagMismatch);
    }
    if replayed_redirects != cert.redirect_map {
        return Err(WorkflowFusionRefusal::RedirectMapMismatch);
    }
    if guard_count != cert.guard_rewrites_certified
        || dead_count != cert.dead_steps_eliminated
        || fused_count != cert.duplicate_capsules_fused
    {
        return Err(WorkflowFusionRefusal::CertHashMismatch);
    }
    Ok(())
}

/// Reason a certified fusion attempt fell back cleanly to the unrewritten DAG.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorkflowFusionFallbackReason {
    /// Step count exceeded configured `max_steps` (`<= 1024`).
    StepBudgetExceeded { observed: usize, limit: usize },
    /// Proof step count exceeded configured `max_proof_steps`.
    ProofBudgetExceeded { observed: usize, limit: usize },
    /// Independent certificate verification failed (fail-closed safety net).
    CertificateVerificationFailed(WorkflowFusionRefusal),
}

/// Complete fail-closed outcome of [`fuse_workflow_dag_certified`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorkflowFusionOutcome {
    /// Operator selected `--dag-fusion off`: unrewritten canonical DAG returned untouched.
    BypassedOff {
        dag: WorkflowFusionDag,
        dag_sha256: [u8; 32],
    },
    /// Budget or verification safety net fell back cleanly to unrewritten canonical DAG.
    FallbackUnrewritten {
        dag: WorkflowFusionDag,
        dag_sha256: [u8; 32],
        reason: WorkflowFusionFallbackReason,
    },
    /// Certified optimized DAG backed by an independently verified [`WorkflowFusionCertificate`].
    Certified {
        fused_dag: WorkflowFusionDag,
        certificate: WorkflowFusionCertificate,
    },
}

/// Runs bounded guard certification, duplicate-capsule fusion, and dead-step
/// elimination on `orig_dag`, verifying the resulting [`WorkflowFusionCertificate`]
/// through [`verify_workflow_fusion_certificate`] BEFORE returning.
///
/// Cooperative cancellation (`is_live() == false`) immediately aborts with
/// `Err(WorkflowFusionRefusal::Cancelled)` and zero partial artifacts.
pub fn fuse_workflow_dag_certified(
    orig_dag: &WorkflowFusionDag,
    mode: DagFusionMode,
    config: WorkflowFusionConfig,
    is_live: &mut impl FnMut() -> bool,
) -> Result<WorkflowFusionOutcome, WorkflowFusionRefusal> {
    config.validate()?;
    if !is_live() {
        return Err(WorkflowFusionRefusal::Cancelled);
    }
    if orig_dag.steps.len() > config.max_steps {
        // Still validate acyclicity/structure against constitutional ceiling if feasible,
        // or return clean budget fallback immediately without executing uncertified rewrite.
        return Ok(WorkflowFusionOutcome::FallbackUnrewritten {
            dag: orig_dag.clone(),
            dag_sha256: orig_dag.canonical_sha256(),
            reason: WorkflowFusionFallbackReason::StepBudgetExceeded {
                observed: orig_dag.steps.len(),
                limit: config.max_steps,
            },
        });
    }
    let topo = orig_dag.validate(config.max_steps)?;
    let orig_hash = orig_dag.canonical_sha256();

    if mode == DagFusionMode::Off {
        return Ok(WorkflowFusionOutcome::BypassedOff {
            dag: orig_dag.clone(),
            dag_sha256: orig_hash,
        });
    }

    let mut current = orig_dag.clone();
    let mut current_hash = orig_hash;
    let mut proof_steps: Vec<FusionProofStep> = Vec::new();
    let mut redirect_map: BTreeMap<String, String> = BTreeMap::new();
    let mut guard_rewrites_certified = 0_usize;
    let mut dead_steps_eliminated = 0_usize;
    let mut duplicate_capsules_fused = 0_usize;

    // Phase 1: Certify & simplify each step's PolicyQueryExpr guard via `po3tr`!
    for step_id in &topo {
        if !is_live() {
            return Err(WorkflowFusionRefusal::Cancelled);
        }
        let guard = current
            .steps
            .get(step_id)
            .expect("validated step")
            .guard_expr
            .clone();
        let outcome = optimize_and_certify(
            &guard,
            CertifiedRewriteMode::Enabled,
            config.guard_saturation,
            &|| false,
        )
        .map_err(|err| WorkflowFusionRefusal::GuardCertificateRejected {
            step_id: step_id.clone(),
            cause: RewriteCertRefusal::InvalidAst(err),
        })?;
        if outcome.opt_ast != guard && !outcome.certificate.fallback_triggered {
            if proof_steps.len() >= config.max_proof_steps {
                return Ok(WorkflowFusionOutcome::FallbackUnrewritten {
                    dag: orig_dag.clone(),
                    dag_sha256: orig_hash,
                    reason: WorkflowFusionFallbackReason::ProofBudgetExceeded {
                        observed: proof_steps.len() + 1,
                        limit: config.max_proof_steps,
                    },
                });
            }
            let op = FusionProofOp::CertifyGuardRewrite {
                step_id: step_id.clone(),
                new_guard: outcome.opt_ast,
                guard_cert: outcome.certificate,
            };
            apply_sound_fusion_op(&mut current, &op, &mut redirect_map)?;
            let next_hash = current.canonical_sha256();
            proof_steps.push(FusionProofStep {
                before_dag_sha256: current_hash,
                op,
                after_dag_sha256: next_hash,
            });
            current_hash = next_hash;
            guard_rewrites_certified += 1;
        }
    }

    // Phase 2: Topological Duplicate-Capsule Fusion!
    // In topological order, upstream duplicates fuse first so downstream steps
    // whose dependency sets become identical can cascade-fuse deterministically!
    let mut canonical_rep: BTreeMap<(CapsuleId, TrustDomain, [u8; 32], Vec<String>), String> =
        BTreeMap::new();
    for step_id in &topo {
        if !is_live() {
            return Err(WorkflowFusionRefusal::Cancelled);
        }
        let Some(step) = current.steps.get(step_id) else {
            continue;
        };
        if step.determinism != DeterminismDeclaration::DeclaredDeterministic
            || !step.side_effect_free
        {
            continue;
        }
        let key = (
            step.capsule_id,
            step.trust_domain.clone(),
            step.guard_expr.canonical_hash(),
            step.depends_on.iter().cloned().collect::<Vec<_>>(),
        );
        if let Some(keeper) = canonical_rep.get(&key).cloned() {
            // Double-check exact AST equality (never rely on hash alone for soundness!).
            let exact_guard_match = current
                .steps
                .get(&keeper)
                .is_some_and(|k| k.guard_expr == step.guard_expr);
            if exact_guard_match {
                if proof_steps.len() >= config.max_proof_steps {
                    return Ok(WorkflowFusionOutcome::FallbackUnrewritten {
                        dag: orig_dag.clone(),
                        dag_sha256: orig_hash,
                        reason: WorkflowFusionFallbackReason::ProofBudgetExceeded {
                            observed: proof_steps.len() + 1,
                            limit: config.max_proof_steps,
                        },
                    });
                }
                let op = FusionProofOp::FuseDuplicateCapsule {
                    keeper,
                    victim: step_id.clone(),
                };
                apply_sound_fusion_op(&mut current, &op, &mut redirect_map)?;
                let next_hash = current.canonical_sha256();
                proof_steps.push(FusionProofStep {
                    before_dag_sha256: current_hash,
                    op,
                    after_dag_sha256: next_hash,
                });
                current_hash = next_hash;
                duplicate_capsules_fused += 1;
            }
        } else {
            canonical_rep.insert(key, step_id.clone());
        }
    }

    // Phase 3: Reverse-topological Dead-Step Elimination!
    // Remove unreachable side_effect_free non-goal steps leaf-first so dead
    // chains collapse cleanly in one deterministic sweep.
    let live = compute_live_steps(&current);
    for step_id in topo.iter().rev() {
        if !is_live() {
            return Err(WorkflowFusionRefusal::Cancelled);
        }
        let Some(step) = current.steps.get(step_id) else {
            continue;
        };
        if !live.contains(step_id) && step.side_effect_free {
            if proof_steps.len() >= config.max_proof_steps {
                return Ok(WorkflowFusionOutcome::FallbackUnrewritten {
                    dag: orig_dag.clone(),
                    dag_sha256: orig_hash,
                    reason: WorkflowFusionFallbackReason::ProofBudgetExceeded {
                        observed: proof_steps.len() + 1,
                        limit: config.max_proof_steps,
                    },
                });
            }
            let op = FusionProofOp::EliminateDeadStep {
                step_id: step_id.clone(),
            };
            apply_sound_fusion_op(&mut current, &op, &mut redirect_map)?;
            let next_hash = current.canonical_sha256();
            proof_steps.push(FusionProofStep {
                before_dag_sha256: current_hash,
                op,
                after_dag_sha256: next_hash,
            });
            current_hash = next_hash;
            dead_steps_eliminated += 1;
        }
    }

    let mut certificate = WorkflowFusionCertificate {
        orig_dag_sha256: orig_hash,
        fused_dag_sha256: current_hash,
        steps_before: orig_dag.steps.len(),
        steps_after: current.steps.len(),
        proof_steps,
        redirect_map,
        guard_rewrites_certified,
        dead_steps_eliminated,
        duplicate_capsules_fused,
        cert_sha256: [0_u8; 32],
    };
    certificate.cert_sha256 = certificate.recompute_cert_hash();

    // Phase 4: Independent fail-closed certificate verification BEFORE execution!
    if let Err(err) = verify_workflow_fusion_certificate(orig_dag, &current, &certificate) {
        return Ok(WorkflowFusionOutcome::FallbackUnrewritten {
            dag: orig_dag.clone(),
            dag_sha256: orig_hash,
            reason: WorkflowFusionFallbackReason::CertificateVerificationFailed(err),
        });
    }

    Ok(WorkflowFusionOutcome::Certified {
        fused_dag: current,
        certificate,
    })
}

/// Computes the exact set of live steps: every goal step, every side-effecting
/// step, and all transitive upstream dependencies thereof.
fn compute_live_steps(dag: &WorkflowFusionDag) -> BTreeSet<String> {
    let mut live: BTreeSet<String> = dag.goal_steps.clone();
    let mut worklist: Vec<String> = dag.goal_steps.iter().cloned().collect();
    for (id, step) in &dag.steps {
        if !step.side_effect_free && live.insert(id.clone()) {
            worklist.push(id.clone());
        }
    }
    while let Some(id) = worklist.pop() {
        if let Some(step) = dag.steps.get(&id) {
            for dep in &step.depends_on {
                if live.insert(dep.clone()) {
                    worklist.push(dep.clone());
                }
            }
        }
    }
    live
}

fn hash_str(h: &mut Sha256Hasher, s: &str) {
    h.update(&(s.len() as u64).to_be_bytes());
    h.update(s.as_bytes());
}

fn finalize_sha256(h: Sha256Hasher) -> [u8; 32] {
    h.finish()
}
