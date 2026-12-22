#![forbid(unsafe_code)]
//! FG-054: the identity-bound statistical policy substrate of plan section 33.
//!
//! # What this crate is for
//!
//! Statistical adaptation without identity is how a system drifts into
//! unfalsifiable behaviour. Section 33 answers that with three obligations, and
//! this crate exists to make them mechanical rather than aspirational:
//!
//! * every evidence stream **binds** its identity — metric and units, source,
//!   population and selection policy, exact window and filtration, calibration
//!   profile, regime epoch and detector profile, candidate and fallback policy
//!   ids, arithmetic fingerprint, assumptions, and retained-observation bound;
//! * adaptive choices **publish** through stream-sequenced policy epochs;
//! * any evidence gap, support failure, regime alarm, numeric-bound violation or
//!   stale window **selects the pinned deterministic fallback**.
//!
//! # The arithmetic is integer, and that is not a style choice
//!
//! [`fgit_types::CanonicalScalar`] is sealed to the eight fixed-width integers.
//! `f32`, `f64`, `usize` and `isize` are all excluded, so a canonical body can
//! never contain a value whose bytes depend on rounding mode, `NaN` payload,
//! signed zero, or host width. Section 33.1 also requires an arithmetic
//! fingerprint precisely so a stream's numbers replay exactly.
//!
//! Section 33's mechanisms — CUSUM and Page-Hinkley statistics, conformal
//! quantiles, e-process wealth, Beta-Bernoulli posteriors, effective sample
//! size, Lyapunov drift — are conventionally floating point end to end. Here
//! they are **integer or fixed-point throughout**, not float-internally and
//! quantised at the boundary: a detector whose alarm depends on `f64`
//! accumulation is irreproducible across targets even when its published output
//! is an integer.
//!
//! # What this crate deliberately does not own
//!
//! Five things a statistics crate would naturally define for itself already have
//! an authoritative home, and duplicating any of them would create a second
//! source of truth for one identity:
//!
//! | concept | owner |
//! |---|---|
//! | policy epoch counter | [`fgit_types`] |
//! | coordination class vocabulary | `fgit-calm` |
//! | evidence record and its context | `fgit-evidence` |
//! | fixed-point probability | [`fgit_types::Probability`] |
//! | canonical framing and digest preimage | `fgit-codec` |
//!
//! `Probability` moved from `fgit-witness` to `fgit-types` at `413b8c8`, gaining
//! the checked `try_new` that returns a typed refusal, with the lossy path kept
//! under the self-describing `saturating_from_parts_per_million` and never
//! aliased to a bare `from_*`. This crate reports probabilities as plain
//! parts-per-million `u32` and could now adopt that type; doing so is tracked
//! rather than done here, because it belongs with the consolidation below.
//!
//! # And one this crate did not avoid
//!
//! The rule above has a sixth case that this crate **broke**, and saying so here
//! is cheaper than letting someone rediscover it. `beta_bernoulli::Posterior`
//! duplicates `fgit_witness::retry::Posterior`: both are Beta-Bernoulli, both
//! integer, both compute a posterior mean in parts per million. Witness's
//! predates this crate, so nothing was copied — but two implementations of one
//! concept now exist and will drift.
//!
//! Tracked as `frankengit-6q2r`. It is deliberately **not** filed as a defect:
//! witness bounds the blast radius by construction, checking its starvation
//! escalator before consulting the posterior and capping the result at
//! `MAX_BACKOFF_TICKS`, so a low-evidence estimate can only tune a backoff on a
//! transaction that escalates anyway.
//!
//! So the typed statistical body this crate will publish is bound into the
//! existing immutable evidence record **by digest**, as an artifact commitment:
//! `fgit-evidence` stays the identity and replay boundary, `fgit-codec` stays
//! the framing authority, and this crate contributes only the computable payload
//! that nobody else owns.
//!
//! # Status
//!
//! The section 33 mechanism library is implemented, each with its assumptions
//! executable rather than documented:
//!
//! | mechanism | module |
//! |---|---|
//! | CUSUM regime detection | [`regime`] |
//! | split conformal bounds | [`conformal`] |
//! | e-process alarms | [`e_process`] |
//! | successive elimination | [`elimination`] |
//! | off-policy evaluation with support and ESS gates | [`off_policy`] |
//! | Beta-Bernoulli posteriors | [`beta_bernoulli`] |
//! | Lyapunov progress governors | [`lyapunov`] |
//!
//! Around them: the fail-closed selection rule in [`fallback`], the typed
//! evidence body in [`evidence`] carrying all seven of `AGENTS.md` section 8's
//! bindings, section 33.4's forbidden-decision boundary in [`authority`], and
//! the demo controller in [`controller`] that runs them end to end.
//!
//! # Non-claims
//!
//! Two things are deliberately bounded, and this crate claims neither past its
//! stated limit.
//!
//! **Beta-Bernoulli expected loss — now implemented, with a stated bound.**
//! [`expected_loss`] evaluates `P(theta_b > theta_a)` in parts per million for
//! integer parameters. This paragraph previously recorded the integral as
//! absent, on the grounds that exact evaluation needs arbitrary-precision
//! rationals the closed dependency universe has no crate for and that bounded
//! fixed-point evaluation owed an error bound the crate did not have. The
//! second half is what changed: the bound is now measured and asserted, not
//! owed. See `NEG-025` for why the obvious fixed-point evaluation is silently
//! wrong and what replaced it.
//!
//! What is still NOT claimed: the answer is exact. It is **at or below** the
//! exact value, by at most `1 ppm`, and the shortfall is attained only where
//! the exact value sits on a ppm boundary. Concentrated, far-from-even
//! posteriors are refused outright rather than approximated, and widening that
//! refusal region is the part that still needs arbitrary-precision rationals.
//! The one-directional half of the bound is the load-bearing one: an
//! under-stated probability under-states a candidate policy's advantage over
//! its fallback, so the error can delay a policy switch but never provoke one.
//!
//! **Confidence-width derivation.** [`elimination`] takes its half-widths as a
//! declared schedule rather than computing `sqrt(log(2 / delta) / (2 n))`. This
//! one is still absent rather than bounded: the crate checks the properties a
//! schedule must have to be a confidence schedule at all, and cannot check that
//! a well-formed schedule delivers the level it claims.
//!
//! The evidence body also has **no digest identity yet**. Computing one requires
//! `frankengit/statistical-evidence/v1` to be registered in `fgit-crypto`'s
//! `DOMAIN_REGISTRY`, which is another crate's frozen surface and is routed to
//! its owner by mail under section 16.1. The canonical bytes do not depend on
//! that, so they are complete; the artifact commitment is what waits.

pub mod authority;
pub mod beta_bernoulli;
pub mod causal_scm;
pub mod composition_guard;
pub mod conformal;
pub mod controller;
pub mod decision_core;
pub mod e_process;
pub mod elimination;
pub mod evidence;
pub mod expected_loss;
pub mod fallback;
pub mod lyapunov;
pub mod off_policy;
pub mod regime;
pub mod tail_budget;

pub use authority::{
    AdmissibleShape, AdvisoryDecision, DecisionRefusal, EffectClass, ForbiddenTarget,
    ProposedTarget,
};
pub use beta_bernoulli::{
    ArmComparison, ArmVerdict, BetaAssumptionFailure, BetaPrior, BetaRefusal, IncrementalPosterior,
    Outcomes, Posterior,
};
pub use causal_scm::{
    BackdoorCertificate, CAUSAL_DIAGNOSIS_SCHEMA, CAUSAL_NODE_COUNT, CAUSAL_PPM_SCALE,
    CausalDiagnosisReport, CausalIdentifiability, CausalIntervention, CausalMode, CausalNode,
    CausalNodeSignals, CausalObservation, CausalOutcome, CausalScmConfig, CausalScmRefusal,
    DEFAULT_CAUSAL_MAX_BEHAVIOR_PPM, DEFAULT_CAUSAL_MIN_BEHAVIOR_PPM, DEFAULT_CAUSAL_MIN_ESS,
    DEFAULT_CAUSAL_MIN_SAMPLES, InterventionEstimate, InterventionStatus, MAX_CAUSAL_LEDGER_BYTES,
    MAX_CAUSAL_OBSERVATIONS, SUBSYSTEM_DAG_EDGES, SubsystemCausalDag, diagnose_causal_latency,
    parse_causal_observations_ndjson,
};
pub use composition_guard::{
    CANONICAL_SIX_TIER_SEPARATION_PROVEN, CompositionGuardRefusal, ControllerTier,
    MIN_TIMESCALE_SEPARATION_FACTOR, PairwiseSeparation, TierScheduleEntry, TimescaleCertificate,
    TimescaleSeparationGuard, canonical_six_tier_schedule,
};
pub use conformal::{
    ConformalAssumptionFailure, ConformalConfig, ConformalRefusal, DEFAULT_MAX_ECE_PPM,
    MondrianConformalConfig, MondrianConformalFailure, MondrianConformalGuard, MondrianStepReceipt,
    SplitConformal,
};
pub use controller::{ControllerConfig, ControllerRefusal, ControllerStep, RetryBackoffController};
pub use decision_core::{
    ALL_COMPILED_MATRICES, COMBINER_BATCHING_MATRIX, CompiledLossMatrix, CounterfactualFlip,
    DecisionDomain, DecisionFallbackReason, DecisionInput, DecisionOutcome, IVM_MAINTENANCE_MATRIX,
    LOSS_MATRIX_SCHEMA_VERSION, MAX_EVIDENCE_TERMS, MAX_LOSS_MATRIX_ACTIONS,
    MAX_LOSS_MATRIX_STATES, MAX_LOSS_VALUE, POLICY_DELIVERY_MATRIX, PPM_SCALE,
    S3_FIFO_ADMISSION_MATRIX, STORAGE_REPAIR_MATRIX, compiled_matrix,
};
pub use e_process::{
    BoundedRatioAssumptionFailure, BoundedRatioEProcess, BoundedRatioEProcessConfig,
    BoundedRatioEProcessRefusal, BoundedRatioStep, EProcess, EProcessAssumptionFailure,
    EProcessConfig, EProcessRefusal, EProcessStep, mix_e_wealth_ppm,
};
pub use elimination::{
    EliminationAssumptionFailure, EliminationRefusal, RoundOutcome, SuccessiveElimination,
};
pub use evidence::{
    AssumptionSet, BindingRefusal, RegimeBinding, SequenceWindow, StatisticalEvidenceBody,
};
pub use fallback::{FallbackTrigger, PolicyGate, PolicySelection};
pub use lyapunov::{
    LyapunovAssumptionFailure, LyapunovConfig, LyapunovGovernor, LyapunovRefusal, ProgressVerdict,
};
pub use off_policy::{
    LoggedSample, OffPolicyConfig, OffPolicyEstimate, OffPolicyEvaluator, OpeAssumptionFailure,
    OpeRefusal,
};
pub use regime::{AssumptionFailure, Cusum, CusumConfig, Scaled, Shift};
pub use tail_budget::{
    DEFAULT_CVAR_ALPHA_PPM, DEFAULT_MAX_CALIBRATION_ERROR_PPM, DEFAULT_MIN_TAIL_SAMPLES,
    DEFAULT_PRIOR_RADIUS_US, DEFAULT_PRIOR_STRENGTH, PosteriorRadiusSpec, TAIL_PPM_SCALE,
    TailBudgetConfig, TailBudgetEvaluation, TailBudgetRefusal, TailBudgetVerdict,
    TailEvidenceIdentity, TailFallbackReason, TailGateMode, TailRiskCard, evaluate_tail_budget,
    exact_cvar_us, sorted_percentile_us, wasserstein_dro_penalty_us,
};
