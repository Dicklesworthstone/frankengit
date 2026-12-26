//! Executable, bounded workflow subset for explicitly trusted foreground tools.
//!
//! The schema compiler owns YAML semantics. This module owns dependency and
//! step ordering, cancellation, output accounting and terminal observations.
//! The node owns verified source selection and disposable job workspaces.
//! This is not a hostile-code sandbox or an authoritative green-check issuer.

use crate::Commitment;
use fgit_schema::workflow::OutputValues;
pub use fgit_schema::workflow::triggers::TriggerSelectionError;
use fgit_schema::workflow::{self, Job, WorkflowGraph};
pub use fgit_schema::workflow::{Job as WorkflowJob, StepContext, StepShell};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
mod process;
#[cfg(target_os = "linux")]
pub use process::{
    TrustedCommandObservation, TrustedCommandOutcome, TrustedStepOutputFile, run_trusted_command,
    run_trusted_step, run_trusted_step_with_context, run_trusted_step_with_output_values,
};
mod output_values;
pub use output_values::{
    StepExecution, StepOutputCapture, StepOutputObservation, StepProcessUsage,
};
pub(crate) mod conditions;

pub const TRUSTED_RUNNER_LABEL: &str = "fgit-trusted-local";
pub const PROFILE: &str = "trusted-local-foreground-v1";
pub const MAX_JOBS: usize = 128;
pub const MAX_STEPS: usize = 512;
pub const MAX_REPORT_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
/// Cumulative time reserved for persisting already captured logs after job close.
/// This drain allowance never restarts execution or grants another job a scope.
pub const LOG_FINALIZATION_TIMEOUT: Duration = Duration::from_secs(30);

/// Native execution arguments shared by process launch and receipt validation.
/// No workflow value can become an interpreter path or argument template.
pub(crate) const fn shell_command(
    shell: Option<StepShell>,
) -> (&'static str, &'static [&'static str]) {
    match shell {
        None => ("/bin/sh", &["-eu", "-c"]),
        Some(StepShell::Sh) => ("/bin/sh", &["-e", "-c"]),
        Some(StepShell::Bash) => (
            "/bin/bash",
            &["--noprofile", "--norc", "-e", "-o", "pipefail", "-c"],
        ),
    }
}

/// Finite limits; output bounds describe retained bytes, not an OS disk quota.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkflowLimits {
    pub step_timeout: Duration,
    pub run_timeout: Duration,
    pub stream_bytes: usize,
    pub total_output_bytes: usize,
}
impl Default for WorkflowLimits {
    fn default() -> Self {
        Self {
            step_timeout: Duration::from_secs(60),
            run_timeout: Duration::from_secs(600),
            stream_bytes: 256 * 1024,
            total_output_bytes: MAX_REPORT_OUTPUT_BYTES,
        }
    }
}
impl WorkflowLimits {
    pub fn validate(self) -> Result<(), WorkflowError> {
        if self.step_timeout.is_zero()
            || self.run_timeout.is_zero()
            || self.step_timeout > self.run_timeout
            || self.run_timeout > Duration::from_secs(3600)
            || self.stream_bytes == 0
            || self.stream_bytes > 2 * 1024 * 1024
            || self.total_output_bytes < 2
            || self.total_output_bytes > MAX_REPORT_OUTPUT_BYTES
        {
            return Err(WorkflowError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WorkflowError {
    Schema(workflow::WorkflowRefusal),
    InvalidLimits,
    InvalidScript,
    UnsupportedStepContext,
    UnsupportedStepShell,
    UnsupportedOutputValues,
    UnboundDispatchInputs,
    UnsupportedRunner(String),
    ExecutionLimit,
}
impl std::fmt::Display for WorkflowError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Schema(error) => error.fmt(f),
            _ => write!(f, "workflow refused: {self:?}"),
        }
    }
}
impl std::error::Error for WorkflowError {}

/// A validated definition whose manual parameters have not been selected.
/// Definitions support event selection but cannot execute. Binding produces
/// the only executable plan type.
#[derive(Clone, Debug)]
pub struct WorkflowDefinition {
    graph: WorkflowGraph,
    source: Commitment,
}

impl WorkflowDefinition {
    pub fn compile(source: &str) -> Result<Self, WorkflowError> {
        let graph = workflow::compile(source, &workflow::Limits::default())
            .map_err(WorkflowError::Schema)?;
        preflight_graph(&graph)?;
        Ok(Self {
            graph,
            source: Commitment::of_bytes(source.as_bytes()),
        })
    }

    #[must_use]
    pub const fn graph(&self) -> &WorkflowGraph {
        &self.graph
    }

    pub fn bind_dispatch_inputs(
        self,
        supplied: &[(String, String)],
    ) -> Result<WorkflowPlan, WorkflowError> {
        let graph = self
            .graph
            .bind_dispatch_inputs(supplied)
            .map_err(WorkflowError::Schema)?;
        if graph.has_unbound_dispatch_inputs() {
            return Err(WorkflowError::UnboundDispatchInputs);
        }
        preflight_graph(&graph)?;
        let graph_id = Commitment::of_bytes(graph.canonical_bytes().as_bytes());
        Ok(WorkflowPlan {
            graph,
            source: self.source,
            graph_id,
        })
    }
}

fn preflight_graph(graph: &WorkflowGraph) -> Result<(), WorkflowError> {
    if graph.jobs.is_empty()
        || graph.jobs.len() > MAX_JOBS
        || graph.jobs.iter().map(|job| job.steps.len()).sum::<usize>() > MAX_STEPS
    {
        return Err(WorkflowError::ExecutionLimit);
    }
    // Preflight the ENTIRE graph before the first workspace or process.
    for job in &graph.jobs {
        if job.runs_on != TRUSTED_RUNNER_LABEL {
            return Err(WorkflowError::UnsupportedRunner(job.runs_on.clone()));
        }
        if job.steps.is_empty() {
            return Err(WorkflowError::ExecutionLimit);
        }
        for step in &job.steps {
            if step.run.trim().is_empty() || step.run.contains('\0') || step.run.contains("${{") {
                return Err(WorkflowError::InvalidScript);
            }
        }
    }
    Ok(())
}

/// Immutable compiler output: callers cannot mutate a validated DAG in place.
#[derive(Clone, Debug)]
pub struct WorkflowPlan {
    graph: WorkflowGraph,
    source: Commitment,
    graph_id: Commitment,
}
impl WorkflowPlan {
    pub fn compile(source: &str) -> Result<Self, WorkflowError> {
        Self::compile_with_dispatch_inputs(source, &[])
    }

    /// Resolve manual values before admission. The source binds the exact YAML;
    /// graph identity additionally includes every resolved typed parameter.
    pub fn compile_with_dispatch_inputs(
        source: &str,
        supplied: &[(String, String)],
    ) -> Result<Self, WorkflowError> {
        WorkflowDefinition::compile(source)?.bind_dispatch_inputs(supplied)
    }
    #[must_use]
    pub const fn source_commitment(&self) -> Commitment {
        self.source
    }
    #[must_use]
    pub const fn graph_commitment(&self) -> Commitment {
        self.graph_id
    }
    #[must_use]
    pub const fn graph(&self) -> &WorkflowGraph {
        &self.graph
    }

    /// Serial topological execution is intentional: independent jobs continue
    /// after a failure, but never share a mutable working copy. Every started
    /// job is closed before its dependent can become eligible. No retry is
    /// implicit, especially after cancellation or uncertain containment.
    ///
    /// `live` is the caller's stop signal only. The run limit is charged here,
    /// from [`WorkflowExecutor::run_time_spent`] on, so that a run that used up
    /// its time is reported as timed out and not as cancelled.
    pub fn execute<E: WorkflowExecutor>(
        &self,
        limits: WorkflowLimits,
        executor: &mut E,
        live: &dyn Fn() -> bool,
    ) -> Result<WorkflowReport, WorkflowError> {
        let (started, spent) = (Instant::now(), executor.run_time_spent());
        self.execute_with_elapsed(limits, executor, live, &|| spent + started.elapsed())
    }

    // One production-owned monotonic clock covers all jobs. The private seam
    // lets boundary tests advance time without sleeping through minute caps.
    fn execute_with_elapsed<E: WorkflowExecutor>(
        &self,
        limits: WorkflowLimits,
        executor: &mut E,
        live: &dyn Fn() -> bool,
        elapsed: &dyn Fn() -> Duration,
    ) -> Result<WorkflowReport, WorkflowError> {
        limits.validate()?;
        let output_values = self.graph.has_output_values();
        if output_values && !executor.supports_output_values() {
            return Err(WorkflowError::UnsupportedOutputValues);
        }
        if self.graph.has_explicit_shells() && !executor.supports_step_shell() {
            return Err(WorkflowError::UnsupportedStepShell);
        }
        if self
            .graph
            .jobs
            .iter()
            .any(|job| job.steps.iter().any(|step| !step.context.is_default()))
            && !executor.supports_step_context()
        {
            return Err(WorkflowError::UnsupportedStepContext);
        }
        let deadlines = self.graph.has_deadlines();
        let predicates = self.graph.has_conditional_predicates();
        let caller_cancelled = Cell::new(false);
        let caller_live = || {
            let allowed = live();
            if (deadlines || output_values || predicates) && !allowed {
                caller_cancelled.set(true);
            }
            allowed && !caller_cancelled.get()
        };
        let run_live = || caller_live() && elapsed() < limits.run_timeout;
        let stopped = || {
            if caller_live() && elapsed() >= limits.run_timeout {
                JobOutcome::TimedOut
            } else {
                JobOutcome::Cancelled
            }
        };
        let mut report = WorkflowReport {
            source: self.source,
            graph: self.graph_id,
            limits,
            jobs: Vec::new(),
        };
        let mut completed = BTreeMap::new();
        let mut exported = BTreeMap::<String, OutputValues>::new();
        let mut remaining = limits.total_output_bytes;
        let mut log_finalization_left = LOG_FINALIZATION_TIMEOUT;
        let mut containment_lost = false;
        let mut cancelled = false;
        // Native execution is serial, so no sibling is live when a group
        // fails. Suppressed variants are skipped without starting a workspace
        // or borrowing global cancellation authority from the workflow text.
        let mut stopped_matrices = BTreeSet::new();
        for (index, job) in self.graph.jobs.iter().enumerate() {
            let mut result = JobReport {
                id: job.id.clone(),
                outcome: JobOutcome::Succeeded,
                steps: Vec::new(),
                failure: None,
                output_values: output_values.then(OutputValues::default),
            };
            let run_job = if containment_lost || cancelled || !run_live() {
                result.outcome = if containment_lost || cancelled {
                    JobOutcome::Cancelled
                } else {
                    stopped()
                };
                false
            } else if job
                .matrix
                .as_ref()
                .is_some_and(|binding| stopped_matrices.contains(binding.source_job()))
            {
                result.outcome = JobOutcome::Skipped;
                false
            } else {
                match conditions::job_condition(&job.condition, &job.needs, &completed, &exported) {
                    Ok(true) => true,
                    Ok(false) => {
                        result.outcome = JobOutcome::Skipped;
                        false
                    }
                    Err(failure) => {
                        result.outcome = JobOutcome::Refused;
                        result.failure = Some(failure);
                        false
                    }
                }
            };
            if run_job {
                // Workspace/custody startup consumes the same absolute job
                // budget as its steps and output capture. It never resets.
                let job_started = elapsed();
                let job_timeout = job
                    .timeout_minutes
                    .map(|cap| Duration::from_secs(cap.seconds()));
                let job_remaining = || {
                    job_timeout.map(|cap| cap.saturating_sub(elapsed().saturating_sub(job_started)))
                };
                let job_live = || run_live() && job_remaining().is_none_or(|left| !left.is_zero());
                let job_stopped = || {
                    if caller_live()
                        && (elapsed() >= limits.run_timeout
                            || job_remaining().is_some_and(|left| left.is_zero()))
                    {
                        JobOutcome::TimedOut
                    } else {
                        JobOutcome::Cancelled
                    }
                };
                match executor.begin_job(index, job, &job_live) {
                    Err(failure) => {
                        containment_lost |= failure.retain_workspace;
                        result.outcome =
                            if !failure.retain_workspace && job_timeout.is_some() && !job_live() {
                                job_stopped()
                            } else {
                                JobOutcome::Refused
                            };
                        result.failure =
                            Some(WorkerFailure::new(failure.detail, failure.retain_workspace));
                    }
                    Ok(()) => {
                        let mut ordinary_failed = false;
                        let mut step_states = conditions::StepStates::default();
                        for (step_index, step) in job.steps.iter().enumerate() {
                            if !job_live() {
                                result.outcome = job_stopped();
                                break;
                            }
                            match conditions::step_condition(
                                &step.condition,
                                ordinary_failed,
                                job.matrix.as_ref(),
                                &completed,
                                &exported,
                                &step_states,
                                &result,
                            ) {
                                Ok(true) => {}
                                Ok(false) => {
                                    step_states.skipped(step.id.as_deref());
                                    continue;
                                }
                                Err(failure) => {
                                    result.outcome = JobOutcome::Refused;
                                    result.failure = Some(failure);
                                    break;
                                }
                            }
                            if remaining < 2 {
                                result.outcome = JobOutcome::OutputLimit;
                                break;
                            }
                            let step_started = elapsed();
                            let timeout = limits
                                .step_timeout
                                .min(limits.run_timeout.saturating_sub(step_started))
                                .min(job_remaining().unwrap_or(limits.run_timeout))
                                .min(step.timeout_minutes.map_or(limits.step_timeout, |cap| {
                                    Duration::from_secs(cap.seconds())
                                }));
                            if timeout.is_zero() {
                                result.outcome = job_stopped();
                                break;
                            }
                            // Reserve capture and both streams from the same
                            // finite run allowance. Failed jobs cannot replenish it.
                            let capture = step.id.as_deref().map(|step_id| StepOutputCapture {
                                step_id,
                                max_bytes: (remaining / 3)
                                    .min(fgit_schema::workflow::outputs::MAX_OUTPUT_BYTES),
                            });
                            let capture_bytes = capture.map_or(0, |capture| capture.max_bytes);
                            let budget = StepLimits {
                                timeout,
                                stream_bytes: limits
                                    .stream_bytes
                                    .min((remaining - capture_bytes) / 2),
                            };
                            let capped = job_timeout.is_some() || step.timeout_minutes.is_some();
                            let step_expired = || elapsed().saturating_sub(step_started) >= timeout;
                            let deadline_observed = Cell::new(false);
                            let step_live = || {
                                let allowed = job_live() && (!capped || !step_expired());
                                if !allowed && step_expired() && caller_live() {
                                    deadline_observed.set(true);
                                }
                                allowed
                            };
                            let context = if step.context.needs_environment().is_empty() {
                                Ok(step.context.clone())
                            } else {
                                step.context.resolve_outputs(|reference| {
                                    exported
                                        .get(reference.job_id())?
                                        .get(reference.output_name())
                                })
                            }
                            .and_then(|context| {
                                output_values::resolve_step_environment(context, &result)
                            });
                            let observed = context.map_err(|error| WorkerFailure::new(
                                if error == workflow::ContextRefusal::MissingStepOutput {
                                    "required earlier step output has no successful observed producer value"
                                } else {
                                    "required dependency output is missing or exceeds the step environment bounds"
                                }, false,
                            )).and_then(|context| {
                                if output_values {
                                    executor.execute_step_with_output_values(
                                        step_index, &step.run, &context, budget, capture, &step_live,
                                    )
                                } else {
                                    executor.execute_step_with_context(
                                        step_index, &step.run, &context, budget, &step_live,
                                    ).map(|observation| StepExecution {
                                        observation,
                                        outputs: None,
                                        process_usage: StepProcessUsage::default(),
                                    })
                                }
                            });
                            match observed {
                                Err(failure) => {
                                    // A malformed capture may have consumed its
                                    // entire reservation before refusing. No next
                                    // job can reclaim those unobserved bytes.
                                    remaining -= capture_bytes;
                                    containment_lost |= failure.retain_workspace;
                                    result.outcome =
                                        if !failure.retain_workspace && capped && !step_live() {
                                            if caller_live() && step_expired() {
                                                JobOutcome::TimedOut
                                            } else {
                                                job_stopped()
                                            }
                                        } else {
                                            JobOutcome::Refused
                                        };
                                    result.failure = Some(WorkerFailure::new(
                                        failure.detail,
                                        failure.retain_workspace,
                                    ));
                                    break;
                                }
                                Ok(StepExecution {
                                    observation: mut observed,
                                    mut outputs,
                                    process_usage: _,
                                }) => {
                                    // Normalize safety outcomes BEFORE clamping output.
                                    // A second metadata defect must never conceal loss of
                                    // containment or turn cancellation into an output error.
                                    let invalid_success = observed.outcome
                                        == StepOutcome::Succeeded
                                        && (observed.exit_code != Some(0)
                                            || observed.retain_workspace);
                                    let explicit_failure =
                                        observed.outcome == StepOutcome::ContainmentFailure;
                                    if observed.retain_workspace
                                        || explicit_failure
                                        || invalid_success
                                    {
                                        observed.retain_workspace = true;
                                        containment_lost = true;
                                    }
                                    let invalid_values =
                                        output_values::normalize_capture(capture, &mut outputs);
                                    let output_exceeded = invalid_values
                                        || observed.stdout.len() > budget.stream_bytes
                                        || observed.stderr.len() > budget.stream_bytes;
                                    if output_exceeded {
                                        observed.stdout.truncate(budget.stream_bytes);
                                        observed.stderr.truncate(budget.stream_bytes);
                                        observed.output_complete = false;
                                    }
                                    if explicit_failure || invalid_success {
                                        observed.outcome = StepOutcome::ContainmentFailure;
                                    } else if step_expired()
                                        && caller_live()
                                        && if observed.outcome == StepOutcome::Cancelled {
                                            deadline_observed.get()
                                        } else {
                                            capped
                                        }
                                    {
                                        // Executors see one liveness predicate. A
                                        // deadline is not caller cancellation, and
                                        // cannot cancel independent later jobs.
                                        // A previously observed caller stop stays
                                        // latched even if the callback rebounds.
                                        observed.outcome = StepOutcome::TimedOut;
                                    } else if observed.outcome == StepOutcome::Cancelled {
                                        cancelled = true;
                                    } else if (output_exceeded
                                        && observed.outcome != StepOutcome::TimedOut)
                                        || (!observed.output_complete
                                            && observed.outcome == StepOutcome::Succeeded)
                                    {
                                        observed.outcome = StepOutcome::OutputLimit;
                                    }
                                    remaining -= observed.stdout.len() + observed.stderr.len();
                                    remaining -=
                                        outputs.as_ref().map_or(0, |output| output.captured_bytes);
                                    if (observed.outcome != StepOutcome::Succeeded
                                        || !observed.output_complete
                                        || observed.retain_workspace)
                                        && let Some(output) = &mut outputs
                                    {
                                        output.values = OutputValues::default();
                                    }
                                    let outcome = observed.outcome;
                                    let mut step_report = StepReport {
                                        index: step_index,
                                        id: step.id.clone(),
                                        outputs,
                                        name: step.name.clone(),
                                        script: Commitment::of_bytes(step.run.as_bytes()),
                                        shell: step.context.shell(),
                                        continue_on_error: step.continue_on_error,
                                        outcome_tolerated: false,
                                        observation: observed,
                                    };
                                    let tolerated =
                                        !containment_lost && step_report.can_tolerate_failure();
                                    step_report.outcome_tolerated = tolerated;
                                    step_states.observed(step.id.as_deref(), outcome, tolerated);
                                    result.steps.push(step_report);
                                    if tolerated {
                                        // Preserve the actual failed observation. Only this
                                        // step's ordinary exit is optional; a previous
                                        // required failure and all shared budgets survive.
                                        continue;
                                    }
                                    if outcome != StepOutcome::Succeeded {
                                        result.outcome = match outcome {
                                            StepOutcome::Cancelled => JobOutcome::Cancelled,
                                            StepOutcome::TimedOut => JobOutcome::TimedOut,
                                            StepOutcome::OutputLimit => JobOutcome::OutputLimit,
                                            _ => JobOutcome::Failed,
                                        };
                                        if outcome == StepOutcome::Failed && !containment_lost {
                                            // Ordinary command failure is inspectable state, not
                                            // cancellation or lost containment. Later failure()/always()
                                            // diagnostics may run in the SAME job workspace.
                                            ordinary_failed = true;
                                            continue;
                                        }
                                        break;
                                    }
                                }
                            }
                        }
                        // Do not let a cancelled request turn its final success
                        // into a green result, but still run non-cancellable close.
                        if result.outcome == JobOutcome::Succeeded && !job_live() {
                            result.outcome = job_stopped();
                        }
                        if output_values && result.outcome == JobOutcome::Succeeded {
                            match output_values::export_job(job, &result) {
                                Ok(values) if values.decoded_bytes() <= remaining => {
                                    remaining -= values.decoded_bytes();
                                    result.output_values = Some(values);
                                }
                                Ok(_) => result.outcome = JobOutcome::OutputLimit,
                                Err(failure) => {
                                    result.outcome = JobOutcome::Refused;
                                    result.failure = Some(failure);
                                }
                            }
                        }
                        // Persist required outputs before the quiescent working
                        // copy closes and before durable terminal observation.
                        // Legacy adapters take no extra cancellation checkpoints.
                        if executor.has_job_outputs(job)
                            && !containment_lost
                            && matches!(result.outcome, JobOutcome::Succeeded | JobOutcome::Failed)
                        {
                            // Latch this observation even if a caller-supplied
                            // liveness predicate later returns true again.
                            if !job_live() {
                                result.outcome = job_stopped();
                            } else if let Err(failure) = executor.capture_job_outputs_for_outcome(
                                job,
                                result.outcome,
                                &job_live,
                            ) {
                                containment_lost |= failure.retain_workspace;
                                result.outcome = if !failure.retain_workspace && !job_live() {
                                    job_stopped()
                                } else {
                                    JobOutcome::Refused
                                };
                                let detail = result.failure.take().map_or_else(
                                    || failure.detail.clone(),
                                    |original| {
                                        format!("{}; outputs: {}", original.detail, failure.detail)
                                    },
                                );
                                result.failure =
                                    Some(WorkerFailure::new(detail, failure.retain_workspace));
                            }
                        }
                        let retain = containment_lost;
                        if let Err(failure) = executor.finish_job(retain) {
                            containment_lost = true;
                            result.outcome = JobOutcome::Refused;
                            if let Some(original) = result.failure.take() {
                                result.failure = Some(WorkerFailure::new(
                                    format!("{}; cleanup: {}", original.detail, failure.detail),
                                    true,
                                ));
                            } else {
                                result.failure = Some(WorkerFailure::new(failure.detail, true));
                            }
                        }
                        // Cleanup can consume the remaining deadline or observe
                        // cancellation too. Never publish success before it ends.
                        if (result.outcome == JobOutcome::Succeeded
                            || (job_timeout.is_some() && result.outcome == JobOutcome::Failed))
                            && !job_live()
                        {
                            result.outcome = job_stopped();
                        }
                        // Persist owned, normalized observations after workspace
                        // close and before the durable terminal notification. A
                        // cancelled/expired execution still owns this finite drain
                        // obligation; it may not launch or inspect live processes.
                        // All jobs share one allowance, so retries/jobs cannot
                        // replenish finalization time. Disabled adapters preserve
                        // their historical liveness checkpoint order exactly.
                        if executor.has_job_logs() && !result.steps.is_empty() {
                            let began = elapsed();
                            let allowance = log_finalization_left;
                            let finalize_live = || elapsed().saturating_sub(began) < allowance;
                            let captured = if allowance.is_zero() {
                                Err(WorkerFailure::new(
                                    "workflow log finalization deadline exhausted",
                                    false,
                                ))
                            } else {
                                executor.capture_job_logs(&result, &finalize_live)
                            };
                            let spent = elapsed().saturating_sub(began);
                            log_finalization_left = allowance.saturating_sub(spent);
                            let captured = captured.and_then(|()| {
                                if spent >= allowance {
                                    Err(WorkerFailure::new(
                                        "workflow log finalization deadline exhausted",
                                        false,
                                    ))
                                } else {
                                    Ok(())
                                }
                            });
                            if let Err(failure) = captured {
                                containment_lost |= failure.retain_workspace;
                                // The steps keep their own retention evidence. This
                                // failure must not claim that a job whose processes
                                // were all seen to end is unresolved.
                                let retain =
                                    failure.retain_workspace || result.containment_unresolved();
                                if result.outcome == JobOutcome::Succeeded {
                                    result.outcome = JobOutcome::Refused;
                                }
                                let detail = result.failure.take().map_or_else(
                                    || format!("logs: {}", failure.detail),
                                    |original| {
                                        format!("{}; logs: {}", original.detail, failure.detail)
                                    },
                                );
                                result.failure = Some(WorkerFailure::new(detail, retain));
                            }
                            // Log custody is never proof of successful execution.
                            // A stop observed while draining cannot become green.
                            if (result.outcome == JobOutcome::Succeeded
                                || (job_timeout.is_some() && result.outcome == JobOutcome::Failed))
                                && !job_live()
                            {
                                result.outcome = job_stopped();
                            }
                        }
                    }
                }
            }
            if matches!(
                result.outcome,
                JobOutcome::Failed
                    | JobOutcome::TimedOut
                    | JobOutcome::OutputLimit
                    | JobOutcome::Refused
            ) && let Some(binding) = job.matrix.as_ref().filter(|binding| binding.fail_fast())
            {
                // Record only the final result, after diagnostics, artifact/log
                // custody and workspace close. Nothing erases the failed job;
                // ordinary needs joins still see it beside the skipped siblings.
                stopped_matrices.insert(binding.source_job());
            }
            cancelled |= result.outcome == JobOutcome::Cancelled;
            if let Some(values) = &mut result.output_values {
                if result.outcome == JobOutcome::Succeeded {
                    exported.insert(job.id.clone(), values.clone());
                } else {
                    *values = OutputValues::default();
                }
            }
            completed.insert(job.id.as_str(), result.outcome);
            conditions::extend_matrix_results(&self.graph.jobs, &mut completed);
            executor.observe_job(&result);
            report.jobs.push(result);
        }
        Ok(report)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct StepLimits {
    pub timeout: Duration,
    pub stream_bytes: usize,
}

/// A started job's working copy must be closed or explicitly retained. A
/// failed begin owns its own cleanup. Finish must not consult cancellation.
///
/// A returned step observation states that every process of the step's group was
/// seen to end, whatever its outcome is and whether or not its workspace is
/// kept. An executor that could not see the end returns a [`WorkerFailure`]
/// with `retain_workspace` instead. Only that error leaves the job unresolved
/// ([`JobReport::containment_unresolved`]).
pub trait WorkflowExecutor {
    /// Time that counts towards the run limit but passed before the first job,
    /// such as reading the source. It is asked for once, at the start.
    fn run_time_spent(&self) -> Duration {
        Duration::ZERO
    }
    fn begin_job(
        &mut self,
        index: usize,
        job: &Job,
        live: &dyn Fn() -> bool,
    ) -> Result<(), WorkerFailure>;
    fn execute_step(
        &mut self,
        index: usize,
        script: &str,
        limits: StepLimits,
        live: &dyn Fn() -> bool,
    ) -> Result<StepObservation, WorkerFailure>;
    /// Whether this adapter implements the complete validated process context.
    fn supports_step_context(&self) -> bool {
        false
    }

    /// Whether this adapter honors both closed explicit shell profiles. This
    /// separate opt-in prevents older environment-aware adapters losing shell
    /// selection while still claiming to support the original step context.
    fn supports_step_shell(&self) -> bool {
        false
    }

    /// Opt in only when named steps receive bounded, owned output-file capture.
    fn supports_output_values(&self) -> bool {
        false
    }

    /// Output-aware execution receives an already resolved literal context.
    /// Older adapters refuse named capture instead of silently dropping data.
    fn execute_step_with_output_values(
        &mut self,
        index: usize,
        script: &str,
        context: &StepContext,
        limits: StepLimits,
        capture: Option<StepOutputCapture<'_>>,
        live: &dyn Fn() -> bool,
    ) -> Result<StepExecution, WorkerFailure> {
        if capture.is_some() {
            return Err(WorkerFailure::new(
                "executor does not support step output capture",
                false,
            ));
        }
        self.execute_step_with_context(index, script, context, limits, live)
            .map(|observation| StepExecution {
                observation,
                outputs: None,
                process_usage: StepProcessUsage::default(),
            })
    }

    /// Default adapters refuse new inputs rather than ignoring them.
    fn execute_step_with_context(
        &mut self,
        index: usize,
        script: &str,
        context: &StepContext,
        limits: StepLimits,
        live: &dyn Fn() -> bool,
    ) -> Result<StepObservation, WorkerFailure> {
        if !context.is_default() {
            return Err(WorkerFailure::new(
                "executor does not support explicit step context",
                false,
            ));
        }
        self.execute_step(index, script, limits, live)
    }
    /// Whether this job has an explicit output custody contract. Defaults keep
    /// existing adapters and their cancellation checkpoint order unchanged.
    fn has_job_outputs(&self, _job: &Job) -> bool {
        false
    }

    /// Persist explicitly selected outputs after the process scope is quiescent
    /// and before its working copy closes. Called only when has_job_outputs is
    /// true, the request is live, containment is proved, and the job reached an
    /// ordinary success or failure. Refusal prevents a successful observation;
    /// finish_job still owns unconditional, non-cancellable cleanup.
    fn capture_job_outputs(
        &mut self,
        _job: &Job,
        _live: &dyn Fn() -> bool,
    ) -> Result<(), WorkerFailure> {
        Err(WorkerFailure::new(
            "executor does not implement output custody",
            false,
        ))
    }

    /// Outcome-aware wrapper over [`Self::capture_job_outputs`] so executors
    /// recording output custody receipts bind the observed [`JobOutcome`]
    /// rather than assuming success. Defaults to [`Self::capture_job_outputs`].
    fn capture_job_outputs_for_outcome(
        &mut self,
        job: &Job,
        _outcome: JobOutcome,
        live: &dyn Fn() -> bool,
    ) -> Result<(), WorkerFailure> {
        self.capture_job_outputs(job, live)
    }

    fn finish_job(&mut self, retain: bool) -> Result<(), WorkerFailure>;

    /// Whether this adapter has an explicit custody obligation for captured logs.
    /// Disabled adapters acquire no new work or cancellation checkpoints.
    fn has_job_logs(&self) -> bool {
        false
    }

    /// Persist only the report's bounded, normalized, already captured bytes.
    /// Called after unconditional job close, including for failed, cancelled,
    /// timed-out or output-limited observations, before observe_job can persist a
    /// terminal result. `live` is the remaining cumulative log-finalization
    /// allowance, not permission to resume execution. The adapter must settle
    /// any newly acquired file/upload obligations even if persistence fails.
    /// Failure prevents a successful job result and preserves existing stop or
    /// containment outcomes. Stored provenance cannot authorize a green check.
    fn capture_job_logs(
        &mut self,
        _report: &JobReport,
        _live: &dyn Fn() -> bool,
    ) -> Result<(), WorkerFailure> {
        Err(WorkerFailure::new(
            "executor does not implement log custody",
            false,
        ))
    }

    /// Receives one normalized terminal observation after cleanup, or after a
    /// job is skipped/refused before starting. Called in graph order before
    /// the next job. A coordinator may use it to advance its derived scheduler;
    /// it is NOT acknowledgement of canonical check or outbox publication.
    /// Implementations must not launch work from this notification.
    fn observe_job(&mut self, _report: &JobReport) {}
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkerFailure {
    pub detail: String,
    pub retain_workspace: bool,
}
impl WorkerFailure {
    pub fn new(detail: impl Into<String>, retain_workspace: bool) -> Self {
        let mut detail = detail.into();
        if detail.len() > 4096 {
            let mut end = 4096;
            while !detail.is_char_boundary(end) {
                end -= 1;
            }
            detail.truncate(end);
        }
        Self {
            detail,
            retain_workspace,
        }
    }
}
impl std::fmt::Display for WorkerFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.detail)
    }
}
impl std::error::Error for WorkerFailure {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StepOutcome {
    Succeeded,
    Failed,
    Cancelled,
    TimedOut,
    OutputLimit,
    ContainmentFailure,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JobOutcome {
    Succeeded,
    Failed,
    Skipped,
    Cancelled,
    TimedOut,
    OutputLimit,
    Refused,
}
impl StepOutcome {
    #[must_use]
    pub const fn token(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::TimedOut => "timed_out",
            Self::OutputLimit => "output_limit",
            Self::ContainmentFailure => "containment_failure",
        }
    }
}
impl JobOutcome {
    #[must_use]
    pub const fn token(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Skipped => "skipped",
            Self::Cancelled => "cancelled",
            Self::TimedOut => "timed_out",
            Self::OutputLimit => "output_limit",
            Self::Refused => "refused",
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StepObservation {
    pub outcome: StepOutcome,
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub elapsed_millis: u64,
    pub output_complete: bool,
    pub retain_workspace: bool,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StepReport {
    pub index: usize,
    /// Explicit source identifier; never synthesized from display names.
    pub id: Option<String>,
    pub outputs: Option<StepOutputObservation>,
    pub name: Option<String>,
    pub script: Commitment,
    /// Exact selected native shell; `None` retains the legacy sh -eu profile.
    pub shell: Option<StepShell>,
    /// Explicit source policy for this step, bound into the workflow graph.
    pub continue_on_error: bool,
    /// Whether this ordinary nonzero exit was tolerated by that policy.
    /// The raw observation and its exit code remain unchanged.
    pub outcome_tolerated: bool,
    pub observation: StepObservation,
}
impl StepReport {
    /// Whether the exact execution evidence permits tolerating this failure.
    /// Cancellation, resource exhaustion, incomplete output and containment
    /// loss can never acquire success through a workflow declaration.
    #[must_use]
    pub fn can_tolerate_failure(&self) -> bool {
        self.continue_on_error
            && self.observation.outcome == StepOutcome::Failed
            && self.observation.exit_code.is_some_and(|code| code != 0)
            && self.observation.output_complete
            && !self.observation.retain_workspace
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JobReport {
    pub id: String,
    pub outcome: JobOutcome,
    pub steps: Vec<StepReport>,
    pub failure: Option<WorkerFailure>,
    /// Some(empty) records the output-aware grammar even for skipped jobs.
    pub output_values: Option<OutputValues>,
}
impl JobReport {
    /// Whether the executor could not show that the job came to an end: a
    /// process of its group may still run, or its close failed. Such a job must
    /// not be settled without an operator.
    #[must_use]
    pub fn containment_unresolved(&self) -> bool {
        self.failure
            .as_ref()
            .is_some_and(|failure| failure.retain_workspace)
    }
    /// Whether the job's workspace is kept instead of being closed. That holds
    /// for every unresolved job, and also for one that was ended by force or
    /// left processes behind, although all of them were seen to end. An absent
    /// retention flag cannot override an explicit containment-failure outcome.
    #[must_use]
    pub fn requires_containment(&self) -> bool {
        self.containment_unresolved()
            || self.steps.iter().any(|step| {
                step.observation.retain_workspace
                    || step.observation.outcome == StepOutcome::ContainmentFailure
            })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkflowReport {
    pub source: Commitment,
    pub graph: Commitment,
    pub limits: WorkflowLimits,
    pub jobs: Vec<JobReport>,
}
impl WorkflowReport {
    #[must_use]
    pub fn has_output_values(&self) -> bool {
        self.jobs.iter().any(|job| {
            job.output_values.is_some()
                || job
                    .steps
                    .iter()
                    .any(|step| step.id.is_some() || step.outputs.is_some())
        })
    }
    /// Whether observed steps require explicit optional-failure evidence.
    #[must_use]
    pub fn has_continue_on_error(&self) -> bool {
        self.jobs
            .iter()
            .any(|job| job.steps.iter().any(|step| step.continue_on_error))
    }

    /// Whether observed steps require the per-step shell report grammar.
    #[must_use]
    pub fn has_step_shells(&self) -> bool {
        self.jobs
            .iter()
            .any(|job| job.steps.iter().any(|step| step.shell.is_some()))
    }

    #[must_use]
    pub fn succeeded(&self) -> bool {
        !self.jobs.is_empty()
            && self
                .jobs
                .iter()
                .all(|job| job.outcome == JobOutcome::Succeeded)
    }
    /// Deterministic JSON for a local observation artifact, NOT a canonical
    /// forge event or an independently authorized required-check result.
    #[must_use]
    pub fn to_json(&self) -> String {
        let output_values = self.has_output_values();
        let optional_failures = self.has_continue_on_error() || output_values;
        let per_step_shells = self.has_step_shells() || optional_failures;
        let jobs = self.jobs.iter().map(|job| {
            let steps = job.steps.iter().map(|step| {
                let o = &step.observation;
                let shell = if per_step_shells { shell_fields(step.shell) } else { String::new() };
                let tolerance = if optional_failures {
                    format!(",\"continue_on_error\":{},\"outcome_tolerated\":{}", step.continue_on_error, step.outcome_tolerated)
                } else { String::new() };
                let values = if output_values { output_values::step_fields(step) } else { String::new() };
                format!("{{\"index\":{},\"name\":{},\"script\":\"{}\"{shell}{tolerance},\"outcome\":\"{}\",\"exit_code\":{},\"stdout_hex\":\"{}\",\"stderr_hex\":\"{}\",\"elapsed_millis\":{},\"output_complete\":{},\"workspace_retained\":{}{values}}}",
                    step.index, step.name.as_ref().map_or_else(|| "null".to_owned(), |name| quote(name)),
                    step.script, o.outcome.token(), o.exit_code.map_or_else(|| "null".to_owned(), |code| code.to_string()),
                    hex(&o.stdout), hex(&o.stderr), o.elapsed_millis, o.output_complete, o.retain_workspace)
            }).collect::<Vec<_>>().join(",");
            let failure = job.failure.as_ref().map_or_else(|| "null".to_owned(), |failure|
                format!("{{\"detail\":{},\"workspace_retained\":{}}}", quote(&failure.detail), failure.retain_workspace));
            let values = if output_values { format!(",\"output_values\":{}", job.output_values.as_ref().map_or_else(|| "null".into(), output_values::values_json)) } else { String::new() };
            format!("{{\"id\":{},\"outcome\":\"{}\",\"steps\":[{steps}],\"failure\":{failure}{values}}}", quote(&job.id), job.outcome.token())
        }).collect::<Vec<_>>().join(",");
        let (version, shell) = if output_values {
            (4, ",\"shell\":null,\"shell_flags\":null".to_owned())
        } else if optional_failures {
            (3, ",\"shell\":null,\"shell_flags\":null".to_owned())
        } else if per_step_shells {
            (2, ",\"shell\":null,\"shell_flags\":null".to_owned())
        } else {
            (1, shell_fields(None))
        };
        format!(
            "{{\"schema_version\":{version},\"profile\":\"{PROFILE}\",\"authoritative_check\":false,\"workflow_source\":\"{}\",\"workflow_graph\":\"{}\"{shell},\"environment\":{{\"PATH\":\"/usr/bin:/bin\",\"LANG\":\"C\"}},\"step_timeout_millis\":{},\"run_timeout_millis\":{},\"stream_bytes\":{},\"total_output_bytes\":{},\"succeeded\":{},\"jobs\":[{jobs}]}}",
            self.source,
            self.graph,
            self.limits.step_timeout.as_millis(),
            self.limits.run_timeout.as_millis(),
            self.limits.stream_bytes,
            self.limits.total_output_bytes,
            self.succeeded()
        )
    }
}

pub(crate) fn shell_fields(shell: Option<StepShell>) -> String {
    let (program, flags) = shell_command(shell);
    let flags = flags
        .iter()
        .map(|flag| quote(flag))
        .collect::<Vec<_>>()
        .join(",");
    format!(",\"shell\":{},\"shell_flags\":[{flags}]", quote(program))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn quote(value: &str) -> String {
    let mut result = String::from("\"");
    for c in value.chars() {
        match c {
            '"' => result.push_str("\\\""),
            '\\' => result.push_str("\\\\"),
            c if c < '\u{20}' => {
                let _ = write!(result, "\\u{:04x}", c as u32);
            }
            c => result.push(c),
        }
    }
    result.push('"');
    result
}

#[cfg(test)]
mod settlement_tests;

#[cfg(test)]
mod log_settlement_tests;

#[cfg(test)]
mod deadline_tests;

#[cfg(test)]
mod matrix_fail_fast_tests;

#[cfg(test)]
mod continue_on_error_tests;
