//! Bounded executor observations, not evidence of an OS isolation boundary.
use super::*;
use std::cell::Cell;
use std::collections::VecDeque;

const WORKFLOW: &str = "name: settlement\non: push\njobs:\n  first:\n    runs-on: fgit-trusted-local\n    steps:\n      - run: echo first\n  independent:\n    runs-on: fgit-trusted-local\n    if: always()\n    steps:\n      - run: echo independent\n";

fn observation(outcome: StepOutcome) -> StepObservation {
    StepObservation {
        outcome,
        exit_code: Some(i32::from(outcome != StepOutcome::Succeeded)),
        stdout: b"output".to_vec(),
        stderr: Vec::new(),
        elapsed_millis: 1,
        output_complete: true,
        retain_workspace: false,
    }
}

struct Executor<'a> {
    pending: VecDeque<StepObservation>,
    events: Vec<String>,
    observations: Vec<JobReport>,
    cancel_on_finish: Option<&'a Cell<bool>>,
    close_error: bool,
    output_error: bool,
    cancel_on_capture: Option<&'a Cell<bool>>,
    stop_before_capture: Option<&'a Cell<bool>>,
}
impl Executor<'_> {
    fn new(first: StepObservation) -> Self {
        Self {
            pending: VecDeque::from([first, observation(StepOutcome::Succeeded)]),
            events: Vec::new(),
            observations: Vec::new(),
            cancel_on_finish: None,
            close_error: false,
            output_error: false,
            cancel_on_capture: None,
            stop_before_capture: None,
        }
    }
}
impl WorkflowExecutor for Executor<'_> {
    fn begin_job(
        &mut self,
        _: usize,
        job: &Job,
        _: &dyn Fn() -> bool,
    ) -> Result<(), WorkerFailure> {
        self.events.push(format!("begin:{}", job.id));
        Ok(())
    }
    fn execute_step(
        &mut self,
        _: usize,
        script: &str,
        _: StepLimits,
        _: &dyn Fn() -> bool,
    ) -> Result<StepObservation, WorkerFailure> {
        self.events.push(format!("step:{script}"));
        Ok(self
            .pending
            .pop_front()
            .expect("one observation per started step"))
    }
    fn has_job_outputs(&self, job: &Job) -> bool {
        let selected = job.id == "first"
            && (self.output_error
                || self.cancel_on_capture.is_some()
                || self.stop_before_capture.is_some());
        if selected && let Some(stop) = self.stop_before_capture {
            stop.set(true);
        }
        selected
    }
    fn capture_job_outputs(&mut self, _: &Job, _: &dyn Fn() -> bool) -> Result<(), WorkerFailure> {
        self.events.push("capture:first".into());
        if let Some(live) = self.cancel_on_capture {
            live.set(false);
        }
        Err(WorkerFailure::new("required output custody failed", false))
    }
    fn finish_job(&mut self, retain: bool) -> Result<(), WorkerFailure> {
        self.events.push(format!("close:{retain}"));
        if let Some(live) = self.cancel_on_finish {
            live.set(false);
        }
        if self.close_error {
            Err(WorkerFailure::new("close failed", false))
        } else {
            Ok(())
        }
    }
    fn observe_job(&mut self, report: &JobReport) {
        self.events.push(format!("observe:{}", report.id));
        self.observations.push(report.clone());
    }
}

fn run(executor: &mut Executor<'_>) -> WorkflowReport {
    WorkflowPlan::compile(WORKFLOW)
        .unwrap()
        .execute(WorkflowLimits::default(), executor, &|| true)
        .unwrap()
}

#[test]
fn explicit_containment_failure_stops_independent_always_job_without_retention_hint() {
    let mut executor = Executor::new(observation(StepOutcome::ContainmentFailure));
    let report = run(&mut executor);
    assert!(report.jobs[0].requires_containment());
    assert!(report.jobs[0].steps[0].observation.retain_workspace);
    assert_eq!(report.jobs[1].outcome, JobOutcome::Cancelled);
    assert!(!executor.events.iter().any(|e| e == "begin:independent"));
    assert!(executor.events.iter().any(|e| e == "close:true"));
}

#[test]
fn a_forced_end_that_was_seen_is_final_and_an_unseen_one_stays_unresolved() {
    for (step, job) in [
        (StepOutcome::ContainmentFailure, JobOutcome::Failed),
        (StepOutcome::Cancelled, JobOutcome::Cancelled),
        (StepOutcome::TimedOut, JobOutcome::TimedOut),
        (StepOutcome::OutputLimit, JobOutcome::OutputLimit),
    ] {
        let mut observed = observation(step);
        observed.retain_workspace = true;
        let mut executor = Executor::new(observed);
        let report = run(&mut executor);
        // The kind of the end stays visible, and nothing claims a failed close.
        assert_eq!(report.jobs[0].outcome, job);
        assert_eq!(report.jobs[0].failure, None);
        assert!(report.jobs[0].requires_containment());
        assert!(!report.jobs[0].containment_unresolved());
        // The workspace is kept, so no other job may start beside it.
        assert_eq!(executor.events[2], "close:true");
        assert_eq!(report.jobs[1].outcome, JobOutcome::Cancelled);
        assert!(!report.jobs[1].containment_unresolved());
        assert!(!report.succeeded());

        // The same end with a close that fails cannot be settled.
        let mut observed = observation(step);
        observed.retain_workspace = true;
        let mut executor = Executor::new(observed);
        executor.close_error = true;
        let report = run(&mut executor);
        assert_eq!(report.jobs[0].outcome, JobOutcome::Refused);
        assert!(report.jobs[0].containment_unresolved());
    }
}

#[test]
fn output_clamping_cannot_hide_containment_failure_or_bad_success_exit() {
    for outcome in [StepOutcome::ContainmentFailure, StepOutcome::Succeeded] {
        let mut observed = observation(outcome);
        observed.exit_code = Some(7);
        observed.stdout = vec![b'x'; 32];
        let mut executor = Executor::new(observed);
        let report = WorkflowPlan::compile(WORKFLOW)
            .unwrap()
            .execute(
                WorkflowLimits {
                    stream_bytes: 8,
                    ..WorkflowLimits::default()
                },
                &mut executor,
                &|| true,
            )
            .unwrap();
        let step = &report.jobs[0].steps[0].observation;
        assert_eq!(step.stdout.len(), 8);
        assert!(!step.output_complete);
        assert_eq!(step.outcome, StepOutcome::ContainmentFailure);
        assert!(report.jobs[0].requires_containment());
        assert_eq!(report.jobs[1].outcome, JobOutcome::Cancelled);
    }
}

#[test]
fn worker_cancellation_is_sticky_across_independent_jobs_even_with_oversized_output() {
    let mut observed = observation(StepOutcome::Cancelled);
    observed.stdout = vec![b'x'; 32];
    let mut executor = Executor::new(observed);
    let report = WorkflowPlan::compile(WORKFLOW)
        .unwrap()
        .execute(
            WorkflowLimits {
                stream_bytes: 8,
                ..WorkflowLimits::default()
            },
            &mut executor,
            &|| true,
        )
        .unwrap();
    assert_eq!(report.jobs[0].outcome, JobOutcome::Cancelled);
    assert_eq!(report.jobs[0].steps[0].observation.stdout.len(), 8);
    assert_eq!(report.jobs[1].outcome, JobOutcome::Cancelled);
    assert!(!executor.events.iter().any(|e| e == "begin:independent"));
}

#[test]
fn cancellation_during_cleanup_is_observed_before_terminal_success_notification() {
    let live = Cell::new(true);
    let mut executor = Executor::new(observation(StepOutcome::Succeeded));
    executor.cancel_on_finish = Some(&live);
    let report = WorkflowPlan::compile(WORKFLOW)
        .unwrap()
        .execute(WorkflowLimits::default(), &mut executor, &|| live.get())
        .unwrap();
    assert_eq!(report.jobs[0].outcome, JobOutcome::Cancelled);
    assert_eq!(report.jobs[1].outcome, JobOutcome::Cancelled);
    assert_eq!(executor.observations, report.jobs);
    assert_eq!(executor.events[2], "close:false");
    assert_eq!(executor.events[3], "observe:first");
    assert!(!report.succeeded());
}

#[test]
fn cleanup_failure_is_terminally_observed_and_prevents_further_work() {
    let mut executor = Executor::new(observation(StepOutcome::Succeeded));
    executor.close_error = true;
    let report = run(&mut executor);
    assert_eq!(report.jobs[0].outcome, JobOutcome::Refused);
    assert!(report.jobs[0].requires_containment());
    assert_eq!(report.jobs[1].outcome, JobOutcome::Cancelled);
    assert_eq!(executor.observations, report.jobs);
}

#[test]
fn ordinary_failure_permits_independent_work_and_observations_follow_close() {
    let mut executor = Executor::new(observation(StepOutcome::Failed));
    let report = run(&mut executor);
    assert_eq!(report.jobs[0].outcome, JobOutcome::Failed);
    assert!(!report.jobs[0].requires_containment());
    assert_eq!(report.jobs[1].outcome, JobOutcome::Succeeded);
    assert_eq!(
        executor.events,
        [
            "begin:first",
            "step:echo first",
            "close:false",
            "observe:first",
            "begin:independent",
            "step:echo independent",
            "close:false",
            "observe:independent",
        ]
    );
    assert_eq!(executor.observations, report.jobs);
}

#[test]
fn output_limit_remains_distinct_from_containment_on_clean_refusal_twin() {
    let mut observed = observation(StepOutcome::Succeeded);
    observed.stdout = vec![b'x'; 32];
    let mut executor = Executor::new(observed);
    let report = WorkflowPlan::compile(WORKFLOW)
        .unwrap()
        .execute(
            WorkflowLimits {
                stream_bytes: 8,
                ..WorkflowLimits::default()
            },
            &mut executor,
            &|| true,
        )
        .unwrap();
    assert_eq!(report.jobs[0].outcome, JobOutcome::OutputLimit);
    assert!(!report.jobs[0].requires_containment());
    assert_eq!(report.jobs[1].outcome, JobOutcome::Succeeded);
}

#[test]
fn artifact_custody_refusal_closes_before_observation_and_skips_success_dependents() {
    let mut executor = Executor::new(observation(StepOutcome::Succeeded));
    executor.output_error = true;
    let workflow = WORKFLOW.replace("    if: always()\n", "    needs: first\n");
    let report = WorkflowPlan::compile(&workflow)
        .unwrap()
        .execute(WorkflowLimits::default(), &mut executor, &|| true)
        .unwrap();
    assert_eq!(report.jobs[0].outcome, JobOutcome::Refused);
    assert!(!report.jobs[0].requires_containment());
    assert_eq!(report.jobs[1].outcome, JobOutcome::Skipped);
    assert_eq!(executor.observations, report.jobs);
    assert_eq!(
        &executor.events[2..5],
        ["capture:first", "close:false", "observe:first"]
    );
    assert!(
        !executor
            .events
            .iter()
            .any(|event| event == "begin:independent")
    );
}

#[test]
fn ordinary_artifact_refusal_allows_independent_diagnostics_without_claiming_success() {
    let mut executor = Executor::new(observation(StepOutcome::Succeeded));
    executor.output_error = true;
    let report = run(&mut executor);
    assert_eq!(report.jobs[0].outcome, JobOutcome::Refused);
    assert_eq!(report.jobs[1].outcome, JobOutcome::Succeeded);
    assert!(!report.succeeded());
    assert!(!report.jobs[0].requires_containment());
}

#[test]
fn cancellation_during_artifact_custody_still_closes_and_never_observes_success() {
    let live = Cell::new(true);
    let mut executor = Executor::new(observation(StepOutcome::Succeeded));
    executor.cancel_on_capture = Some(&live);
    let report = WorkflowPlan::compile(WORKFLOW)
        .unwrap()
        .execute(WorkflowLimits::default(), &mut executor, &|| live.get())
        .unwrap();
    assert_eq!(report.jobs[0].outcome, JobOutcome::Cancelled);
    assert_eq!(report.jobs[1].outcome, JobOutcome::Cancelled);
    assert_eq!(
        &executor.events[2..5],
        ["capture:first", "close:false", "observe:first"]
    );
    assert!(!report.jobs[0].requires_containment());
    assert!(!report.succeeded());
}

#[test]
fn containment_failure_never_attempts_artifact_reads_even_when_selected() {
    let mut executor = Executor::new(observation(StepOutcome::ContainmentFailure));
    executor.output_error = true;
    let report = run(&mut executor);
    assert!(report.jobs[0].requires_containment());
    assert!(
        !executor
            .events
            .iter()
            .any(|event| event.starts_with("capture:"))
    );
    assert!(executor.events.iter().any(|event| event == "close:true"));
}

#[test]
fn one_shot_stop_before_required_capture_cannot_become_success_after_close() {
    let stop = Cell::new(false);
    let mut executor = Executor::new(observation(StepOutcome::Succeeded));
    executor.stop_before_capture = Some(&stop);
    // has_job_outputs arms only the next sample: later close-time samples are
    // live again, so the capture boundary itself must preserve the stopped job.
    let live = || !stop.replace(false);
    let report = WorkflowPlan::compile(WORKFLOW)
        .unwrap()
        .execute(WorkflowLimits::default(), &mut executor, &live)
        .unwrap();
    assert!(!stop.get());
    assert!(live());
    assert_eq!(report.jobs[0].outcome, JobOutcome::Cancelled);
    assert_eq!(report.jobs[1].outcome, JobOutcome::Cancelled);
    assert_eq!(executor.observations, report.jobs);
    assert_eq!(&executor.events[2..4], ["close:false", "observe:first"]);
    assert!(
        !executor
            .events
            .iter()
            .any(|event| event.starts_with("capture:"))
    );
    assert!(
        !executor
            .events
            .iter()
            .any(|event| event == "begin:independent")
    );
    assert!(!report.jobs[0].requires_containment());
    assert!(!report.succeeded());
}
