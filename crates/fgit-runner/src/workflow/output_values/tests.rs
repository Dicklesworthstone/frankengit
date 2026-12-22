//! Real scheduler/dataflow tests with a controlled execution boundary.
//! Native file capture and process behavior have separate Linux tests.
use super::*;
use crate::workflow::*;
use std::cell::Cell;
use std::collections::VecDeque;
use std::rc::Rc;

#[path = "condition_tests.rs"]
mod conditions;
#[path = "step_environment_tests.rs"]
mod step_environment;

const SOURCE: &str = "name: outputs\non: push\njobs:\n  build:\n    runs-on: fgit-trusted-local\n    outputs:\n      version: '${{ steps.emit.outputs.version }}'\n    steps:\n      - id: emit\n        run: emit\n  package:\n    needs: build\n    runs-on: fgit-trusted-local\n    env:\n      VERSION: '${{ needs.build.outputs.version }}'\n    steps:\n      - run: consume\n";

fn observed() -> StepObservation {
    StepObservation {
        outcome: StepOutcome::Succeeded,
        exit_code: Some(0),
        stdout: Vec::new(),
        stderr: Vec::new(),
        elapsed_millis: 1,
        output_complete: true,
        retain_workspace: false,
    }
}
fn produced(value: &str) -> StepExecution {
    let values = OutputValues::new([("version".into(), value.into())]).unwrap();
    let captured_bytes = values.decoded_bytes() + 2;
    StepExecution {
        observation: observed(),
        outputs: Some(StepOutputObservation {
            values,
            captured_bytes,
        }),
        process_usage: crate::workflow::StepProcessUsage::default(),
    }
}

struct Executor {
    replies: VecDeque<Result<StepExecution, WorkerFailure>>,
    scripts: Vec<String>,
    contexts: Vec<StepContext>,
    captures: Vec<Option<usize>>,
    started: Vec<String>,
    closed: Vec<bool>,
    terminal: Vec<JobReport>,
    support: bool,
    refuse_close: bool,
    refuse_logs: bool,
    rebound: Option<Rc<Cell<bool>>>,
}
impl Executor {
    fn new(first: StepExecution) -> Self {
        Self {
            replies: VecDeque::from([Ok(first)]),
            scripts: Vec::new(),
            contexts: Vec::new(),
            captures: Vec::new(),
            started: Vec::new(),
            closed: Vec::new(),
            terminal: Vec::new(),
            support: true,
            refuse_close: false,
            refuse_logs: false,
            rebound: None,
        }
    }
}
impl WorkflowExecutor for Executor {
    fn supports_output_values(&self) -> bool {
        self.support
    }
    fn supports_step_context(&self) -> bool {
        true
    }
    fn begin_job(
        &mut self,
        _: usize,
        job: &Job,
        _: &dyn Fn() -> bool,
    ) -> Result<(), WorkerFailure> {
        self.started.push(job.id.clone());
        Ok(())
    }
    fn execute_step(
        &mut self,
        _: usize,
        script: &str,
        _: StepLimits,
        _: &dyn Fn() -> bool,
    ) -> Result<StepObservation, WorkerFailure> {
        self.scripts.push(script.into());
        Ok(observed())
    }
    fn execute_step_with_output_values(
        &mut self,
        _: usize,
        script: &str,
        context: &StepContext,
        _: StepLimits,
        capture: Option<StepOutputCapture<'_>>,
        live: &dyn Fn() -> bool,
    ) -> Result<StepExecution, WorkerFailure> {
        self.scripts.push(script.into());
        self.contexts.push(context.clone());
        self.captures.push(capture.map(|capture| capture.max_bytes));
        if let Some(rebound) = self.rebound.take() {
            rebound.set(false);
            assert!(!live());
            rebound.set(true);
        }
        self.replies.pop_front().unwrap_or_else(|| {
            Ok(StepExecution {
                observation: observed(),
                outputs: capture.map(|_| StepOutputObservation {
                    values: OutputValues::default(),
                    captured_bytes: 0,
                }),
                process_usage: crate::workflow::StepProcessUsage::default(),
            })
        })
    }
    fn finish_job(&mut self, retain: bool) -> Result<(), WorkerFailure> {
        self.closed.push(retain);
        if self.refuse_close {
            Err(WorkerFailure::new("fixture close refusal", true))
        } else {
            Ok(())
        }
    }
    fn has_job_logs(&self) -> bool {
        self.refuse_logs
    }
    fn capture_job_logs(
        &mut self,
        _: &JobReport,
        _: &dyn Fn() -> bool,
    ) -> Result<(), WorkerFailure> {
        Err(WorkerFailure::new("fixture log custody refusal", false))
    }
    fn observe_job(&mut self, job: &JobReport) {
        self.terminal.push(job.clone());
    }
}
fn run(source: &str, worker: &mut Executor, total: usize) -> WorkflowReport {
    WorkflowPlan::compile(source)
        .unwrap()
        .execute(
            WorkflowLimits {
                total_output_bytes: total,
                ..WorkflowLimits::default()
            },
            worker,
            &|| true,
        )
        .unwrap()
}

#[test]
fn literal_outputs_flow_only_through_declared_exports_and_resolved_environment() {
    let literal =
        "v1; $(touch forbidden) ${ {text} } $HOME\nsecond line ${{ needs.fake.outputs.value }}";
    let mut worker = Executor::new(produced(literal));
    let report = run(SOURCE, &mut worker, 65536);
    assert!(report.succeeded());
    assert_eq!(worker.scripts, ["emit", "consume"]);
    assert!(worker.contexts[0].environment().is_empty());
    assert_eq!(
        worker.contexts[1]
            .environment()
            .get("VERSION")
            .map(String::as_str),
        Some(literal)
    );
    assert!(worker.contexts[1].needs_environment().is_empty());
    assert_eq!(
        report.jobs[0]
            .output_values
            .as_ref()
            .unwrap()
            .get("version"),
        Some(literal)
    );
    assert!(report.jobs[1].output_values.as_ref().unwrap().is_empty());
    assert_eq!(worker.captures[1], None);
    assert_eq!(worker.closed, [false, false]);
    assert_eq!(worker.terminal, report.jobs);
    let json = report.to_json();
    assert!(json.starts_with("{\"schema_version\":4,"));
    assert!(json.contains("\"step_id\":\"emit\""));
    assert!(json.contains(&format!("\"value_hex\":\"{}\"", hex(literal.as_bytes()))));
    assert!(!json.contains("touch forbidden"));
}

#[test]
fn an_explicit_empty_value_is_present_but_a_missing_declared_value_refuses() {
    let mut worker = Executor::new(produced(""));
    let report = run(SOURCE, &mut worker, 4096);
    assert!(report.succeeded());
    assert_eq!(
        worker.contexts[1]
            .environment()
            .get("VERSION")
            .map(String::as_str),
        Some("")
    );
    let mut missing = produced("");
    missing.outputs.as_mut().unwrap().values = OutputValues::default();
    let mut worker = Executor::new(missing);
    let report = run(SOURCE, &mut worker, 4096);
    assert_eq!(report.jobs[0].outcome, JobOutcome::Refused);
    assert_eq!(report.jobs[1].outcome, JobOutcome::Skipped);
    assert!(report.jobs[0].output_values.as_ref().unwrap().is_empty());
    assert_eq!(worker.scripts, ["emit"]);
}

#[test]
fn every_output_aware_graph_refuses_unsupported_executors_before_starting() {
    let named_only = "name: named\non: push\njobs:\n  build:\n    runs-on: fgit-trusted-local\n    steps:\n      - id: emit\n        run: true\n";
    for source in [SOURCE, named_only] {
        let mut worker = Executor::new(produced("1"));
        worker.support = false;
        assert_eq!(
            WorkflowPlan::compile(source).unwrap().execute(
                WorkflowLimits::default(),
                &mut worker,
                &|| true
            ),
            Err(WorkflowError::UnsupportedOutputValues)
        );
        assert!(worker.started.is_empty());
        assert!(worker.scripts.is_empty());
        assert!(worker.closed.is_empty());
        assert!(worker.terminal.is_empty());
    }
}

#[test]
fn unsuccessful_steps_cannot_supply_values_even_when_failure_is_optional() {
    for outcome in [
        StepOutcome::Failed,
        StepOutcome::Cancelled,
        StepOutcome::TimedOut,
        StepOutcome::OutputLimit,
        StepOutcome::ContainmentFailure,
    ] {
        let mut first = produced("must-not-flow");
        first.observation.outcome = outcome;
        first.observation.exit_code = Some(7);
        let mut worker = Executor::new(first);
        let source = SOURCE.replace(
            "        run: emit",
            "        run: emit\n        continue-on-error: true",
        );
        let report = run(&source, &mut worker, 4096);
        assert!(!report.succeeded());
        assert_eq!(worker.scripts, ["emit"]);
        assert!(
            report.jobs[0].steps[0]
                .outputs
                .as_ref()
                .unwrap()
                .values
                .is_empty()
        );
        assert!(
            report.jobs[0].steps[0]
                .outputs
                .as_ref()
                .unwrap()
                .captured_bytes
                > 0
        );
        assert!(report.jobs[0].output_values.as_ref().unwrap().is_empty());
        if outcome == StepOutcome::Failed {
            assert!(report.jobs[0].steps[0].outcome_tolerated);
            assert_eq!(report.jobs[0].outcome, JobOutcome::Refused);
        }
    }
}

#[test]
fn always_does_not_fabricate_missing_dependency_values_or_run_the_consumer_script() {
    let source = SOURCE.replace("    needs: build", "    needs: build\n    if: always()");
    let mut first = produced("bad");
    first.observation.outcome = StepOutcome::Failed;
    first.observation.exit_code = Some(1);
    let mut worker = Executor::new(first);
    let report = run(&source, &mut worker, 4096);
    assert_eq!(report.jobs[0].outcome, JobOutcome::Failed);
    assert_eq!(report.jobs[1].outcome, JobOutcome::Refused);
    assert_eq!(worker.scripts, ["emit"]);
    assert_eq!(worker.closed, [false, false]);
}

#[test]
fn outputs_wait_for_successful_workspace_close_and_log_custody() {
    for close in [false, true] {
        let mut worker = Executor::new(produced("1"));
        worker.refuse_close = close;
        worker.refuse_logs = !close;
        let source = SOURCE.replace("    needs: build", "    needs: build\n    if: always()");
        let report = run(&source, &mut worker, 4096);
        assert_eq!(report.jobs[0].outcome, JobOutcome::Refused);
        assert!(report.jobs[0].output_values.as_ref().unwrap().is_empty());
        assert_eq!(worker.scripts, ["emit"]);
        assert_ne!(report.jobs[1].outcome, JobOutcome::Succeeded);
    }
}

#[test]
fn raw_output_capture_and_exported_values_share_the_cumulative_log_budget() {
    for (total, expected) in [(33, JobOutcome::OutputLimit), (35, JobOutcome::Succeeded)] {
        let mut worker = Executor::new(produced("v1")); // 11 raw bytes + 9 export bytes
        let mut consumer = observed();
        consumer.stdout = vec![b'x'; 7];
        worker.replies.push_back(Ok(StepExecution {
            observation: consumer,
            outputs: None,
            process_usage: crate::workflow::StepProcessUsage::default(),
        }));
        let report = run(SOURCE, &mut worker, total);
        assert_eq!(report.jobs[0].outcome, JobOutcome::Succeeded);
        assert_eq!(worker.captures[0], Some(11));
        assert_eq!(report.jobs[1].outcome, expected);
        assert_eq!(
            report.jobs[1].steps[0].observation.stdout.len(),
            if total == 33 { 6 } else { 7 }
        );
    }
}

#[test]
fn invalid_capture_metadata_is_bounded_and_cannot_authorize_outputs() {
    for mode in 0..3 {
        let mut first = produced("1");
        match mode {
            0 => first.outputs = None,
            1 => first.outputs.as_mut().unwrap().captured_bytes = usize::MAX,
            _ => first.outputs.as_mut().unwrap().captured_bytes = 0,
        }
        let mut worker = Executor::new(first);
        let report = run(SOURCE, &mut worker, 300);
        let capture = report.jobs[0].steps[0].outputs.as_ref().unwrap();
        assert_eq!(capture.captured_bytes, 100);
        assert!(capture.values.is_empty());
        assert_eq!(report.jobs[0].outcome, JobOutcome::OutputLimit);
        assert_eq!(report.jobs[1].outcome, JobOutcome::Skipped);
    }
}

#[test]
fn capture_refusal_consumes_its_reservation_across_independent_jobs() {
    let source = "name: budget\non: push\njobs:\n  a:\n    runs-on: fgit-trusted-local\n    steps:\n      - id: emit\n        run: first\n  b:\n    runs-on: fgit-trusted-local\n    steps:\n      - id: emit\n        run: second\n";
    let mut worker = Executor::new(produced("1"));
    worker.replies.clear();
    worker
        .replies
        .push_back(Err(WorkerFailure::new("malformed capture", false)));
    worker.replies.push_back(Ok(produced("1")));
    let report = run(source, &mut worker, 30);
    assert_eq!(worker.captures, [Some(10), Some(6)]);
    assert_eq!(report.jobs[0].outcome, JobOutcome::Refused);
    assert_eq!(report.jobs[1].outcome, JobOutcome::OutputLimit);
}

#[test]
fn skipped_named_producers_do_not_synthesize_an_export() {
    let source = SOURCE.replace(
        "        run: emit",
        "        run: emit\n        if: failure()",
    );
    let mut worker = Executor::new(produced("unused"));
    let report = run(&source, &mut worker, 4096);
    assert_eq!(report.jobs[0].outcome, JobOutcome::Refused);
    assert!(report.jobs[0].steps.is_empty());
    assert!(worker.scripts.is_empty());
    assert!(report.to_json().starts_with("{\"schema_version\":4,"));
}

#[test]
fn observed_cancellation_stays_latched_if_the_callback_rebounds() {
    let allowed = Rc::new(Cell::new(true));
    let mut worker = Executor::new(produced("must-not-flow"));
    worker.rebound = Some(allowed.clone());
    let report = WorkflowPlan::compile(SOURCE)
        .unwrap()
        .execute(WorkflowLimits::default(), &mut worker, &|| allowed.get())
        .unwrap();
    assert!(allowed.get());
    assert!(!report.succeeded());
    assert_eq!(report.jobs[0].outcome, JobOutcome::Cancelled);
    assert!(report.jobs[0].output_values.as_ref().unwrap().is_empty());
    assert_eq!(report.jobs[1].outcome, JobOutcome::Cancelled);
    assert_eq!(worker.scripts, ["emit"]);
    assert_eq!(worker.closed, [false]);
}
