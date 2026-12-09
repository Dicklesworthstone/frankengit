#![forbid(unsafe_code)]
#![cfg(target_os = "linux")]
use fgit_runner::workflow::{
    JobOutcome, StepContext, StepLimits, StepObservation, WorkerFailure, WorkflowExecutor,
    WorkflowJob, WorkflowLimits, WorkflowPlan, run_trusted_step_with_context,
};
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::PathBuf;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Worker {
    root: PathBuf,
    current: Option<PathBuf>,
    started: Vec<String>,
    finished: usize,
    stop_after_first: Option<Arc<AtomicBool>>,
}
impl Worker {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "fg-matrix-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        Self {
            root,
            current: None,
            started: Vec::new(),
            finished: 0,
            stop_after_first: None,
        }
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}
impl WorkflowExecutor for Worker {
    fn begin_job(
        &mut self,
        index: usize,
        job: &WorkflowJob,
        _: &dyn Fn() -> bool,
    ) -> Result<(), WorkerFailure> {
        assert!(self.current.is_none());
        assert_eq!(self.started.len(), self.finished);
        let directory = self.root.join(format!("job-{index}"));
        fs::create_dir(&directory).unwrap();
        self.current = Some(directory);
        self.started.push(job.id.clone());
        Ok(())
    }
    fn execute_step(
        &mut self,
        i: usize,
        script: &str,
        limits: StepLimits,
        live: &dyn Fn() -> bool,
    ) -> Result<StepObservation, WorkerFailure> {
        self.execute_step_with_context(i, script, &StepContext::default(), limits, live)
    }
    fn supports_step_context(&self) -> bool {
        true
    }
    fn execute_step_with_context(
        &mut self,
        index: usize,
        script: &str,
        context: &StepContext,
        limits: StepLimits,
        live: &dyn Fn() -> bool,
    ) -> Result<StepObservation, WorkerFailure> {
        let directory = self.current.as_ref().unwrap();
        let capture = |kind| {
            OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(directory.join(format!("step-{index}-{kind}")))
                .unwrap()
        };
        run_trusted_step_with_context(
            directory,
            script,
            context,
            limits,
            &capture("out"),
            &capture("err"),
            live,
        )
    }
    fn finish_job(&mut self, retain: bool) -> Result<(), WorkerFailure> {
        let directory = self.current.take().unwrap();
        assert!(!directory.join("injected").exists());
        // Retain forced-stop diagnostics through the terminal observation.
        // These fixtures use only shell builtins, so Drop can remove them
        // after the native adapter has reaped that single direct process.
        if !retain {
            fs::remove_dir_all(directory).unwrap();
        }
        self.finished += 1;
        Ok(())
    }
    fn observe_job(&mut self, _: &fgit_runner::workflow::JobReport) {
        if self.finished == 1
            && let Some(live) = &self.stop_after_first
        {
            live.store(false, Ordering::SeqCst);
        }
    }
}
const SOURCE: &str = r#"name: actual matrix process
on: workflow_dispatch
jobs:
  build:
    runs-on: fgit-trusted-local
    strategy:
      fail-fast: false
      matrix:
        mode:
          - first
          - bad
          - last
    steps:
      - run: test ! -e state; printf '%s' "$MODE" > state; printf '%s' "$MODE"; test "$MODE" != bad
        env:
          MODE: '${{ matrix.mode }}'
      - run: test -f state; test -z "${MODE+x}"
  package:
    runs-on: fgit-trusted-local
    needs: build
    steps:
      - run: echo packaged
  diagnose:
    runs-on: fgit-trusted-local
    needs: build
    if: failure()
    steps:
      - run: echo diagnosed
"#;

#[test]
fn real_optional_failures_preserve_exit_and_logs_without_stopping_matrix_or_dependent_jobs() {
    let source = SOURCE.replace("      fail-fast: false\n", "").replace(
        "    steps:\n      - run: test ! -e state",
        "    steps:\n      - continue-on-error: true\n        run: test ! -e state",
    );
    let plan = WorkflowPlan::compile(&source).unwrap();
    let mut worker = Worker::new();
    let report = plan
        .execute(WorkflowLimits::default(), &mut worker, &|| true)
        .unwrap();
    assert_eq!(
        report
            .jobs
            .iter()
            .map(|job| (job.id.as_str(), job.outcome))
            .collect::<Vec<_>>(),
        [
            ("build__matrix_000", JobOutcome::Succeeded),
            ("build__matrix_001", JobOutcome::Succeeded),
            ("build__matrix_002", JobOutcome::Succeeded),
            ("diagnose", JobOutcome::Skipped),
            ("package", JobOutcome::Succeeded),
        ],
    );
    assert_eq!(worker.finished, 4);
    assert_eq!(worker.started.last().unwrap(), "package");
    for (index, job) in report.jobs[..3].iter().enumerate() {
        assert_eq!(job.steps.len(), 2);
        assert!(job.steps[0].continue_on_error);
        assert_eq!(job.steps[0].outcome_tolerated, index == 1);
        assert_eq!(
            job.steps[1].observation.outcome,
            fgit_runner::workflow::StepOutcome::Succeeded
        );
    }
    let actual_failure = &report.jobs[1].steps[0].observation;
    assert_eq!(
        actual_failure.outcome,
        fgit_runner::workflow::StepOutcome::Failed
    );
    assert_eq!(actual_failure.exit_code, Some(1));
    assert_eq!(actual_failure.stdout, b"bad");
    assert!(actual_failure.output_complete);
    assert!(!actual_failure.retain_workspace);
    assert!(report.to_json().starts_with("{\"schema_version\":3,"));
    // Whole-run completion allows skipped diagnostics; this historical summary
    // still reports that not every individual job executed successfully.
    assert!(!report.succeeded());
}

#[test]
fn real_matrix_processes_isolate_workspaces_and_join_before_failure_conditions() {
    let plan = WorkflowPlan::compile(SOURCE).unwrap();
    let mut worker = Worker::new();
    let report = plan
        .execute(WorkflowLimits::default(), &mut worker, &|| true)
        .unwrap();
    assert_eq!(
        report
            .jobs
            .iter()
            .map(|j| (j.id.as_str(), j.outcome))
            .collect::<Vec<_>>(),
        [
            ("build__matrix_000", JobOutcome::Succeeded),
            ("build__matrix_001", JobOutcome::Failed),
            ("build__matrix_002", JobOutcome::Succeeded),
            ("diagnose", JobOutcome::Succeeded),
            ("package", JobOutcome::Skipped)
        ]
    );
    assert_eq!(
        report.jobs[..3]
            .iter()
            .map(|j| j.steps[0].observation.stdout.as_slice())
            .collect::<Vec<_>>(),
        [b"first".as_slice(), b"bad".as_slice(), b"last".as_slice()]
    );
    assert_eq!(worker.finished, 4);
    assert_eq!(worker.started.last().unwrap(), "diagnose");
    assert!(!report.succeeded());
}

#[test]
fn native_fail_fast_skips_only_unstarted_siblings_and_preserves_failure_diagnostics() {
    for policy in ["", "      fail-fast: true\n"] {
        let source = format!(
            "{}{}",
            SOURCE.replace("      fail-fast: false\n", policy),
            "  zother:\n    runs-on: fgit-trusted-local\n    strategy:\n      matrix:\n        value: [one, two]\n    steps:\n      - run: echo independent\n"
        );
        let plan = WorkflowPlan::compile(&source).unwrap();
        let mut worker = Worker::new();
        let report = plan
            .execute(WorkflowLimits::default(), &mut worker, &|| true)
            .unwrap();
        assert_eq!(
            report
                .jobs
                .iter()
                .map(|j| (j.id.as_str(), j.outcome))
                .collect::<Vec<_>>(),
            [
                ("build__matrix_000", JobOutcome::Succeeded),
                ("build__matrix_001", JobOutcome::Failed),
                ("build__matrix_002", JobOutcome::Skipped),
                ("diagnose", JobOutcome::Succeeded),
                ("package", JobOutcome::Skipped),
                ("zother__matrix_000", JobOutcome::Succeeded),
                ("zother__matrix_001", JobOutcome::Succeeded),
            ]
        );
        assert_eq!(worker.finished, 5);
        assert!(!worker.started.iter().any(|id| id == "build__matrix_002"));
        let skipped = &report.jobs[2];
        assert!(skipped.steps.is_empty() && skipped.failure.is_none());
        assert!(!skipped.requires_containment());
        assert_eq!(report.jobs[1].steps[0].observation.exit_code, Some(1));
        assert!(!report.succeeded());
    }
}

#[test]
fn fail_fast_waits_for_same_job_failure_and_always_steps_before_suppressing_variants() {
    let source = SOURCE
        .replace("      fail-fast: false\n", "")
        .replace("  build:\n", "  build:\n    if: always()\n")
        .replace(
            "      - run: test -f state; test -z \"${MODE+x}\"",
            "      - if: failure()\n        run: printf 'diagnostic'\n      - if: always()\n        run: test -f state; printf 'closed-step'",
        );
    let mut worker = Worker::new();
    let report = WorkflowPlan::compile(&source)
        .unwrap()
        .execute(WorkflowLimits::default(), &mut worker, &|| true)
        .unwrap();
    assert_eq!(report.jobs[1].outcome, JobOutcome::Failed);
    assert_eq!(report.jobs[1].steps.len(), 3);
    assert_eq!(report.jobs[1].steps[1].observation.stdout, b"diagnostic");
    assert_eq!(report.jobs[1].steps[2].observation.stdout, b"closed-step");
    assert_eq!(report.jobs[2].outcome, JobOutcome::Skipped);
    assert_eq!(worker.finished, 3); // first, failing variant, dependent diagnostic
    assert!(!report.succeeded());
}

#[test]
fn fail_fast_all_success_runs_every_variant_and_releases_the_complete_group() {
    let source = SOURCE
        .replace("      fail-fast: false\n", "")
        .replace("- bad", "- good");
    let mut worker = Worker::new();
    let report = WorkflowPlan::compile(&source)
        .unwrap()
        .execute(WorkflowLimits::default(), &mut worker, &|| true)
        .unwrap();
    assert!(
        report.jobs[..3]
            .iter()
            .all(|job| job.outcome == JobOutcome::Succeeded)
    );
    assert_eq!(report.jobs[3].outcome, JobOutcome::Skipped);
    assert_eq!(report.jobs[4].outcome, JobOutcome::Succeeded);
    assert_eq!(worker.finished, 4);
}

#[test]
fn successful_variants_release_one_dependent_and_literals_are_not_shell_programs() {
    let source = SOURCE
        .replace("- bad", "- literal")
        .replace("- first", "- '$(touch injected)' ");
    let plan = WorkflowPlan::compile(&source).unwrap();
    let mut worker = Worker::new();
    let report = plan
        .execute(WorkflowLimits::default(), &mut worker, &|| true)
        .unwrap();
    assert_eq!(
        report.jobs[0].steps[0].observation.stdout,
        b"$(touch injected)"
    );
    assert_eq!(
        report
            .jobs
            .iter()
            .find(|j| j.id == "package")
            .unwrap()
            .outcome,
        JobOutcome::Succeeded
    );
    assert_eq!(
        report
            .jobs
            .iter()
            .find(|j| j.id == "diagnose")
            .unwrap()
            .outcome,
        JobOutcome::Skipped
    );
    assert_eq!(worker.finished, 4);
}

#[test]
fn cancellation_between_variants_starts_no_later_process() {
    for policy in ["false", "true"] {
        let source = SOURCE.replace("fail-fast: false", &format!("fail-fast: {policy}"));
        let plan = WorkflowPlan::compile(&source).unwrap();
        let live = Arc::new(AtomicBool::new(true));
        let mut worker = Worker::new();
        worker.stop_after_first = Some(Arc::clone(&live));
        let report = plan
            .execute(WorkflowLimits::default(), &mut worker, &|| {
                live.load(Ordering::SeqCst)
            })
            .unwrap();
        assert_eq!(worker.started, ["build__matrix_000"]);
        assert_eq!(worker.finished, 1);
        assert!(
            report.jobs[1..]
                .iter()
                .all(|j| j.outcome == JobOutcome::Cancelled)
        );
    }
}

#[test]
fn aggregate_output_budget_does_not_reset_for_new_matrix_variants() {
    let source = SOURCE.replace("- bad", "- literal");
    let plan = WorkflowPlan::compile(&source).unwrap();
    let mut worker = Worker::new();
    let limits = WorkflowLimits {
        stream_bytes: 8,
        total_output_bytes: 12,
        ..WorkflowLimits::default()
    };
    let report = plan.execute(limits, &mut worker, &|| true).unwrap();
    let retained: usize = report
        .jobs
        .iter()
        .flat_map(|j| &j.steps)
        .map(|s| s.observation.stdout.len() + s.observation.stderr.len())
        .sum();
    assert!(retained <= 12);
    assert!(
        report
            .jobs
            .iter()
            .any(|j| j.outcome == JobOutcome::OutputLimit)
    );
    assert!(!report.succeeded());
    let mut permitted = Worker::new();
    let report = plan
        .execute(WorkflowLimits::default(), &mut permitted, &|| true)
        .unwrap();
    assert!(
        report.jobs[..3]
            .iter()
            .all(|j| j.outcome == JobOutcome::Succeeded)
    );
}

#[test]
fn script_interpolation_and_invalid_context_in_any_variant_fail_preflight() {
    assert!(
        WorkflowPlan::compile(
            &SOURCE.replace("printf '%s' \"$MODE\"", "printf '${{ matrix.mode }}'")
        )
        .is_err()
    );
    let source = SOURCE.replace("- last", "- '${{ secrets.SECRET }}'");
    assert!(WorkflowPlan::compile(&source).is_err());
    let source = SOURCE.replace("- last", "- '../outside'").replace(
        "        env:\n          MODE: '${{ matrix.mode }}'",
        "        working-directory: '${{ matrix.mode }}'",
    );
    assert!(WorkflowPlan::compile(&source).is_err());
    assert!(WorkflowPlan::compile(SOURCE).is_ok());
}

#[test]
fn real_matrix_step_conditions_select_variant_commands_and_preserve_failures() {
    let source = r#"name: targeted matrix steps
on: workflow_dispatch
jobs:
  prepare:
    runs-on: fgit-trusted-local
    steps:
      - run: printf prepared
  build:
    needs: prepare
    runs-on: fgit-trusted-local
    strategy:
      fail-fast: false
      matrix:
        target: [desktop, server]
    steps:
      - if: matrix.target == 'server'
        run: printf 'server probe'; exit 7
      - if: matrix.target == 'desktop' && needs.prepare.result == 'success'
        run: printf 'desktop tests'
      - if: failure() && (matrix.target == 'server' && needs.prepare.result == 'success')
        run: printf 'server diagnostic'
      - if: matrix.target != 'desktop'
        run: exit 99
"#;
    let plan = WorkflowPlan::compile(source).unwrap();
    let mut worker = Worker::new();
    let report = plan
        .execute(WorkflowLimits::default(), &mut worker, &|| true)
        .unwrap();
    let desktop = &report.jobs[1];
    assert_eq!(desktop.outcome, JobOutcome::Succeeded);
    assert_eq!(desktop.steps.len(), 1);
    assert_eq!(desktop.steps[0].observation.stdout, b"desktop tests");
    let server = &report.jobs[2];
    assert_eq!(server.outcome, JobOutcome::Failed);
    assert_eq!(server.steps.len(), 2);
    assert_eq!(server.steps[0].observation.exit_code, Some(7));
    assert_eq!(server.steps[0].observation.stdout, b"server probe");
    assert_eq!(server.steps[1].observation.stdout, b"server diagnostic");
    assert_eq!(worker.finished, 3);
}
