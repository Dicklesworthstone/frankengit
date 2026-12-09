#![forbid(unsafe_code)]
#![cfg(target_os = "linux")]
//! Matrix-result conditions through the native trusted process adapter. These
//! tests execute shell builtins in real private workspaces; they do not supply
//! fabricated command outcomes or claim a native publication/containment gate.

use fgit_runner::coordinator::{
    CheckRunConclusion, CheckRunStatus, CoordinatorLimits, TriggerContext, WorkflowCoordinator,
};
use fgit_runner::workflow::{
    JobOutcome, JobReport, StepContext, StepLimits, StepObservation, StepOutcome, WorkerFailure,
    WorkflowExecutor, WorkflowJob, WorkflowLimits, WorkflowPlan, WorkflowReport,
    run_trusted_step_with_context,
};
use fgit_runner::{Commitment, ResourceCeilings};
use fgit_types::{GitOid, GitOidSha1, RepositoryId, TenantId};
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
    current: Option<(String, PathBuf)>,
    started: Vec<String>,
    closed: Vec<String>,
    observed: Vec<String>,
    cancel_after: Option<(String, Arc<AtomicBool>)>,
}

impl Worker {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "fg-matrix-results-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        Self {
            root,
            current: None,
            started: Vec::new(),
            closed: Vec::new(),
            observed: Vec::new(),
            cancel_after: None,
        }
    }

    fn assert_closed(&self, report: &WorkflowReport) {
        assert!(self.current.is_none());
        assert_eq!(self.started, self.closed);
        assert_eq!(
            self.observed,
            report
                .jobs
                .iter()
                .map(|job| job.id.clone())
                .collect::<Vec<_>>()
        );
        assert!(fs::read_dir(&self.root).unwrap().next().is_none());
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
        assert_eq!(self.started, self.closed);
        for need in &job.needs {
            assert!(
                self.observed.contains(need),
                "{} started before {need} had a closed terminal observation",
                job.id
            );
        }
        let directory = self.root.join(format!("job-{index}"));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        self.current = Some((job.id.clone(), directory));
        self.started.push(job.id.clone());
        Ok(())
    }

    fn execute_step(
        &mut self,
        index: usize,
        script: &str,
        limits: StepLimits,
        live: &dyn Fn() -> bool,
    ) -> Result<StepObservation, WorkerFailure> {
        self.execute_step_with_context(index, script, &StepContext::default(), limits, live)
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
        let (_, directory) = self.current.as_ref().unwrap();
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
            &capture("stdout"),
            &capture("stderr"),
            live,
        )
    }

    fn finish_job(&mut self, retain: bool) -> Result<(), WorkerFailure> {
        let (id, directory) = self.current.take().unwrap();
        // These cases use ordinary completed builtin commands and cancellation
        // between jobs. No fixture may hide a retained process obligation.
        assert!(!retain, "unexpected retention for {id}");
        fs::remove_dir_all(directory).unwrap();
        self.closed.push(id);
        Ok(())
    }

    fn observe_job(&mut self, report: &JobReport) {
        assert!(self.current.is_none());
        self.observed.push(report.id.clone());
        if let Some((job, live)) = &self.cancel_after
            && job == &report.id
        {
            live.store(false, Ordering::SeqCst);
        }
    }
}

fn execute(source: &str) -> (Worker, WorkflowReport) {
    let plan = WorkflowPlan::compile(source).unwrap();
    let mut worker = Worker::new();
    let report = plan
        .execute(WorkflowLimits::default(), &mut worker, &|| true)
        .unwrap();
    worker.assert_closed(&report);
    (worker, report)
}

fn job<'a>(report: &'a WorkflowReport, id: &str) -> &'a JobReport {
    report.jobs.iter().find(|job| job.id == id).unwrap()
}

fn stdout(report: &WorkflowReport, id: &str) -> Vec<u8> {
    job(report, id)
        .steps
        .iter()
        .flat_map(|step| step.observation.stdout.iter().copied())
        .collect()
}

const SOURCE: &str = r#"name: matrix result processes
on: workflow_dispatch
jobs:
  build:
    runs-on: fgit-trusted-local
    strategy:
      fail-fast: false
      matrix:
        mode: [first, bad, last]
    steps:
      - run: test ! -e state; printf '%s' "$MODE" > state; printf '%s' "$MODE"; test "$MODE" != bad
        env:
          MODE: '${{ matrix.mode }}'
      - run: test -f state; test -z "${MODE+x}"
  diagnose:
    runs-on: fgit-trusted-local
    needs: build
    if: failure() && needs.build.result == 'failure'
    steps:
      - if: needs.build.result == 'failure'
        run: printf 'diagnostic:failure'
      - if: needs.build.result == 'success'
        run: exit 99
      - if: needs.build.result != 'success'
        run: printf ':closed'
  package:
    runs-on: fgit-trusted-local
    needs: build
    if: needs.build.result == 'success'
    steps:
      - if: needs.build.result == 'success'
        run: printf 'package:success'
      - if: needs.build.result != 'success'
        run: exit 99
  skipped-diagnostic:
    runs-on: fgit-trusted-local
    needs: build
    if: always() && needs.build.result == 'skipped'
    steps:
      - if: needs.build.result == 'skipped'
        run: printf 'group:skipped'
"#;

#[test]
fn successful_group_releases_real_job_and_step_commands_after_all_workspaces_close() {
    let source = SOURCE.replace("[first, bad, last]", "[first, good, last]");
    let (worker, report) = execute(&source);
    assert_eq!(
        worker.started,
        [
            "build__matrix_000",
            "build__matrix_001",
            "build__matrix_002",
            "package"
        ]
    );
    for (id, expected) in [
        ("build__matrix_000", b"first".as_slice()),
        ("build__matrix_001", b"good".as_slice()),
        ("build__matrix_002", b"last".as_slice()),
    ] {
        assert_eq!(job(&report, id).outcome, JobOutcome::Succeeded);
        assert_eq!(job(&report, id).steps.len(), 2);
        assert_eq!(stdout(&report, id), expected);
    }
    assert_eq!(job(&report, "package").outcome, JobOutcome::Succeeded);
    assert_eq!(job(&report, "package").steps.len(), 1);
    assert_eq!(stdout(&report, "package"), b"package:success");
    for id in ["diagnose", "skipped-diagnostic"] {
        assert_eq!(job(&report, id).outcome, JobOutcome::Skipped);
        assert!(job(&report, id).steps.is_empty());
    }
    assert_eq!(report.jobs.len(), 6, "group values are not synthetic jobs");
}

#[test]
fn real_failure_dominates_success_and_fail_fast_skips_without_erasing_diagnostics() {
    for (policy, last) in [
        ("      fail-fast: false\n", JobOutcome::Succeeded),
        ("      fail-fast: true\n", JobOutcome::Skipped),
        ("", JobOutcome::Skipped),
    ] {
        let source = SOURCE.replace("      fail-fast: false\n", policy);
        let (worker, report) = execute(&source);
        assert_eq!(
            job(&report, "build__matrix_000").outcome,
            JobOutcome::Succeeded
        );
        assert_eq!(job(&report, "build__matrix_002").outcome, last);
        let failed = job(&report, "build__matrix_001");
        assert_eq!(failed.outcome, JobOutcome::Failed);
        assert_eq!(failed.steps.len(), 1);
        assert_eq!(failed.steps[0].observation.outcome, StepOutcome::Failed);
        assert_eq!(failed.steps[0].observation.exit_code, Some(1));
        assert_eq!(failed.steps[0].observation.stdout, b"bad");
        assert!(failed.steps[0].observation.output_complete);
        assert!(!failed.steps[0].observation.retain_workspace);
        assert_eq!(job(&report, "diagnose").outcome, JobOutcome::Succeeded);
        assert_eq!(job(&report, "diagnose").steps.len(), 2);
        assert_eq!(stdout(&report, "diagnose"), b"diagnostic:failure:closed");
        assert_eq!(worker.started.last().unwrap(), "diagnose");
        assert_eq!(
            worker.started.iter().any(|id| id == "build__matrix_002"),
            last == JobOutcome::Succeeded
        );
        for id in ["package", "skipped-diagnostic"] {
            assert_eq!(job(&report, id).outcome, JobOutcome::Skipped);
            assert!(job(&report, id).steps.is_empty());
        }
    }
}

#[test]
fn an_entire_condition_skipped_group_has_a_result_without_fabricating_processes() {
    let source = SOURCE.replace("  build:\n", "  build:\n    if: failure()\n");
    let (worker, report) = execute(&source);
    assert_eq!(worker.started, ["skipped-diagnostic"]);
    for id in [
        "build__matrix_000",
        "build__matrix_001",
        "build__matrix_002",
    ] {
        let skipped = job(&report, id);
        assert_eq!(skipped.outcome, JobOutcome::Skipped);
        assert!(skipped.steps.is_empty());
        assert!(skipped.failure.is_none());
    }
    assert_eq!(job(&report, "diagnose").outcome, JobOutcome::Skipped);
    assert_eq!(job(&report, "package").outcome, JobOutcome::Skipped);
    assert_eq!(
        job(&report, "skipped-diagnostic").outcome,
        JobOutcome::Succeeded
    );
    assert_eq!(stdout(&report, "skipped-diagnostic"), b"group:skipped");
}

#[test]
fn tolerated_command_failure_remains_evidence_while_the_complete_group_succeeds() {
    let source = SOURCE.replace(
        "      - run: test ! -e state",
        "      - continue-on-error: true\n        run: test ! -e state",
    );
    let (worker, report) = execute(&source);
    let optional = job(&report, "build__matrix_001");
    assert_eq!(optional.outcome, JobOutcome::Succeeded);
    assert_eq!(optional.steps.len(), 2);
    assert!(optional.steps[0].outcome_tolerated);
    assert_eq!(optional.steps[0].observation.outcome, StepOutcome::Failed);
    assert_eq!(optional.steps[0].observation.exit_code, Some(1));
    assert_eq!(optional.steps[0].observation.stdout, b"bad");
    assert_eq!(
        optional.steps[1].observation.outcome,
        StepOutcome::Succeeded
    );
    assert_eq!(job(&report, "package").outcome, JobOutcome::Succeeded);
    assert_eq!(stdout(&report, "package"), b"package:success");
    assert_eq!(job(&report, "diagnose").outcome, JobOutcome::Skipped);
    assert_eq!(worker.started.len(), 4);
}

#[test]
fn skipped_steps_do_not_turn_a_successfully_closed_variant_into_a_skipped_job() {
    let source = r#"name: selected commands
on: workflow_dispatch
jobs:
  build:
    runs-on: fgit-trusted-local
    strategy:
      matrix:
        target: [desktop, server]
    steps:
      - if: matrix.target == 'desktop'
        run: printf desktop
  package:
    runs-on: fgit-trusted-local
    needs: build
    if: needs.build.result == 'success'
    steps:
      - run: printf packaged
"#;
    let (worker, report) = execute(source);
    assert_eq!(
        job(&report, "build__matrix_000").outcome,
        JobOutcome::Succeeded
    );
    assert_eq!(stdout(&report, "build__matrix_000"), b"desktop");
    assert_eq!(
        job(&report, "build__matrix_001").outcome,
        JobOutcome::Succeeded
    );
    assert!(job(&report, "build__matrix_001").steps.is_empty());
    assert_eq!(job(&report, "package").outcome, JobOutcome::Succeeded);
    assert_eq!(stdout(&report, "package"), b"packaged");
    assert_eq!(worker.started.len(), 3);
}

#[test]
fn independent_matrix_groups_keep_distinct_results_in_compound_job_and_step_conditions() {
    let source = r#"name: independent matrix results
on: workflow_dispatch
jobs:
  build:
    runs-on: fgit-trusted-local
    strategy:
      matrix:
        mode: [bad, last]
    steps:
      - run: printf '%s' "$MODE"; test "$MODE" != bad
        env:
          MODE: '${{ matrix.mode }}'
  build_extra:
    runs-on: fgit-trusted-local
    strategy:
      matrix:
        target: [one, two]
    steps:
      - run: printf '%s' "$TARGET"
        env:
          TARGET: '${{ matrix.target }}'
  report:
    runs-on: fgit-trusted-local
    needs: [build, build_extra]
    if: always() && (needs.build.result == 'failure' && needs.build_extra.result == 'success')
    steps:
      - if: needs.build.result == 'failure' && needs.build_extra.result != 'failure'
        run: printf 'distinct:failure:success'
      - if: needs.build_extra.result != 'success'
        run: exit 99
  wrong:
    runs-on: fgit-trusted-local
    needs: [build, build_extra]
    if: always() && (needs.build.result == 'success' || needs.build_extra.result == 'failure')
    steps:
      - run: exit 99
"#;
    let (worker, report) = execute(source);
    assert_eq!(
        job(&report, "build__matrix_000").outcome,
        JobOutcome::Failed
    );
    assert_eq!(
        job(&report, "build__matrix_001").outcome,
        JobOutcome::Skipped
    );
    for (id, output) in [
        ("build_extra__matrix_000", b"one".as_slice()),
        ("build_extra__matrix_001", b"two".as_slice()),
    ] {
        assert_eq!(job(&report, id).outcome, JobOutcome::Succeeded);
        assert_eq!(stdout(&report, id), output);
    }
    assert_eq!(job(&report, "report").outcome, JobOutcome::Succeeded);
    assert_eq!(stdout(&report, "report"), b"distinct:failure:success");
    assert_eq!(job(&report, "wrong").outcome, JobOutcome::Skipped);
    assert_eq!(worker.started.len(), 4);
}

#[test]
fn a_declared_nonmatrix_job_with_a_variant_looking_name_cannot_poison_the_group() {
    let source = format!(
        "{}  build__matrix_999:\n    runs-on: fgit-trusted-local\n    steps:\n      - run: printf unrelated; exit 19\n",
        SOURCE.replace("[first, bad, last]", "[first, good, last]")
    );
    let (worker, report) = execute(&source);
    let unrelated = job(&report, "build__matrix_999");
    assert_eq!(unrelated.outcome, JobOutcome::Failed);
    assert_eq!(unrelated.steps[0].observation.exit_code, Some(19));
    assert_eq!(job(&report, "package").outcome, JobOutcome::Succeeded);
    assert_eq!(stdout(&report, "package"), b"package:success");
    assert_eq!(job(&report, "diagnose").outcome, JobOutcome::Skipped);
    assert_eq!(worker.started.len(), 5);
    assert_eq!(report.jobs.len(), 7);
}

#[test]
fn each_dependent_matrix_variant_can_select_the_complete_upstream_group_result() {
    let source = SOURCE
        .replace("[first, bad, last]", "[first, good, last]")
        .replace(
            "  package:\n    runs-on: fgit-trusted-local\n",
            "  package:\n    runs-on: fgit-trusted-local\n    strategy:\n      matrix:\n        target: [desktop, server]\n",
        )
        .replace(
            "      - if: needs.build.result == 'success'\n        run: printf 'package:success'",
            "      - if: needs.build.result == 'success' && matrix.target == 'desktop'\n        run: printf desktop\n      - if: needs.build.result == 'success' && matrix.target == 'server'\n        run: printf server",
        );
    let (worker, report) = execute(&source);
    for (id, expected) in [
        ("package__matrix_000", b"desktop".as_slice()),
        ("package__matrix_001", b"server".as_slice()),
    ] {
        assert_eq!(job(&report, id).outcome, JobOutcome::Succeeded);
        assert_eq!(job(&report, id).steps.len(), 1);
        assert_eq!(stdout(&report, id), expected);
    }
    assert_eq!(worker.started.len(), 5);
    assert_eq!(report.jobs.len(), 7);
}

#[test]
fn caller_cancellation_before_or_after_group_completion_cannot_enable_result_conditions() {
    let source = format!(
        "{}  cancellation-handler:\n    runs-on: fgit-trusted-local\n    needs: build\n    if: always() && needs.build.result == 'cancelled'\n    steps:\n      - run: exit 99\n",
        SOURCE
            .replace("[first, bad, last]", "[first, good, last]")
            .replace(
                "    if: needs.build.result == 'success'\n",
                "    if: always() && needs.build.result == 'success'\n",
            )
    );
    for (stop, count) in [("build__matrix_000", 1), ("build__matrix_002", 3)] {
        let plan = WorkflowPlan::compile(&source).unwrap();
        let live = Arc::new(AtomicBool::new(true));
        let mut worker = Worker::new();
        worker.cancel_after = Some((stop.to_owned(), Arc::clone(&live)));
        let report = plan
            .execute(WorkflowLimits::default(), &mut worker, &|| {
                live.load(Ordering::SeqCst)
            })
            .unwrap();
        worker.assert_closed(&report);
        assert_eq!(worker.started.len(), count);
        assert_eq!(worker.started.last().unwrap(), stop);
        for completed in &worker.started {
            assert_eq!(job(&report, completed).outcome, JobOutcome::Succeeded);
        }
        for unstarted in report
            .jobs
            .iter()
            .filter(|job| !worker.started.contains(&job.id))
        {
            assert_eq!(unstarted.outcome, JobOutcome::Cancelled);
            assert!(unstarted.steps.is_empty());
        }
        assert!(!report.succeeded());
    }
}

#[test]
fn coordinated_real_processes_use_the_same_group_result_for_independent_admission() {
    let source = SOURCE
        .replace("on: workflow_dispatch", "on: push")
        .replace("      fail-fast: false\n", "      fail-fast: true\n");
    let mut coordinator = WorkflowCoordinator::new(
        CoordinatorLimits::default(),
        ResourceCeilings::new(
            100_000,
            512 * 1024 * 1024,
            1024 * 1024 * 1024,
            0,
            16,
            60_000,
        )
        .unwrap(),
        4,
    )
    .unwrap();
    let mut prepared = coordinator
        .enqueue_trusted_workflow(
            TenantId::from_bytes([1; 16]),
            RepositoryId::from_bytes([2; 16]),
            Commitment::of_bytes(b"matrix-results-head"),
            GitOid::Sha1(GitOidSha1::from_bytes([3; 20])),
            WorkflowPlan::compile(&source).unwrap(),
            WorkflowLimits::default(),
            TriggerContext::trusted_push("matrix-results-test"),
            1,
            100,
        )
        .unwrap();
    let run_id = prepared.run_id();
    assert_eq!(
        coordinator.eligible_jobs(run_id).unwrap(),
        [
            "build__matrix_000",
            "build__matrix_001",
            "build__matrix_002"
        ]
    );
    let mut worker = Worker::new();
    let receipt = coordinator
        .execute_trusted_workflow(&mut prepared, &mut worker, 200, &|| true)
        .unwrap();
    let original = receipt.commitment();
    assert_eq!(receipt.run_id(), run_id);
    assert!(receipt.job_commitment("build").is_none());
    let report = receipt.report();
    worker.assert_closed(report);
    assert_eq!(job(report, "build__matrix_001").outcome, JobOutcome::Failed);
    assert_eq!(
        job(report, "build__matrix_001").steps[0]
            .observation
            .exit_code,
        Some(1)
    );
    assert_eq!(
        job(report, "build__matrix_002").outcome,
        JobOutcome::Skipped
    );
    assert_eq!(job(report, "diagnose").outcome, JobOutcome::Succeeded);
    assert_eq!(stdout(report, "diagnose"), b"diagnostic:failure:closed");
    assert_eq!(job(report, "package").outcome, JobOutcome::Skipped);
    assert_eq!(
        worker.started,
        ["build__matrix_000", "build__matrix_001", "diagnose"]
    );
    assert!(coordinator.eligible_jobs(run_id).unwrap().is_empty());

    // The public coordinator retains the settled result. A repeated call may
    // observe it, but cannot reopen the matrix or run the diagnostics twice.
    let repeated = coordinator
        .execute_trusted_workflow(&mut prepared, &mut worker, 300, &|| false)
        .unwrap();
    assert_eq!(repeated.commitment(), original);
    worker.assert_closed(repeated.report());
    assert_eq!(worker.started.len(), 3);
    assert_eq!(coordinator.obligations().workflow_scopes_opened, 3);
    assert_eq!(coordinator.obligations().workflow_scopes_closed, 3);
    let facts = coordinator.drain_check_facts();
    let completed = facts
        .iter()
        .filter(|fact| fact.status == CheckRunStatus::Completed)
        .collect::<Vec<_>>();
    assert_eq!(completed.len(), 6);
    assert!(completed.iter().all(|fact| fact.job_id != "build"));
    let diagnostic = completed
        .iter()
        .find(|fact| fact.job_id == "diagnose")
        .unwrap();
    assert_eq!(
        diagnostic.conclusion,
        Some(CheckRunConclusion::ActionRequired)
    );
    assert!(
        completed
            .iter()
            .all(|fact| fact.conclusion != Some(CheckRunConclusion::Success)),
        "local process observations cannot manufacture canonical green checks"
    );
    coordinator.verify_quiescence().unwrap();
}
