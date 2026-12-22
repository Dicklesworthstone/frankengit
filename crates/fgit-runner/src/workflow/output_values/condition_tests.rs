//! Exercise the production scheduler, including workspace admission and the
//! existing capture-normalization boundary, rather than a predicate mock.
use super::*;

fn conditioned_job(condition: &str) -> String {
    SOURCE.replace(
        "    needs: build\n",
        &format!("    needs: build\n    if: {condition}\n"),
    )
}

fn failed_output() -> StepExecution {
    let mut reply = produced("must not escape a failed producer");
    reply.observation.outcome = StepOutcome::Failed;
    reply.observation.exit_code = Some(7);
    reply
}

#[test]
fn dependency_output_predicates_select_workspaces_using_exact_literal_values() {
    for (condition, expected) in [
        ("needs.build.outputs.version == 'VéR; $HOME'", true),
        ("${{ needs.build.outputs.version != 'VéR; $HOME' }}", false),
        ("needs.build.outputs.version == 'vér; $HOME'", false),
        ("needs.build.outputs.version != 'vér; $HOME'", true),
    ] {
        let mut worker = Executor::new(produced("VéR; $HOME"));
        let report = run(&conditioned_job(condition), &mut worker, 65536);
        assert_eq!(worker.started.len(), if expected { 2 } else { 1 });
        assert_eq!(worker.closed.len(), worker.started.len());
        assert_eq!(
            report.jobs[1].outcome,
            if expected {
                JobOutcome::Succeeded
            } else {
                JobOutcome::Skipped
            },
            "{condition}",
        );
        assert_eq!(report.jobs[1].steps.len(), usize::from(expected));
    }
}

#[test]
fn unavailable_dependency_output_refuses_before_workspace_but_false_guard_skips_lookup() {
    for (condition, expected) in [
        ("needs.build.outputs.version != ''", JobOutcome::Skipped),
        (
            "always() && needs.build.outputs.version != ''",
            JobOutcome::Refused,
        ),
        (
            "failure() && needs.build.outputs.version == ''",
            JobOutcome::Refused,
        ),
    ] {
        let mut worker = Executor::new(failed_output());
        let report = run(&conditioned_job(condition), &mut worker, 65536);
        assert_eq!(worker.started, ["build"]);
        assert_eq!(worker.scripts, ["emit"]);
        assert_eq!(worker.closed, [false]);
        assert_eq!(report.jobs[0].outcome, JobOutcome::Failed);
        assert_eq!(report.jobs[1].outcome, expected);
        assert!(report.jobs[1].steps.is_empty());
        assert_eq!(
            report.jobs[1].failure.is_some(),
            expected == JobOutcome::Refused
        );
    }
}

#[test]
fn earlier_step_outputs_are_literal_branch_inputs_without_creating_environment_bindings() {
    let source = "name: step predicates\non: push\njobs:\n  build:\n    runs-on: fgit-trusted-local\n    steps:\n      - id: emit\n        run: emit\n      - if: steps.emit.outputs.version == 'VéR; $HOME'\n        run: selected\n      - if: steps.emit.outputs.version != 'VéR; $HOME'\n        run: suppressed\n";
    let mut worker = Executor::new(produced("VéR; $HOME"));
    let report = run(source, &mut worker, 65536);
    assert_eq!(worker.scripts, ["emit", "selected"]);
    assert!(
        worker
            .contexts
            .iter()
            .all(|context| context.environment().is_empty())
    );
    assert!(report.succeeded());
    assert_eq!(
        report.jobs[0]
            .steps
            .iter()
            .map(|step| step.index)
            .collect::<Vec<_>>(),
        [0, 1]
    );
}

#[test]
fn skipped_named_steps_have_status_without_fabricating_observations() {
    let source = "name: skipped status\non: push\njobs:\n  build:\n    runs-on: fgit-trusted-local\n    steps:\n      - id: emit\n        if: failure()\n        run: suppressed\n      - if: steps.emit.outcome == 'skipped'\n        run: skipped-outcome\n      - if: steps.emit.conclusion == 'skipped'\n        run: skipped-conclusion\n";
    let mut worker = Executor::new(StepExecution {
        observation: observed(),
        outputs: None,
        process_usage: crate::workflow::StepProcessUsage::default(),
    });
    let report = run(source, &mut worker, 65536);
    assert_eq!(worker.scripts, ["skipped-outcome", "skipped-conclusion"]);
    assert!(report.succeeded());
    assert_eq!(
        report.jobs[0]
            .steps
            .iter()
            .map(|step| step.index)
            .collect::<Vec<_>>(),
        [1, 2]
    );
    assert!(report.jobs[0].steps.iter().all(|step| step.id.is_none()));
}

#[test]
fn continued_failure_exposes_raw_outcome_and_successful_conclusion_but_no_outputs() {
    let source = "name: continued status\non: push\njobs:\n  build:\n    runs-on: fgit-trusted-local\n    steps:\n      - id: emit\n        continue-on-error: true\n        run: emit\n      - if: steps.emit.outcome == 'failure'\n        run: raw-failure\n      - if: steps.emit.conclusion == 'success'\n        run: accepted-conclusion\n      - if: steps.emit.outputs.version != ''\n        run: forbidden-output\n";
    let mut worker = Executor::new(failed_output());
    let report = run(source, &mut worker, 65536);
    assert_eq!(
        worker.scripts,
        ["emit", "raw-failure", "accepted-conclusion"]
    );
    assert_eq!(worker.closed, [false]);
    assert_eq!(report.jobs[0].outcome, JobOutcome::Refused);
    assert_eq!(
        report.jobs[0].steps[0].observation.outcome,
        StepOutcome::Failed
    );
    assert!(report.jobs[0].steps[0].outcome_tolerated);
    assert!(
        report.jobs[0].steps[0]
            .outputs
            .as_ref()
            .unwrap()
            .values
            .is_empty()
    );
}

#[test]
fn false_step_guard_does_not_resolve_a_missing_output_or_erase_required_failure() {
    let source = "name: failed guard\non: push\njobs:\n  build:\n    runs-on: fgit-trusted-local\n    steps:\n      - id: emit\n        run: emit\n      - if: steps.emit.outputs.version != ''\n        run: forbidden-output\n      - if: failure() && steps.emit.outcome == 'failure'\n        run: diagnose\n";
    let mut worker = Executor::new(failed_output());
    let report = run(source, &mut worker, 65536);
    assert_eq!(worker.scripts, ["emit", "diagnose"]);
    assert_eq!(report.jobs[0].outcome, JobOutcome::Failed);
    assert!(report.jobs[0].failure.is_none());
}

#[test]
fn exact_dependency_results_can_select_diagnostics_without_turning_failure_green() {
    let source = conditioned_job("failure() && needs.build.result == 'failure'").replace(
        "    env:\n      VERSION: '${{ needs.build.outputs.version }}'\n",
        "",
    );
    let mut worker = Executor::new(failed_output());
    let report = run(&source, &mut worker, 65536);
    assert_eq!(worker.started, ["build", "package"]);
    assert_eq!(worker.scripts, ["emit", "consume"]);
    assert_eq!(report.jobs[0].outcome, JobOutcome::Failed);
    assert_eq!(report.jobs[1].outcome, JobOutcome::Succeeded);
    assert!(!report.succeeded());
}

#[test]
fn always_predicates_cannot_resume_cancelled_or_uncontained_execution() {
    let source = conditioned_job("always() && needs.build.result != 'success'");
    for outcome in [StepOutcome::Cancelled, StepOutcome::ContainmentFailure] {
        let mut reply = failed_output();
        reply.observation.outcome = outcome;
        reply.observation.retain_workspace = outcome == StepOutcome::ContainmentFailure;
        let mut worker = Executor::new(reply);
        let report = run(&source, &mut worker, 65536);
        assert_eq!(worker.started, ["build"]);
        assert_eq!(worker.scripts, ["emit"]);
        assert_eq!(report.jobs[1].outcome, JobOutcome::Cancelled);
    }
}

#[test]
fn refused_dependency_is_not_an_ordinary_failure_for_always_predicates() {
    let source = conditioned_job("always() && needs.build.result != 'success'");
    let mut worker = Executor::new(produced("value"));
    worker.refuse_logs = true;
    let report = run(&source, &mut worker, 65536);
    assert_eq!(worker.started, ["build"]);
    assert_eq!(report.jobs[0].outcome, JobOutcome::Refused);
    assert_eq!(report.jobs[1].outcome, JobOutcome::Skipped);
}

#[test]
fn result_only_predicate_cannot_revive_work_after_a_caller_cancellation_rebounds() {
    struct Rebound<'a> {
        live: &'a Cell<bool>,
        calls: usize,
    }
    impl WorkflowExecutor for Rebound<'_> {
        fn begin_job(
            &mut self,
            _: usize,
            _: &Job,
            _: &dyn Fn() -> bool,
        ) -> Result<(), WorkerFailure> {
            Ok(())
        }

        fn finish_job(&mut self, _: bool) -> Result<(), WorkerFailure> {
            Ok(())
        }

        fn execute_step(
            &mut self,
            _: usize,
            _: &str,
            _: StepLimits,
            live: &dyn Fn() -> bool,
        ) -> Result<StepObservation, WorkerFailure> {
            self.calls += 1;
            self.live.set(false);
            assert!(!live());
            self.live.set(true);
            Ok(observed())
        }
    }
    let source = "name: sticky predicate cancellation\non: push\njobs:\n  build:\n    runs-on: fgit-trusted-local\n    steps:\n      - run: build\n  package:\n    needs: build\n    runs-on: fgit-trusted-local\n    if: always() && needs.build.result == 'success'\n    steps:\n      - run: forbidden\n";
    let plan = WorkflowPlan::compile(source).unwrap();
    assert!(!plan.graph().has_deadlines());
    assert!(!plan.graph().has_output_values());
    let live = Cell::new(true);
    let mut worker = Rebound {
        live: &live,
        calls: 0,
    };
    let report = plan
        .execute(WorkflowLimits::default(), &mut worker, &|| live.get())
        .unwrap();
    assert_eq!(worker.calls, 1);
    assert_eq!(report.jobs[0].outcome, JobOutcome::Cancelled);
    assert_eq!(report.jobs[1].outcome, JobOutcome::Cancelled);
    assert!(report.jobs[1].steps.is_empty());
}

#[test]
fn compound_jobs_short_circuit_unavailable_outputs_without_weakening_status_gates() {
    let result = "needs.build.result == 'failure'";
    let absent = "needs.build.outputs.version != ''";
    let success = "needs.build.result == 'success'";
    for (condition, expected) in [
        (
            format!("always() && ({result} || {absent})"),
            JobOutcome::Succeeded,
        ),
        (
            format!("always() && ({success} && {absent})"),
            JobOutcome::Skipped,
        ),
        (
            format!("always() && ({success} || {absent})"),
            JobOutcome::Refused,
        ),
        (
            format!("always() && ({result} || {success} && {absent})"),
            JobOutcome::Succeeded,
        ),
        (format!("{result} || {absent}"), JobOutcome::Skipped),
    ] {
        let source = conditioned_job(&condition).replace(
            "    env:\n      VERSION: '${{ needs.build.outputs.version }}'\n",
            "",
        );
        let mut worker = Executor::new(failed_output());
        let report = run(&source, &mut worker, 65536);
        assert_eq!(report.jobs[1].outcome, expected, "{condition}");
        assert_eq!(
            worker.started.len(),
            1 + usize::from(expected == JobOutcome::Succeeded)
        );
        assert!(!report.succeeded());
    }
}

#[test]
fn compound_step_selects_actual_command_from_prior_step_outcome_and_output() {
    let source = "name: steps\non: push\njobs:\n  build:\n    runs-on: fgit-trusted-local\n    steps:\n      - id: emit\n        run: emit\n      - if: steps.emit.outcome == 'failure' || steps.emit.conclusion == 'success' && steps.emit.outputs.version == 'ready'\n        run: release\n";
    for (value, selected) in [("ready", true), ("preview", false)] {
        let mut worker = Executor::new(produced(value));
        let report = run(source, &mut worker, 65536);
        assert_eq!(report.jobs[0].outcome, JobOutcome::Succeeded);
        assert_eq!(
            worker.scripts,
            if selected {
                vec!["emit", "release"]
            } else {
                vec!["emit"]
            }
        );
    }
}

#[test]
fn matrix_variants_short_circuit_outputs_from_steps_skipped_in_their_row() {
    let source = "name: conditional packaging
on: push
jobs:
  package:
    runs-on: fgit-trusted-local
    strategy:
      matrix:
        mode: [release, debug]
    steps:
      - id: emit
        if: matrix.mode == 'release'
        run: emit
      - if: matrix.mode != 'release' && steps.emit.conclusion == 'skipped'
        run: debug-package
      - if: matrix.mode == 'release' && steps.emit.outputs.version == 'ready'
        run: release-package
";
    let mut worker = Executor::new(produced("ready"));
    let report = run(source, &mut worker, 65536);
    assert!(report.succeeded());
    assert_eq!(worker.scripts, ["emit", "release-package", "debug-package"]);
}
