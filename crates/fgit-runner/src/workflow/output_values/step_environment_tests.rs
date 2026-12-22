//! Same-job dataflow through the real scheduler. Process custody is covered by
//! the Linux process boundary tests and the node's native workflow campaign.
use super::*;

const LOCAL: &str = "name: local outputs\non: push\njobs:\n  build:\n    runs-on: fgit-trusted-local\n    steps:\n      - id: emit\n        run: emit\n      - run: consume\n        env:\n          VERSION: '${{ steps.emit.outputs.version }}'\n";

fn unnamed() -> StepExecution {
    StepExecution {
        observation: observed(),
        outputs: None,
        process_usage: crate::workflow::StepProcessUsage::default(),
    }
}

#[test]
fn later_steps_consume_local_values_without_requiring_job_exports() {
    for value in [
        "",
        "v1; $(touch forbidden) ${{ steps.evil.outputs.value }}\n雪",
    ] {
        let mut worker = Executor::new(produced(value));
        let report = run(LOCAL, &mut worker, 65536);
        assert!(report.succeeded());
        assert_eq!(worker.scripts, ["emit", "consume"]);
        assert_eq!(worker.contexts[1].environment()["VERSION"], value);
        assert!(worker.contexts[1].step_environment().is_empty());
        assert!(worker.contexts[1].needs_environment().is_empty());
        assert!(report.jobs[0].output_values.as_ref().unwrap().is_empty());
        assert_eq!(
            report.jobs[0].steps[0]
                .outputs
                .as_ref()
                .unwrap()
                .values
                .get("version"),
            Some(value)
        );
        assert_eq!(worker.captures[1], None);
        assert_eq!(worker.closed, [false]);
        assert!(report.to_json().starts_with("{\"schema_version\":4,"));
    }
}

#[test]
fn chained_steps_and_dependency_outputs_bind_distinct_sources_in_the_same_context() {
    let source = SOURCE.replace(
        "      - run: consume\n",
        "      - id: local\n        run: local\n      - id: combined\n        run: consume\n        env:\n          LOCAL: '${{ steps.local.outputs.version }}'\n      - run: last\n        env:\n          LOCAL: '${{ steps.local.outputs.version }}'\n          COMBINED: '${{ steps.combined.outputs.version }}'\n",
    );
    let mut worker = Executor::new(produced("dependency"));
    worker.replies.push_back(Ok(produced("local")));
    worker.replies.push_back(Ok(produced("combined")));
    let report = run(&source, &mut worker, 65536);
    assert!(report.succeeded());
    assert_eq!(worker.scripts, ["emit", "local", "consume", "last"]);
    assert_eq!(worker.contexts[2].environment()["VERSION"], "dependency");
    assert_eq!(worker.contexts[2].environment()["LOCAL"], "local");
    assert_eq!(worker.contexts[3].environment()["VERSION"], "dependency");
    assert_eq!(worker.contexts[3].environment()["LOCAL"], "local");
    assert_eq!(worker.contexts[3].environment()["COMBINED"], "combined");
    for context in &worker.contexts {
        assert!(context.needs_environment().is_empty());
        assert!(context.step_environment().is_empty());
    }
}

#[test]
fn missing_skipped_and_failed_producers_never_start_even_an_always_consumer() {
    let always = LOCAL.replace(
        "      - run: consume",
        "      - run: consume\n        if: always()",
    );
    let mut absent = produced("unused");
    absent.outputs.as_mut().unwrap().values = OutputValues::default();
    let mut worker = Executor::new(absent);
    let report = run(&always, &mut worker, 4096);
    assert_eq!(report.jobs[0].outcome, JobOutcome::Refused);
    assert_eq!(worker.scripts, ["emit"]);
    assert_eq!(worker.closed, [false]);

    let skipped = always.replace(
        "        run: emit",
        "        run: emit\n        if: failure()",
    );
    let mut worker = Executor::new(produced("unused"));
    let report = run(&skipped, &mut worker, 4096);
    assert_eq!(report.jobs[0].outcome, JobOutcome::Refused);
    assert!(worker.scripts.is_empty());

    for tolerate in [false, true] {
        let mut failed = produced("not-usable");
        failed.observation.outcome = StepOutcome::Failed;
        failed.observation.exit_code = Some(7);
        let source = if tolerate {
            always.replace(
                "        run: emit",
                "        run: emit\n        continue-on-error: true",
            )
        } else {
            always.clone()
        };
        let mut worker = Executor::new(failed);
        let report = run(&source, &mut worker, 4096);
        assert_eq!(report.jobs[0].outcome, JobOutcome::Refused);
        assert_eq!(worker.scripts, ["emit"]);
        assert_eq!(report.jobs[0].steps[0].outcome_tolerated, tolerate);
        assert!(
            report.jobs[0].steps[0]
                .outputs
                .as_ref()
                .unwrap()
                .values
                .is_empty()
        );
    }
}

#[test]
fn incomplete_interrupted_and_unsettled_observations_cannot_feed_later_steps() {
    for case in 0..7 {
        let mut first = produced("must-not-flow");
        match case {
            0 => first.observation.outcome = StepOutcome::Cancelled,
            1 => first.observation.outcome = StepOutcome::TimedOut,
            2 => first.observation.outcome = StepOutcome::OutputLimit,
            3 => first.observation.outcome = StepOutcome::ContainmentFailure,
            4 => first.observation.output_complete = false,
            5 => first.observation.retain_workspace = true,
            _ => first.outputs.as_mut().unwrap().captured_bytes = usize::MAX,
        }
        let mut worker = Executor::new(first);
        let report = run(LOCAL, &mut worker, 4096);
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
        assert_eq!(worker.closed, [matches!(case, 3 | 5)]);
    }
    let allowed = Rc::new(Cell::new(true));
    let mut worker = Executor::new(produced("must-not-flow"));
    worker.rebound = Some(allowed.clone());
    let report = WorkflowPlan::compile(LOCAL)
        .unwrap()
        .execute(WorkflowLimits::default(), &mut worker, &|| allowed.get())
        .unwrap();
    assert_eq!(report.jobs[0].outcome, JobOutcome::Cancelled);
    assert_eq!(worker.scripts, ["emit"]);
}

#[test]
fn each_matrix_instance_uses_only_its_own_observations() {
    let source = LOCAL.replace("  build:\n", "  build:\n    strategy:\n      fail-fast: false\n      matrix:\n        platform: [one, two]\n    env:\n      PLATFORM: '${{ matrix.platform }}'\n");
    for second_missing in [false, true] {
        let mut worker = Executor::new(produced("first"));
        worker.replies.push_back(Ok(unnamed()));
        let mut second = produced("second");
        if second_missing {
            second.outputs.as_mut().unwrap().values = OutputValues::default();
        }
        worker.replies.push_back(Ok(second));
        let report = run(&source, &mut worker, 65536);
        assert_eq!(report.jobs.len(), 2);
        assert_eq!(report.jobs[0].outcome, JobOutcome::Succeeded);
        assert_eq!(worker.contexts[1].environment()["PLATFORM"], "one");
        assert_eq!(worker.contexts[1].environment()["VERSION"], "first");
        if second_missing {
            assert_eq!(report.jobs[1].outcome, JobOutcome::Refused);
            assert_eq!(worker.scripts, ["emit", "consume", "emit"]);
        } else {
            assert_eq!(report.jobs[1].outcome, JobOutcome::Succeeded);
            assert_eq!(worker.contexts[3].environment()["PLATFORM"], "two");
            assert_eq!(worker.contexts[3].environment()["VERSION"], "second");
        }
    }
}

#[test]
fn combined_environment_limits_are_checked_before_the_consumer_executes() {
    let bindings = (0..8)
        .map(|n| format!("          K{n}: '${{{{ steps.emit.outputs.version }}}}'\n"))
        .collect::<String>();
    let source = LOCAL.replace(
        "          VERSION: '${{ steps.emit.outputs.version }}'\n",
        &bindings,
    );
    for (size, expected) in [(8190, JobOutcome::Succeeded), (8191, JobOutcome::Refused)] {
        let mut worker = Executor::new(produced(&"x".repeat(size)));
        let report = run(&source, &mut worker, 65536);
        assert_eq!(report.jobs[0].outcome, expected);
        assert_eq!(worker.scripts.len(), if size == 8190 { 2 } else { 1 });
        assert_eq!(
            report.jobs[0].steps[0]
                .outputs
                .as_ref()
                .unwrap()
                .captured_bytes,
            size + 9
        );
    }
}
