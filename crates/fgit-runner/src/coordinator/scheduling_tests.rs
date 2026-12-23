//! State-machine regression tests. These do not claim live process containment.
use super::*;
use fgit_schema::workflow::{Limits, compile};
use fgit_types::GitOidSha1;

const DAG: &str = "name: scheduling\non: push\njobs:\n  build:\n    runs-on: fgit-trusted-local\n    steps:\n      - run: true\n  test:\n    runs-on: fgit-trusted-local\n    needs: build\n    steps:\n      - run: true\n  ship:\n    runs-on: fgit-trusted-local\n    needs: test\n    steps:\n      - run: true\n  diagnostics:\n    runs-on: fgit-trusted-local\n    needs: build\n    if: failure()\n    steps:\n      - run: true\n";

fn coordinator() -> WorkflowCoordinator {
    WorkflowCoordinator::new(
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
        8,
    )
    .unwrap()
}
fn enqueue(c: &mut WorkflowCoordinator, graph: WorkflowGraph) -> WorkflowRunId {
    c.enqueue_run(
        TenantId::from_bytes([1; 16]),
        RepositoryId::from_bytes([2; 16]),
        Commitment::of_bytes(b"head"),
        GitOid::Sha1(GitOidSha1::from_bytes([3; 20])),
        graph,
        TriggerContext::trusted_push("alice"),
        1,
        100,
    )
    .unwrap()
}
fn graph() -> WorkflowGraph {
    compile(DAG, &Limits::default()).unwrap()
}
fn finish(c: &mut WorkflowCoordinator, run: WorkflowRunId, job: &str, outcome: JobOutcome) {
    c.record_terminal_job(run, job, outcome, None, 200);
}
fn job(c: &WorkflowCoordinator, run: WorkflowRunId, name: &str) -> JobStatus {
    c.active_runs[&run].job_statuses[name].clone()
}

#[test]
fn execution_guard_refuses_unready_jobs_without_any_responsibility() {
    let mut c = coordinator();
    let run = enqueue(&mut c, graph());
    let before = c.obligations().clone();
    assert!(c.require_ready_job(run, "build").is_ok());
    assert!(matches!(
        c.require_ready_job(run, "test"),
        Err(CoordinatorRefusal::InvalidStateTransition { .. })
    ));
    assert!(matches!(
        c.require_ready_job(run, "missing"),
        Err(CoordinatorRefusal::JobNotFound(_))
    ));
    assert_eq!(before, *c.obligations());
    assert_eq!(c.active_runs[&run].job_attempts["test"], 0);
    assert_eq!(job(&c, run, "test"), JobStatus::Queued);
}

#[test]
fn failed_dependency_closes_skip_chain_but_runs_failure_diagnostics() {
    let mut c = coordinator();
    let run = enqueue(&mut c, graph());
    finish(&mut c, run, "build", JobOutcome::Failed);
    assert_eq!(
        job(&c, run, "test"),
        JobStatus::Terminal(JobOutcome::Skipped)
    );
    assert_eq!(
        job(&c, run, "ship"),
        JobStatus::Terminal(JobOutcome::Skipped)
    );
    assert_eq!(c.eligible_jobs(run).unwrap(), vec!["diagnostics"]);
    finish(&mut c, run, "diagnostics", JobOutcome::Succeeded);
    assert_eq!(
        c.active_runs[&run].status,
        RunStatus::Terminal(RunOutcome::Failed {
            failed_jobs: vec!["build".to_owned()]
        })
    );
    let facts = c.drain_check_facts();
    assert_eq!(
        facts
            .iter()
            .filter(|fact| fact.status == CheckRunStatus::Completed)
            .count(),
        4
    );
    assert!(
        facts
            .iter()
            .filter(|fact| fact.conclusion == Some(CheckRunConclusion::Neutral))
            .all(|fact| fact.receipt_commitment.is_none())
    );
    assert!(c.verify_quiescence().is_ok());
}

#[test]
fn successful_dependency_skips_failure_only_job_and_allows_the_chain() {
    let mut c = coordinator();
    let run = enqueue(&mut c, graph());
    finish(&mut c, run, "build", JobOutcome::Succeeded);
    assert_eq!(
        job(&c, run, "diagnostics"),
        JobStatus::Terminal(JobOutcome::Skipped)
    );
    assert_eq!(c.eligible_jobs(run).unwrap(), vec!["test"]);
    finish(&mut c, run, "test", JobOutcome::Succeeded);
    assert_eq!(c.eligible_jobs(run).unwrap(), vec!["ship"]);
    finish(&mut c, run, "ship", JobOutcome::Succeeded);
    assert_eq!(
        c.active_runs[&run].status,
        RunStatus::Terminal(RunOutcome::Succeeded)
    );
}

#[test]
fn terminal_job_cannot_run_again_while_another_job_remains_ready() {
    let mut c = coordinator();
    let run = enqueue(&mut c, graph());
    finish(&mut c, run, "build", JobOutcome::Succeeded);
    let before = c.outbox_facts.clone();
    assert!(matches!(
        c.require_ready_job(run, "build"),
        Err(CoordinatorRefusal::InvalidStateTransition { .. })
    ));
    finish(&mut c, run, "build", JobOutcome::Failed);
    c.settle_skipped_jobs(run, 300);
    assert_eq!(before, c.outbox_facts);
    assert_eq!(
        job(&c, run, "build"),
        JobStatus::Terminal(JobOutcome::Succeeded)
    );
}

#[test]
fn always_can_follow_ordinary_failure_but_not_lost_containment() {
    for outcome in [
        JobOutcome::Failed,
        JobOutcome::Refused,
        JobOutcome::Cancelled,
    ] {
        let mut c = coordinator();
        let mut g = graph();
        g.jobs
            .iter_mut()
            .find(|j| j.id == "diagnostics")
            .unwrap()
            .condition = Condition::Always;
        let run = enqueue(&mut c, g);
        finish(&mut c, run, "build", outcome);
        if outcome == JobOutcome::Failed {
            assert_eq!(c.eligible_jobs(run).unwrap(), vec!["diagnostics"]);
        } else {
            assert_eq!(
                job(&c, run, "diagnostics"),
                JobStatus::Terminal(JobOutcome::Skipped)
            );
            assert!(c.eligible_jobs(run).unwrap().is_empty());
            assert!(matches!(c.active_runs[&run].status, RunStatus::Terminal(_)));
        }
    }
}

#[test]
fn root_false_condition_settles_at_enqueue_without_a_runner() {
    let mut c = coordinator();
    let mut g = graph();
    g.jobs.truncate(1);
    g.jobs[0].condition = Condition::Failure;
    let run = enqueue(&mut c, g);
    assert!(c.eligible_jobs(run).unwrap().is_empty());
    assert_eq!(
        c.active_runs[&run].status,
        RunStatus::Terminal(RunOutcome::Succeeded)
    );
    assert_eq!(c.obligations.runner_slots_reserved, 0);
    assert_eq!(c.outbox_facts.len(), 2);
    assert_eq!(
        c.outbox_facts[1].conclusion,
        Some(CheckRunConclusion::Neutral)
    );
}

#[test]
fn mutated_graphs_refuse_before_outbox_or_idempotency_state() {
    let original = graph();
    let mut duplicate = original.clone();
    duplicate.jobs.push(duplicate.jobs[0].clone());
    let mut cycle = original.clone();
    cycle.jobs[0].needs.push("ship".to_owned());
    let mut empty = original.clone();
    empty.jobs.clear();
    let mut missing_steps = original.clone();
    missing_steps.jobs[0].steps.clear();
    let mut huge = original;
    huge.jobs[0].steps = vec![huge.jobs[0].steps[0].clone(); MAX_STEPS + 1];
    for g in [duplicate, cycle, empty, missing_steps, huge] {
        let mut c = coordinator();
        let result = c.enqueue_run(
            TenantId::from_bytes([1; 16]),
            RepositoryId::from_bytes([2; 16]),
            Commitment::of_bytes(b"head"),
            GitOid::Sha1(GitOidSha1::from_bytes([3; 20])),
            g,
            TriggerContext::trusted_push("alice"),
            1,
            100,
        );
        assert!(matches!(
            result,
            Err(CoordinatorRefusal::WorkflowRefusal(_))
        ));
        assert!(c.active_runs.is_empty());
        assert!(c.idempotency_map.is_empty());
        assert!(c.outbox_facts.is_empty());
        assert_eq!(c.obligations, ObligationSummary::default());
    }
    let mut c = coordinator();
    let run = enqueue(&mut c, graph());
    assert!(c.require_ready_job(run, "build").is_ok());
}

#[test]
fn concurrency_capacity_includes_draining_jobs() {
    let mut c = coordinator();
    c.limits.max_concurrent_jobs = 1;
    let mut g = graph();
    g.jobs
        .iter_mut()
        .find(|j| j.id == "diagnostics")
        .unwrap()
        .needs
        .clear();
    g.jobs
        .iter_mut()
        .find(|j| j.id == "diagnostics")
        .unwrap()
        .condition = Condition::Always;
    let run = enqueue(&mut c, g);
    assert_eq!(c.eligible_jobs(run).unwrap(), vec!["build"]);
    c.active_runs.get_mut(&run).unwrap().job_statuses.insert(
        "build".to_owned(),
        JobStatus::Draining {
            reason: DrainReason::Cancelled(CancellationReason::UserRequested),
        },
    );
    assert!(c.eligible_jobs(run).unwrap().is_empty());
    finish(&mut c, run, "build", JobOutcome::Cancelled);
    assert_eq!(c.eligible_jobs(run).unwrap(), vec!["diagnostics"]);
}

#[test]
fn terminal_outcomes_survive_recovery_and_late_finalization() {
    let mut c = coordinator();
    let run = enqueue(&mut c, graph());
    c.cancel_run(run, CancellationReason::UserRequested)
        .unwrap();
    let before = c.active_runs[&run].status.clone();
    c.check_and_finalize_run(run);
    assert!(
        c.recover_from_crash(Commitment::of_bytes(b"new-head"))
            .is_empty()
    );
    assert_eq!(before, c.active_runs[&run].status);
}

fn matrix_run(c: &mut WorkflowCoordinator, condition: &str) -> WorkflowRunId {
    let source = format!(
        "name: matrix admission\non: push\njobs:\n  build:\n    runs-on: fgit-trusted-local\n    strategy:\n      fail-fast: false\n      matrix:\n        target: [one, two]\n    steps:\n      - run: true\n  report:\n    runs-on: fgit-trusted-local\n    needs: build\n    if: {condition}\n    steps:\n      - run: true\n"
    );
    c.enqueue_trusted_workflow(
        TenantId::from_bytes([1; 16]),
        RepositoryId::from_bytes([2; 16]),
        Commitment::of_bytes(b"head"),
        GitOid::Sha1(GitOidSha1::from_bytes([3; 20])),
        crate::workflow::WorkflowPlan::compile(&source).unwrap(),
        crate::workflow::WorkflowLimits::default(),
        TriggerContext::trusted_push("alice"),
        1,
        100,
    )
    .unwrap()
    .run_id()
}

#[test]
fn matrix_result_admission_waits_for_every_member_to_finish_draining() {
    for (condition, first, second) in [
        (
            "needs.build.result == 'success'",
            JobOutcome::Succeeded,
            JobOutcome::Succeeded,
        ),
        (
            "failure() && needs.build.result == 'failure'",
            JobOutcome::Failed,
            JobOutcome::Skipped,
        ),
        (
            "always() && needs.build.result == 'skipped'",
            JobOutcome::Succeeded,
            JobOutcome::Skipped,
        ),
    ] {
        let mut c = coordinator();
        let run = matrix_run(&mut c, condition);
        let before = c.obligations().clone();
        assert!(c.require_eligible_job(run, "report").is_err());
        assert_eq!(*c.obligations(), before);
        finish(&mut c, run, "build__matrix_000", first);
        assert!(!completed_jobs(&c.active_runs[&run]).contains_key("build"));
        assert!(!c.eligible_jobs(run).unwrap().contains(&"report".into()));
        c.active_runs.get_mut(&run).unwrap().job_statuses.insert(
            "build__matrix_001".into(),
            JobStatus::Draining {
                reason: DrainReason::Cancelled(CancellationReason::UserRequested),
            },
        );
        assert!(c.require_eligible_job(run, "report").is_err());
        assert_eq!(c.active_runs[&run].job_attempts["report"], 0);
        finish(&mut c, run, "build__matrix_001", second);
        assert_eq!(c.eligible_jobs(run).unwrap(), ["report"]);
        assert!(c.require_eligible_job(run, "report").is_ok());
        assert_eq!(c.active_runs[&run].job_statuses.len(), 3);
        assert!(!c.active_runs[&run].job_statuses.contains_key("build"));
        assert!(c.outbox_facts.iter().all(|fact| fact.job_id != "build"));
    }
}

#[test]
fn matrix_failure_value_cannot_bypass_cancelled_or_refused_member_gates() {
    for blocked in [JobOutcome::Cancelled, JobOutcome::Refused] {
        for condition in [
            "always() && needs.build.result != 'success'",
            "failure() && needs.build.result == 'failure'",
        ] {
            let mut c = coordinator();
            let run = matrix_run(&mut c, condition);
            finish(&mut c, run, "build__matrix_000", JobOutcome::Failed);
            finish(&mut c, run, "build__matrix_001", blocked);
            assert!(c.require_eligible_job(run, "report").is_err());
            assert!(c.eligible_jobs(run).unwrap().is_empty());
            assert_eq!(
                job(&c, run, "report"),
                JobStatus::Terminal(JobOutcome::Skipped)
            );
            assert_eq!(c.active_runs[&run].job_attempts["report"], 0);
            assert_eq!(c.obligations.runner_slots_reserved, 0);
            assert!(c.outbox_facts.iter().all(|fact| fact.job_id != "build"));
        }
    }
}

#[test]
fn exhausted_ledger_ends_run_as_result_not_recorded_and_retry_publishes_once() {
    const SINGLE: &str = "name: single\non: push\njobs:\n  build:\n    runs-on: fgit-trusted-local\n    steps:\n      - run: true\n";
    let mut c = coordinator();
    let run = enqueue(&mut c, compile(SINGLE, &Limits::default()).unwrap());
    let queued_facts_before = c.outbox_facts.len();

    // Exhaust the real obligation ledger's EgressBytes budget so check publication refuses.
    let held_egress = c.test_exhaust_egress_budget();
    finish(&mut c, run, "build", JobOutcome::Succeeded);

    // Run MUST end in CheckPublicationFailed ("result_not_recorded"), NEVER Succeeded!
    let status = c.active_runs[&run].status.clone();
    match &status {
        RunStatus::Terminal(
            outcome @ RunOutcome::CheckPublicationFailed {
                failed_jobs,
                reason,
            },
        ) => {
            assert!(!outcome.is_success());
            assert_eq!(outcome.token(), "result_not_recorded");
            assert_eq!(failed_jobs, &vec!["build".to_owned()]);
            assert!(
                reason.contains("result not recorded"),
                "reason must explain check result was not recorded: {reason}"
            );
        }
        other => panic!("expected CheckPublicationFailed, got {other:?}"),
    }
    // Completed check fact was NOT silently published; it stays pending with the refusal reason.
    assert_eq!(c.outbox_facts.len(), queued_facts_before);
    assert_eq!(c.active_runs[&run].unpublished_check_facts.len(), 1);
    assert_eq!(
        c.active_runs[&run].unpublished_check_facts[0].fact.job_id,
        "build"
    );

    // Restoring ledger capacity and retrying publishes EXACTLY ONE completed check fact.
    let _release_receipt = held_egress.release();
    assert_eq!(c.retry_unpublished_check_facts(run).unwrap(), 1);
    assert!(c.active_runs[&run].unpublished_check_facts.is_empty());
    assert_eq!(
        c.active_runs[&run].status,
        RunStatus::Terminal(RunOutcome::Succeeded)
    );
    let completed_facts: Vec<_> = c
        .outbox_facts
        .iter()
        .filter(|f| f.job_id == "build" && f.status == CheckRunStatus::Completed)
        .collect();
    assert_eq!(completed_facts.len(), 1);

    // A second retry is a no-op and publishes zero duplicates.
    assert_eq!(c.retry_unpublished_check_facts(run).unwrap(), 0);
    assert_eq!(
        c.outbox_facts
            .iter()
            .filter(|f| f.job_id == "build" && f.status == CheckRunStatus::Completed)
            .count(),
        1
    );
}
