//! Conditional native work, durable observations, and exact check publication.
use super::*;
use fgit_authority::IdempotencyKey;
use fgit_node::{LoopbackReceiveSession, TrustedWorkflowFailure, TrustedWorkflowRun};
use fgit_runner::coordinator::CheckRunStatus;
use fgit_runner::coordinator::delivery::journal::history::MAX_OBSERVATION_BYTES;
use fgit_runner::workflow::{JobReport, StepOutcome, WorkflowPlan};

const SELECTED_WORK: &str = r#"name: conditional-native-work
on: push
jobs:
  produce:
    runs-on: fgit-trusted-local
    outputs:
      choice: ${{ steps.package.outputs.choice }}
      empty: ${{ steps.package.outputs.empty }}
      literal: ${{ steps.package.outputs.literal }}
    steps:
      - id: package
        run: |
          printf '%s\n' 'choice=ship' 'empty=' 'literal=$(touch compromised)' > "$FGIT_OUTPUT"
      - if: steps.package.outputs.choice == 'ship'
        run: printf selected-step
      - if: steps.package.outputs.empty == ''
        run: printf present-empty
      - if: steps.package.outputs.literal == '$(touch compromised)'
        run: test ! -e compromised; printf literal-value
      - if: steps.package.outputs.choice != 'ship'
        run: printf forbidden-step
  consume:
    runs-on: fgit-trusted-local
    needs: produce
    if: ${{ needs.produce.outputs.choice == 'ship' }}
    steps:
      - if: needs.produce.result == 'success'
        run: printf selected-job
  alternate:
    runs-on: fgit-trusted-local
    needs: produce
    if: needs.produce.outputs.choice != 'ship'
    steps:
      - run: printf forbidden-job
  cleanup:
    runs-on: fgit-trusted-local
    needs: alternate
    if: always() && needs.alternate.result == 'skipped'
    steps:
      - run: printf observed-skip
"#;

fn execute(fixture: &Fixture, nonce: u8, limits: WorkflowLimits) -> TrustedWorkflowRun {
    fixture
        .node()
        .runtime()
        .block_on(fixture.node().run_trusted_workflow_in(
            &fixture.node().request_context(),
            &reference(),
            b"workflow.yml",
            [nonce; 16],
            &fixture.parent(),
            &inputs(),
            (None, Some(fixture.tip)),
            limits,
        ))
        .unwrap()
}

fn job<'a>(run: &'a TrustedWorkflowRun, id: &str) -> &'a JobReport {
    run.execution.jobs.iter().find(|job| job.id == id).unwrap()
}

#[test]
fn native_predicates_select_work_and_reopen_exact_check_evidence_in_both_formats() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut fixture = Fixture::new(format, SELECTED_WORK);
        let before = generation(fixture.node());
        let run = execute(&fixture, 0xc1, WorkflowLimits::default());
        assert!(run.succeeded(), "{}", run.to_json());
        assert!(run.workspaces_closed);
        assert!(!run.request_interrupted);
        assert_eq!(
            run.execution.graph,
            WorkflowPlan::compile(SELECTED_WORK)
                .unwrap()
                .graph_commitment()
        );
        let produce = job(&run, "produce");
        assert_eq!(produce.steps.len(), 4);
        assert_eq!(produce.steps[1].observation.stdout, b"selected-step");
        assert_eq!(produce.steps[2].observation.stdout, b"present-empty");
        assert_eq!(produce.steps[3].observation.stdout, b"literal-value");
        assert_eq!(
            produce.output_values.as_ref().unwrap().get("literal"),
            Some("$(touch compromised)")
        );
        assert_eq!(job(&run, "alternate").outcome, JobOutcome::Skipped);
        assert!(job(&run, "alternate").steps.is_empty());
        assert_eq!(
            job(&run, "consume").steps[0].observation.stdout,
            b"selected-job"
        );
        assert_eq!(
            job(&run, "cleanup").steps[0].observation.stdout,
            b"observed-skip"
        );
        assert_eq!(generation(fixture.node()), before);
        let saved = fs::read(run.run_directory.join("report.json")).unwrap();
        assert_eq!(saved, run.to_json().as_bytes());
        for index in 0..run.execution.jobs.len() {
            assert!(!run.run_directory.join(format!("job-{index:03}")).exists());
        }

        fixture.reopen();
        let mut journal = run.open_check_journal(None, &|| true).unwrap();
        let pin = journal.pin();
        let page = journal
            .read_history(Some(pin), None, 128, 1024 * 1024, &|| true)
            .unwrap();
        assert!(page.next_after().is_none());
        let mut completed = 0;
        let mut publication = None;
        for entry in page.entries() {
            let batch = entry.batch();
            for (index, fact) in batch.facts().iter().enumerate() {
                if fact.status != CheckRunStatus::Completed {
                    continue;
                }
                completed += 1;
                let observation = journal
                    .read_trusted_job(pin, batch.id(), index, MAX_OBSERVATION_BYTES, &|| true)
                    .unwrap();
                assert_eq!(
                    observation.report().jobs,
                    vec![job(&run, &fact.job_id).clone()]
                );
                assert!(!observation.requires_containment());
                let evidence = journal
                    .read_evidence(fact.receipt_commitment.unwrap())
                    .unwrap();
                let record = OneNode::workflow_check_record_from_batch(
                    reference(),
                    batch,
                    index,
                    &evidence,
                    &|| true,
                )
                .unwrap();
                record.validate().unwrap();
                if fact.job_id == "consume" {
                    publication = Some(record);
                }
            }
        }
        assert_eq!(completed, 4);
        drop(journal);
        let record = publication.unwrap();
        let session = LoopbackReceiveSession::authenticated(
            PrincipalId::from_bytes([0x43; 16]),
            IdempotencyKey::new(b"publish-conditional-check".to_vec()).unwrap(),
        );
        let published = fixture
            .node()
            .runtime()
            .block_on(fixture.node().admit_trusted_workflow_check_in(
                &fixture.node().request_context(),
                &session,
                &record,
                Default::default(),
            ))
            .unwrap();
        assert!(matches!(
            published.1.outcome,
            DecisionOutcome::Committed { .. }
        ));
        assert_eq!(generation(fixture.node()), before + 1);
        fixture.reopen();
        let recovered = fixture
            .node()
            .runtime()
            .block_on(fixture.node().admit_trusted_workflow_check_in(
                &fixture.node().request_context(),
                &session,
                &record,
                Default::default(),
            ))
            .unwrap();
        assert_eq!(recovered, published);
        assert_eq!(
            fs::read(run.run_directory.join("report.json")).unwrap(),
            saved
        );
        let retry = fixture
            .node()
            .runtime()
            .block_on(fixture.node().run_trusted_workflow_in(
                &fixture.node().request_context(),
                &reference(),
                b"workflow.yml",
                [0xc1; 16],
                &fixture.parent(),
                &inputs(),
                (None, Some(fixture.tip)),
                WorkflowLimits::default(),
            ));
        assert!(matches!(
            retry,
            Err(TrustedWorkflowFailure::AttemptExists(_))
        ));
        assert_eq!(generation(fixture.node()), before + 1);
    }
}

#[test]
fn native_status_predicates_preserve_raw_failure_and_tolerated_conclusion() {
    const SOURCE: &str = r#"name: conditional-failure-work
on: push
jobs:
  optional:
    runs-on: fgit-trusted-local
    steps:
      - id: probe
        continue-on-error: true
        run: exit 7
      - if: steps.probe.outcome == 'failure'
        run: printf raw-failure
      - if: steps.probe.conclusion == 'success'
        run: printf tolerated-conclusion
      - id: omitted
        if: steps.probe.outcome == 'success'
        run: printf forbidden-step
      - if: steps.omitted.conclusion == 'skipped'
        run: printf observed-skip
  failed:
    runs-on: fgit-trusted-local
    steps:
      - run: exit 9
  recover:
    runs-on: fgit-trusted-local
    needs: failed
    if: failure() && needs.failed.result == 'failure'
    steps:
      - run: printf recovered
  guarded:
    runs-on: fgit-trusted-local
    needs: failed
    if: needs.failed.result == 'failure'
    steps:
      - run: printf forbidden-without-failure-gate
"#;
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let fixture = Fixture::new(format, SOURCE);
        let before = generation(fixture.node());
        let run = execute(&fixture, 0xc2, WorkflowLimits::default());
        assert!(!run.succeeded());
        assert!(run.workspaces_closed);
        let optional = job(&run, "optional");
        assert_eq!(optional.outcome, JobOutcome::Succeeded);
        assert_eq!(optional.steps.len(), 4);
        assert_eq!(optional.steps[0].observation.outcome, StepOutcome::Failed);
        assert_eq!(optional.steps[0].observation.exit_code, Some(7));
        assert!(optional.steps[0].outcome_tolerated);
        assert_eq!(optional.steps[1].observation.stdout, b"raw-failure");
        assert_eq!(
            optional.steps[2].observation.stdout,
            b"tolerated-conclusion"
        );
        assert_eq!(optional.steps[3].index, 4);
        assert_eq!(optional.steps[3].observation.stdout, b"observed-skip");
        assert_eq!(job(&run, "failed").outcome, JobOutcome::Failed);
        assert_eq!(job(&run, "recover").outcome, JobOutcome::Succeeded);
        assert_eq!(
            job(&run, "recover").steps[0].observation.stdout,
            b"recovered"
        );
        assert_eq!(job(&run, "guarded").outcome, JobOutcome::Skipped);
        assert!(job(&run, "guarded").steps.is_empty());
        assert_eq!(generation(fixture.node()), before);
    }
}

#[test]
fn native_missing_condition_outputs_refuse_but_empty_outputs_and_false_gates_work() {
    const SOURCE: &str = r#"name: missing-condition-values
on: push
jobs:
  ready:
    runs-on: fgit-trusted-local
    steps:
      - run: printf ready
  missing-source:
    runs-on: fgit-trusted-local
    needs: ready
    if: failure()
    outputs:
      value: ${{ steps.emit.outputs.value }}
    steps:
      - id: emit
        run: printf 'value=unreachable\n' > "$FGIT_OUTPUT"
  missing-job:
    runs-on: fgit-trusted-local
    needs: missing-source
    if: always() && needs.missing-source.outputs.value != ''
    steps:
      - run: printf forbidden-missing-job-value
  local:
    runs-on: fgit-trusted-local
    steps:
      - id: emit
        run: printf 'empty=\n' > "$FGIT_OUTPUT"
      - if: steps.emit.outputs.empty == ''
        run: printf present-empty
      - if: failure() && steps.emit.outputs.missing != ''
        run: printf forbidden-false-gate
      - if: steps.emit.outputs.missing != ''
        continue-on-error: true
        run: printf forbidden-missing-step-value
  independent:
    runs-on: fgit-trusted-local
    steps:
      - run: printf independent
"#;
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let fixture = Fixture::new(format, SOURCE);
        let before = generation(fixture.node());
        let run = execute(&fixture, 0xc3, WorkflowLimits::default());
        assert!(!run.succeeded());
        assert!(run.workspaces_closed);
        assert_eq!(job(&run, "missing-source").outcome, JobOutcome::Skipped);
        let missing = job(&run, "missing-job");
        assert_eq!(missing.outcome, JobOutcome::Refused);
        assert!(missing.steps.is_empty());
        assert!(missing.failure.is_some());
        let local = job(&run, "local");
        assert_eq!(local.outcome, JobOutcome::Refused);
        assert_eq!(local.steps.len(), 2);
        assert_eq!(local.steps[1].observation.stdout, b"present-empty");
        assert!(local.failure.is_some());
        assert_eq!(job(&run, "independent").outcome, JobOutcome::Succeeded);
        assert_eq!(generation(fixture.node()), before);
    }
}

#[test]
fn native_always_comparisons_cannot_resume_work_after_timeout_containment() {
    const SOURCE: &str = r#"name: conditional-timeout
on: push
jobs:
  build:
    runs-on: fgit-trusted-local
    steps:
      - id: wait
        run: while true; do true; done
      - if: always() && steps.wait.outcome == 'failure'
        run: printf forbidden-after-timeout
  cleanup:
    runs-on: fgit-trusted-local
    needs: build
    if: always() && needs.build.result == 'failure'
    steps:
      - run: printf forbidden-dependent-cleanup
"#;
    let fixture = Fixture::new(GitHashAlgorithm::Sha1, SOURCE);
    let run = execute(
        &fixture,
        0xc4,
        WorkflowLimits {
            step_timeout: Duration::from_millis(50),
            run_timeout: Duration::from_secs(30),
            ..Default::default()
        },
    );
    assert!(!run.succeeded());
    assert!(!run.workspaces_closed);
    assert_eq!(job(&run, "build").steps.len(), 1);
    assert!(job(&run, "cleanup").steps.is_empty());
    assert!(!run.run_directory.join("job-001").exists());
}
