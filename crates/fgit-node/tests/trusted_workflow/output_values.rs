//! Native named-step files, dependency dataflow, cleanup and reopened custody.
use super::*;
use fgit_authority::IdempotencyKey;
use fgit_node::{LoopbackReceiveSession, TrustedWorkflowFailure, TrustedWorkflowRun};
use fgit_runner::coordinator::CheckRunStatus;
use fgit_runner::coordinator::delivery::journal::history::MAX_OBSERVATION_BYTES;
use fgit_runner::workflow::{StepOutcome, WorkflowPlan};

const DATAFLOW: &str = r#"name: native-output-values
on: push
jobs:
  produce:
    runs-on: fgit-trusted-local
    outputs:
      digest: ${{ steps.package.outputs.digest }}
      empty: ${{ steps.package.outputs.empty }}
      literal: ${{ steps.package.outputs.literal }}
    steps:
      - id: package
        run: |
          printf '%s\n' 'digest=package-v1' 'empty=' 'literal=$(touch compromised)' > "$FGIT_OUTPUT"
          printf '%s' "$FGIT_OUTPUT" > old-channel
      - run: |
          test -z "${FGIT_OUTPUT+x}"
          printf 'digest=tampered\n' > "$(cat old-channel)"
  consume:
    runs-on: fgit-trusted-local
    needs: produce
    env:
      DIGEST: ${{ needs.produce.outputs.digest }}
      EMPTY: ${{ needs.produce.outputs.empty }}
      LITERAL: ${{ needs.produce.outputs.literal }}
    outputs:
      received: ${{ steps.receipt.outputs.value }}
    steps:
      - id: receipt
        run: |
          test "$DIGEST" = package-v1
          test "$EMPTY" = ''
          test "$LITERAL" = '$(touch compromised)'
          test ! -e compromised
          test ! -e old-channel
          printf 'value=%s\n' "$DIGEST" > "$FGIT_OUTPUT"
  deploy:
    runs-on: fgit-trusted-local
    needs: consume
    env:
      RECEIVED: ${{ needs.consume.outputs.received }}
    steps:
      - run: test -z "${FGIT_OUTPUT+x}"; printf '%s' "$RECEIVED"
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

#[test]
fn native_job_outputs_flow_as_literal_values_and_reopen_without_recapturing_files() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut fixture = Fixture::new(format, DATAFLOW);
        let before = generation(fixture.node());
        let run = execute(&fixture, 0xa1, WorkflowLimits::default());
        assert!(run.succeeded(), "{}", run.to_json());
        assert!(run.workspaces_closed);
        assert!(!run.request_interrupted);
        assert_eq!(
            run.execution.graph,
            WorkflowPlan::compile(DATAFLOW).unwrap().graph_commitment()
        );
        let job = |name| {
            run.execution
                .jobs
                .iter()
                .find(|job| job.id == name)
                .unwrap()
        };
        let produce = job("produce");
        assert_eq!(
            produce.output_values.as_ref().unwrap().get("digest"),
            Some("package-v1")
        );
        assert_eq!(
            produce.output_values.as_ref().unwrap().get("empty"),
            Some("")
        );
        assert_eq!(produce.steps[0].id.as_deref(), Some("package"));
        let captured = produce.steps[0].outputs.as_ref().unwrap();
        assert_eq!(captured.values.get("literal"), Some("$(touch compromised)"));
        assert!(captured.captured_bytes >= captured.values.decoded_bytes());
        assert!(produce.steps[1].outputs.is_none());
        assert_eq!(
            job("consume")
                .output_values
                .as_ref()
                .unwrap()
                .get("received"),
            Some("package-v1")
        );
        assert_eq!(job("deploy").steps[0].observation.stdout, b"package-v1");
        assert_eq!(generation(fixture.node()), before);
        assert!(
            run.execution
                .to_json()
                .starts_with("{\"schema_version\":4,")
        );
        let saved = fs::read(run.run_directory.join("report.json")).unwrap();
        assert_eq!(saved, run.to_json().as_bytes());
        assert!(fs::read_dir(&run.run_directory).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with("-outputs")
        }));
        for index in 0..3 {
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
                assert_eq!(observation.report().jobs, vec![job(&fact.job_id).clone()]);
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
                if fact.job_id == "deploy" {
                    publication = Some(record);
                }
            }
        }
        assert_eq!(completed, 3);
        drop(journal);
        let record = publication.unwrap();
        let session = LoopbackReceiveSession::authenticated(
            PrincipalId::from_bytes([0x43; 16]),
            IdempotencyKey::new(b"publish-output-value-check".to_vec()).unwrap(),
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
                [0xa1; 16],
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
fn failed_steps_cannot_export_values_or_start_a_consumer_command() {
    const SOURCE: &str = r#"name: failed-output-values
on: push
jobs:
  produce:
    runs-on: fgit-trusted-local
    outputs:
      value: ${{ steps.emit.outputs.value }}
    steps:
      - id: emit
        continue-on-error: true
        run: printf 'value=never-authorized\n' > "$FGIT_OUTPUT"; exit 7
  consume:
    runs-on: fgit-trusted-local
    needs: produce
    if: always()
    env:
      VALUE: ${{ needs.produce.outputs.value }}
    steps:
      - run: printf forbidden-consumer
  independent:
    runs-on: fgit-trusted-local
    steps:
      - run: printf permitted-independent
"#;
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for tolerated in [false, true] {
            let source = SOURCE.replace(
                "continue-on-error: true",
                if tolerated {
                    "continue-on-error: true"
                } else {
                    "continue-on-error: false"
                },
            );
            let fixture = Fixture::new(format, &source);
            let before = generation(fixture.node());
            let run = execute(&fixture, 0xa2, WorkflowLimits::default());
            assert!(!run.succeeded());
            assert!(run.workspaces_closed, "{}", run.to_json());
            let job = |name| {
                run.execution
                    .jobs
                    .iter()
                    .find(|job| job.id == name)
                    .unwrap()
            };
            let producer = job("produce");
            assert_eq!(
                producer.outcome,
                if tolerated {
                    JobOutcome::Refused
                } else {
                    JobOutcome::Failed
                }
            );
            assert_eq!(producer.steps[0].observation.outcome, StepOutcome::Failed);
            assert_eq!(producer.steps[0].outcome_tolerated, tolerated);
            let output = producer.steps[0].outputs.as_ref().unwrap();
            assert!(output.values.is_empty());
            assert!(output.captured_bytes > 0);
            assert!(producer.output_values.as_ref().unwrap().is_empty());
            assert_eq!(
                job("consume").outcome,
                if tolerated {
                    JobOutcome::Skipped
                } else {
                    JobOutcome::Refused
                }
            );
            assert!(job("consume").steps.is_empty());
            assert_eq!(job("independent").outcome, JobOutcome::Succeeded);
            assert_eq!(
                job("independent").steps[0].observation.stdout,
                b"permitted-independent"
            );
            assert_eq!(generation(fixture.node()), before);
        }
    }
}

#[test]
fn invalid_output_file_refuses_and_raw_bytes_share_the_workflow_limit() {
    for (script, limits, expected) in [
        (
            r#"printf 'value=a\nvalue=b\n' > "$FGIT_OUTPUT""#,
            WorkflowLimits::default(),
            JobOutcome::Refused,
        ),
        (
            r#"printf 'value=long\n' > "$FGIT_OUTPUT""#,
            WorkflowLimits {
                total_output_bytes: 12,
                ..Default::default()
            },
            JobOutcome::OutputLimit,
        ),
    ] {
        let source = format!(
            "name: invalid-output-file\non: push\njobs:\n  producer:\n    runs-on: fgit-trusted-local\n    steps:\n      - id: emit\n        continue-on-error: true\n        run: {script}\n  dependent:\n    runs-on: fgit-trusted-local\n    needs: producer\n    steps:\n      - run: printf forbidden\n"
        );
        let fixture = Fixture::new(GitHashAlgorithm::Sha1, &source);
        let run = execute(&fixture, 0xa3, limits);
        assert!(!run.succeeded());
        let producer = run
            .execution
            .jobs
            .iter()
            .find(|job| job.id == "producer")
            .unwrap();
        assert_eq!(producer.outcome, expected, "{}", run.to_json());
        assert!(producer.output_values.as_ref().unwrap().is_empty());
        let dependent = run
            .execution
            .jobs
            .iter()
            .find(|job| job.id == "dependent")
            .unwrap();
        assert_eq!(dependent.outcome, JobOutcome::Skipped);
        assert!(dependent.steps.is_empty());
    }
}
