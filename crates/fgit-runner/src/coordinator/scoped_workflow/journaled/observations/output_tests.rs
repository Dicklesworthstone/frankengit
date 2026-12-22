//! Real coordinator reports and strict persisted output-value decoding. The
//! executor supplies observations; these are not process-containment tests.
use super::tests::{change_json, decode, produce_with_worker};
use super::*;
use crate::workflow::{
    StepContext, StepExecution, StepLimits, StepObservation, StepOutcome, StepOutputCapture,
    StepOutputObservation, WorkerFailure, WorkflowExecutor,
};
use fgit_schema::workflow::OutputValues;
use fgit_schema::workflow::outputs::{MAX_OUTPUT_BYTES, MAX_OUTPUT_VALUE_BYTES};
use std::cell::Cell;

pub(super) const LITERAL: &str = "v1=π \"quoted\" \\ $HOME ${{ secrets.TOKEN }}";
const SOURCE: &str = "name: output observations\non: push\njobs:\n  build:\n    runs-on: fgit-trusted-local\n    outputs:\n      release: ${{ steps.compile.outputs.tag }}\n      nothing: ${{ steps.empty.outputs.empty }}\n    steps:\n      - id: compile\n        run: emit\n      - id: empty\n        run: emit-empty\n      - run: unnamed\n  consume:\n    runs-on: fgit-trusted-local\n    needs: build\n    env:\n      RELEASE: ${{ needs.build.outputs.release }}\n      EMPTY: ${{ needs.build.outputs.nothing }}\n    steps:\n      - run: consumer\n";

struct Worker {
    outcome: StepOutcome,
    consumers: usize,
    begins: usize,
    closes: usize,
}
impl WorkflowExecutor for Worker {
    fn begin_job(
        &mut self,
        _: usize,
        _: &fgit_schema::workflow::Job,
        _: &dyn Fn() -> bool,
    ) -> Result<(), WorkerFailure> {
        self.begins += 1;
        Ok(())
    }
    fn finish_job(&mut self, _: bool) -> Result<(), WorkerFailure> {
        self.closes += 1;
        Ok(())
    }
    fn supports_step_context(&self) -> bool {
        true
    }
    fn supports_step_shell(&self) -> bool {
        true
    }
    fn supports_output_values(&self) -> bool {
        true
    }
    fn execute_step(
        &mut self,
        _: usize,
        _: &str,
        _: StepLimits,
        _: &dyn Fn() -> bool,
    ) -> Result<StepObservation, WorkerFailure> {
        panic!("an output-enabled graph must use the typed output interface")
    }
    fn execute_step_with_output_values(
        &mut self,
        _: usize,
        script: &str,
        context: &StepContext,
        _: StepLimits,
        capture: Option<StepOutputCapture<'_>>,
        _: &dyn Fn() -> bool,
    ) -> Result<StepExecution, WorkerFailure> {
        if script == "consumer" {
            assert!(context.needs_environment().is_empty());
            assert_eq!(
                context.environment().get("RELEASE").map(String::as_str),
                Some(LITERAL)
            );
            assert_eq!(
                context.environment().get("EMPTY").map(String::as_str),
                Some("")
            );
            self.consumers += 1;
        }
        let outputs = capture.map(|capture| {
            let values = if self.outcome != StepOutcome::Succeeded {
                OutputValues::default()
            } else if capture.step_id == "compile" {
                OutputValues::new([("a".into(), String::new()), ("tag".into(), LITERAL.into())])
                    .unwrap()
            } else {
                assert_eq!(capture.step_id, "empty");
                OutputValues::new([("empty".into(), String::new())]).unwrap()
            };
            let captured_bytes = values.decoded_bytes() + 2 * values.len() + 7;
            assert!(captured_bytes <= capture.max_bytes);
            StepOutputObservation {
                values,
                captured_bytes,
            }
        });
        Ok(StepExecution {
            observation: StepObservation {
                outcome: self.outcome,
                exit_code: Some(i32::from(self.outcome != StepOutcome::Succeeded)),
                stdout: vec![0, 255, b'\n'],
                stderr: "π".as_bytes().to_vec(),
                elapsed_millis: 1,
                output_complete: true,
                retain_workspace: self.outcome == StepOutcome::ContainmentFailure,
            },
            outputs,
            process_usage: crate::workflow::StepProcessUsage::default(),
        })
    }
}

pub(super) fn produce_outputs(
    format: bool,
    outcome: StepOutcome,
) -> (CheckDeliveryBatch, TrustedWorkflowReceipt) {
    let mut worker = Worker {
        outcome,
        consumers: 0,
        begins: 0,
        closes: 0,
    };
    let result = produce_with_worker(format, SOURCE, &mut worker);
    assert_eq!(
        worker.consumers,
        usize::from(outcome == StepOutcome::Succeeded)
    );
    assert!(worker.begins > 0);
    assert_eq!(worker.begins, worker.closes);
    result
}

#[test]
fn output_values_round_trip_with_literal_and_empty_dependency_inputs_in_both_hash_domains() {
    for format in [false, true] {
        let (batch, receipt) = produce_outputs(format, StepOutcome::Succeeded);
        assert!(
            receipt
                .report()
                .to_json()
                .starts_with("{\"schema_version\":4,")
        );
        assert!(!receipt.report().has_continue_on_error());
        assert!(!receipt.report().has_step_shells());
        let decoded = decode(&receipt.frame()).unwrap();
        assert_eq!(decoded.report(), receipt.report());
        assert_eq!(decoded.receipt.frame(), receipt.frame());
        let build = &decoded.report().jobs[0];
        assert_eq!(
            build.output_values.as_ref().unwrap().get("release"),
            Some(LITERAL)
        );
        assert_eq!(
            build.output_values.as_ref().unwrap().get("nothing"),
            Some("")
        );
        assert_eq!(build.steps[0].id.as_deref(), Some("compile"));
        assert!(build.steps[2].outputs.is_none());
        assert!(
            decoded.report().jobs[1]
                .output_values
                .as_ref()
                .unwrap()
                .is_empty()
        );
        for (index, fact) in batch.facts().iter().enumerate() {
            if fact.status != CheckRunStatus::Completed {
                continue;
            }
            let frame = receipt.job_frame(&fact.job_id).unwrap();
            let observed =
                verify_trusted_job(&batch, index, &frame, MAX_OBSERVATION_BYTES, &|| true).unwrap();
            assert!(observed.report_json().starts_with("{\"schema_version\":4,"));
            assert_eq!(
                observed.report().jobs[0],
                *receipt
                    .report()
                    .jobs
                    .iter()
                    .find(|job| job.id == fact.job_id)
                    .unwrap()
            );
        }
    }
}

#[test]
fn unsuccessful_steps_keep_capture_cost_without_exporting_values() {
    for format in [false, true] {
        for outcome in [
            StepOutcome::Failed,
            StepOutcome::Cancelled,
            StepOutcome::TimedOut,
            StepOutcome::OutputLimit,
            StepOutcome::ContainmentFailure,
        ] {
            let (_, receipt) = produce_outputs(format, outcome);
            let decoded = decode(&receipt.frame()).unwrap();
            assert_eq!(decoded.report(), receipt.report());
            let build = &decoded.report().jobs[0];
            let output = build.steps[0].outputs.as_ref().unwrap();
            assert_eq!(build.steps[0].observation.outcome, outcome);
            assert!(output.values.is_empty());
            assert_eq!(output.captured_bytes, 7);
            assert!(build.output_values.as_ref().unwrap().is_empty());
            assert!(decoded.report().jobs[1].steps.is_empty());
        }
    }
}

#[test]
fn dependency_predicates_share_settled_exports_with_coordinator_and_round_trip_skips() {
    let source = format!(
        "{}  suppressed:\n    runs-on: fgit-trusted-local\n    needs: build\n    if: needs.build.outputs.nothing != ''\n    steps:\n      - run: forbidden\n",
        SOURCE.replace(
            "    needs: build\n",
            "    needs: build\n    if: needs.build.outputs.nothing == ''\n",
        ),
    );
    for format in [false, true] {
        let mut worker = Worker {
            outcome: StepOutcome::Succeeded,
            consumers: 0,
            begins: 0,
            closes: 0,
        };
        let (batch, receipt) = produce_with_worker(format, &source, &mut worker);
        assert_eq!(worker.consumers, 1);
        assert_eq!((worker.begins, worker.closes), (2, 2));
        let decoded = decode(&receipt.frame()).unwrap();
        assert_eq!(decoded.report(), receipt.report());
        let suppressed = decoded
            .report()
            .jobs
            .iter()
            .find(|job| job.id == "suppressed")
            .unwrap();
        assert_eq!(suppressed.outcome, JobOutcome::Skipped);
        assert!(suppressed.steps.is_empty());
        assert_eq!(decoded.job_attempt("suppressed"), Some(0));
        for (index, fact) in batch.facts().iter().enumerate() {
            if fact.status != CheckRunStatus::Completed {
                continue;
            }
            let frame = receipt.job_frame(&fact.job_id).unwrap();
            let observed =
                verify_trusted_job(&batch, index, &frame, MAX_OBSERVATION_BYTES, &|| true).unwrap();
            assert_eq!(
                observed.report().jobs[0],
                *receipt
                    .report()
                    .jobs
                    .iter()
                    .find(|job| job.id == fact.job_id)
                    .unwrap(),
            );
        }
    }
}

#[test]
fn output_evidence_refuses_aliases_duplicate_names_and_invalid_utf8() {
    let (_, receipt) = produce_outputs(false, StepOutcome::Succeeded);
    let original = receipt.report().to_json();
    let empty = "{\"name\":\"a\",\"value_hex\":\"\"}";
    assert!(original.contains(empty));
    for replacement in [
        "{\"name\":\"a\",\"value_hex\":\"0\"}".to_owned(),
        "{\"name\":\"a\",\"value_hex\":\"FF\"}".to_owned(),
        "{\"name\":\"a\",\"value_hex\":\"ff\"}".to_owned(),
        "{\"name\":\"a\",\"value_hex\":\"00\"}".to_owned(),
        "{\"name\":\"a\",\"value_hex\":\"c080\"}".to_owned(),
        "{\"name\":\"bad.name\",\"value_hex\":\"\"}".to_owned(),
        format!("{empty},{empty}"),
        "{\"name\":\"z\",\"value_hex\":\"\"}".to_owned(),
    ] {
        let frame = change_json(&receipt, |json| json.replacen(empty, &replacement, 1));
        assert_eq!(
            decode(&frame),
            Err(ObservationRefusal::InvalidReport),
            "{replacement}"
        );
    }
    let frame = change_json(&receipt, |json| {
        json.replacen("\"schema_version\":4", "\"schema_version\":3", 1)
    });
    assert_eq!(decode(&frame), Err(ObservationRefusal::InvalidReport));
}

#[test]
fn ids_capture_presence_and_successful_output_claims_are_bound() {
    let (_, receipt) = produce_outputs(false, StepOutcome::Succeeded);
    for defect in 0..6 {
        let mut bad = receipt.clone();
        let build = &mut bad.report.jobs[0];
        match defect {
            0 => build.steps[0].id = None,
            1 => build.steps[0].outputs = None,
            2 => build.steps[1].id = Some("compile".into()),
            3 => build.steps[0].id = Some("bad.name".into()),
            4 => {
                build.outcome = JobOutcome::Failed;
                build.output_values = Some(OutputValues::default());
                build.steps[0].observation.outcome = StepOutcome::Failed;
                build.steps[0].observation.exit_code = Some(1);
            }
            5 => build.outcome = JobOutcome::Failed,
            _ => unreachable!(),
        }
        assert_eq!(
            decode(&bad.frame()),
            Err(ObservationRefusal::InvalidReport),
            "defect {defect}"
        );
    }
    // Tolerating an exit never makes that step an output producer.
    let mut bad = receipt;
    let step = &mut bad.report.jobs[0].steps[0];
    step.observation.outcome = StepOutcome::Failed;
    step.observation.exit_code = Some(1);
    step.continue_on_error = true;
    step.outcome_tolerated = true;
    assert_eq!(decode(&bad.frame()), Err(ObservationRefusal::InvalidReport));
}

fn output_cost(receipt: &TrustedWorkflowReceipt) -> usize {
    receipt
        .report()
        .jobs
        .iter()
        .map(|job| {
            job.output_values
                .as_ref()
                .map_or(0, OutputValues::decoded_bytes)
                + job
                    .steps
                    .iter()
                    .map(|step| {
                        step.observation.stdout.len()
                            + step.observation.stderr.len()
                            + step
                                .outputs
                                .as_ref()
                                .map_or(0, |output| output.captured_bytes)
                    })
                    .sum::<usize>()
        })
        .sum()
}

#[test]
fn raw_capture_and_exported_copies_share_the_cumulative_output_budget() {
    for outcome in [StepOutcome::Succeeded, StepOutcome::Failed] {
        let (_, mut receipt) = produce_outputs(false, outcome);
        let exact = output_cost(&receipt);
        receipt.report.limits.total_output_bytes = exact;
        assert_eq!(decode(&receipt.frame()).unwrap().report(), receipt.report());
        receipt.report.limits.total_output_bytes = exact - 1;
        assert_eq!(
            decode(&receipt.frame()),
            Err(ObservationRefusal::InvalidReport)
        );
    }
    let (_, receipt) = produce_outputs(false, StepOutcome::Succeeded);
    let mut too_small = receipt.clone();
    let output = too_small.report.jobs[0].steps[0].outputs.as_mut().unwrap();
    output.captured_bytes = output.values.decoded_bytes() - 1;
    assert_eq!(
        decode(&too_small.frame()),
        Err(ObservationRefusal::InvalidReport)
    );
    let mut too_large = receipt;
    too_large.report.jobs[0].steps[0]
        .outputs
        .as_mut()
        .unwrap()
        .captured_bytes = MAX_OUTPUT_BYTES + 1;
    assert_eq!(
        decode(&too_large.frame()),
        Err(ObservationRefusal::InvalidReport)
    );
}

#[test]
fn decoder_checks_value_and_entry_bounds_before_accepting_capture_arrays() {
    let (_, mut receipt) = produce_outputs(false, StepOutcome::Succeeded);
    let output = receipt.report.jobs[0].steps[0].outputs.as_mut().unwrap();
    output.values = OutputValues::new([("a".into(), "x".repeat(MAX_OUTPUT_VALUE_BYTES))]).unwrap();
    output.captured_bytes = output.values.decoded_bytes() + 2;
    assert!(decode(&receipt.frame()).is_ok());
    let frame = change_json(&receipt, |json| {
        json.replacen(
            &format!("\"value_hex\":\"{}\"", "78".repeat(MAX_OUTPUT_VALUE_BYTES)),
            &format!(
                "\"value_hex\":\"{}\"",
                "78".repeat(MAX_OUTPUT_VALUE_BYTES + 1)
            ),
            1,
        )
    });
    assert_eq!(decode(&frame), Err(ObservationRefusal::InvalidReport));

    let output = receipt.report.jobs[0].steps[0].outputs.as_mut().unwrap();
    output.values =
        OutputValues::new((0..64).map(|i| (format!("n{i:02}"), String::new()))).unwrap();
    output.captured_bytes = MAX_OUTPUT_BYTES;
    assert!(decode(&receipt.frame()).is_ok());
    let frame = change_json(&receipt, |json| {
        json.replacen(
            "{\"name\":\"n63\",\"value_hex\":\"\"}",
            "{\"name\":\"n63\",\"value_hex\":\"\"},{\"name\":\"n64\",\"value_hex\":\"\"}",
            1,
        )
    });
    assert_eq!(decode(&frame), Err(ObservationRefusal::InvalidReport));
}

#[test]
fn cancellation_during_output_hex_scan_never_returns_a_partial_observation() {
    let (_, mut receipt) = produce_outputs(false, StepOutcome::Succeeded);
    let output = receipt.report.jobs[0].steps[0].outputs.as_mut().unwrap();
    output.values = OutputValues::new([("a".into(), "x".repeat(MAX_OUTPUT_VALUE_BYTES))]).unwrap();
    output.captured_bytes = output.values.decoded_bytes() + 2;
    let frame = receipt.frame();
    let calls = Cell::new(0);
    let live = || {
        calls.set(calls.get() + 1);
        calls.get() < 10
    };
    assert_eq!(
        decode_trusted_observation(
            &frame,
            Commitment::of_bytes(&frame),
            MAX_OBSERVATION_BYTES,
            &live
        ),
        Err(ObservationRefusal::Cancelled)
    );
    assert_eq!(calls.get(), 10);
    assert!(decode(&frame).is_ok());
}
