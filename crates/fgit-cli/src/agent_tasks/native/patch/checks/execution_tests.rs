use super::*;
use fgit_runner::workflow::{JobReport, StepObservation, StepOutcome, StepReport};

fn observed(outcome: StepOutcome, exit_code: Option<i32>) -> WorkflowReport {
    WorkflowReport {
        source: Commitment::of_bytes(b"source"),
        graph: Commitment::of_bytes(b"graph"),
        limits: WorkflowLimits::default(),
        jobs: vec![JobReport {
            output_values: None,
            id: "check".into(),
            outcome: JobOutcome::Failed,
            failure: None,
            steps: vec![StepReport {
                id: None,
                outputs: None,
                index: 0,
                name: None,
                script: Commitment::of_bytes(b"silent child"),
                shell: None,
                continue_on_error: false,
                outcome_tolerated: false,
                observation: StepObservation {
                    outcome,
                    exit_code,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    elapsed_millis: 50,
                    output_complete: true,
                    retain_workspace: false,
                },
            }],
        }],
    }
}

#[test]
fn silent_reaped_timeouts_and_cancellations_never_claim_no_process_started() {
    for outcome in [StepOutcome::TimedOut, StepOutcome::Cancelled] {
        let report = observed(outcome, None);
        assert_eq!(process_started(&report), None);
        assert_eq!(observed_process_value(&report), Value::Null);
    }
    assert_eq!(
        process_started(&observed(StepOutcome::Succeeded, Some(0))),
        Some(true)
    );
    assert_eq!(
        process_started(&observed(StepOutcome::Failed, Some(7))),
        Some(true)
    );
    let mut with_output = observed(StepOutcome::TimedOut, None);
    with_output.jobs[0].steps[0].observation.stdout = b"started".to_vec();
    assert_eq!(process_started(&with_output), Some(true));
}

#[test]
fn only_verified_skipped_history_can_assert_no_attempted_process() {
    let mut report = observed(StepOutcome::Cancelled, None);
    report.jobs[0].steps.clear();
    report.jobs[0].outcome = JobOutcome::Refused;
    assert_eq!(process_started(&report), None);
    report.jobs[0].outcome = JobOutcome::Skipped;
    assert_eq!(process_started(&report), Some(false));
}

#[test]
fn retained_root_parser_refuses_noncanonical_or_inexact_pins() {
    let value = "ab".repeat(32);
    assert_eq!(parse_root(&value).unwrap(), [0xab; 32]);
    for invalid in [
        value.to_uppercase(),
        "0".repeat(63),
        "g".repeat(64),
        "00".repeat(33),
    ] {
        assert!(parse_root(&invalid).is_err());
    }
}
