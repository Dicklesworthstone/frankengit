//! Output dataflow through the actual durable owner and private check journal.
use super::*;
use crate::coordinator::scoped_workflow::journaled::observations::{
    MAX_OBSERVATION_BYTES, decode_trusted_observation,
};
use crate::workflow::{StepContext, StepExecution, StepOutputCapture, StepOutputObservation};
use fgit_schema::workflow::OutputValues;
use std::fmt::Write as _;

const VALUE: &str = "π ${{ secrets.NOT_READ }}";
const OUTPUT_SOURCE: &str = "name: durable outputs\non: push\njobs:\n  first:\n    runs-on: fgit-trusted-local\n    outputs:\n      artifact: ${{ steps.emit.outputs.value }}\n    steps:\n      - id: emit\n        run: producer\n  second:\n    runs-on: fgit-trusted-local\n    needs: first\n    env:\n      INPUT: ${{ needs.first.outputs.artifact }}\n    steps:\n      - run: consumer\n";

struct OutputExecutor {
    inner: Executor,
    consumers: usize,
}
impl WorkflowExecutor for OutputExecutor {
    fn supports_step_context(&self) -> bool {
        true
    }
    fn supports_output_values(&self) -> bool {
        true
    }
    fn begin_job(
        &mut self,
        index: usize,
        job: &fgit_schema::workflow::Job,
        live: &dyn Fn() -> bool,
    ) -> Result<(), WorkerFailure> {
        self.inner.begin_job(index, job, live)
    }
    fn execute_step(
        &mut self,
        index: usize,
        script: &str,
        limits: StepLimits,
        live: &dyn Fn() -> bool,
    ) -> Result<StepObservation, WorkerFailure> {
        self.inner.execute_step(index, script, limits, live)
    }
    fn execute_step_with_output_values(
        &mut self,
        index: usize,
        script: &str,
        context: &StepContext,
        limits: StepLimits,
        capture: Option<StepOutputCapture<'_>>,
        live: &dyn Fn() -> bool,
    ) -> Result<StepExecution, WorkerFailure> {
        if script == "consumer" {
            assert!(context.needs_environment().is_empty());
            assert_eq!(
                context.environment().get("INPUT").map(String::as_str),
                Some(VALUE)
            );
            self.consumers += 1;
        }
        let outputs = capture.map(|capture| {
            assert_eq!(capture.step_id, "emit");
            let values = OutputValues::new([("value".into(), VALUE.into())]).unwrap();
            let captured_bytes = values.decoded_bytes() + 2;
            assert!(captured_bytes <= capture.max_bytes);
            StepOutputObservation {
                values,
                captured_bytes,
            }
        });
        Ok(StepExecution {
            observation: self.inner.execute_step(index, script, limits, live)?,
            outputs,
            process_usage: crate::workflow::StepProcessUsage::default(),
        })
    }
    fn finish_job(&mut self, retain: bool) -> Result<(), WorkerFailure> {
        self.inner.finish_job(retain)
    }
}

#[test]
fn completed_output_dataflow_reopens_with_same_values_and_no_executor_support_required() {
    let temp = Temp::new();
    let mut c = coordinator();
    let mut p = enqueue(&mut c, 1, OUTPUT_SOURCE);
    let binding = c.trusted_attempt_binding(&p, scope(), 200).unwrap();
    let mut journal =
        FileCheckJournal::create(&temp.journal(), scope(), CheckJournalLimits::default()).unwrap();
    let mut owner = FileWorkflowAttempt::create(&temp.attempt(), binding).unwrap();
    let mut executor = OutputExecutor {
        inner: Executor::new(temp.attempt()),
        consumers: 0,
    };
    let receipt = c
        .execute_trusted_workflow_durable(
            &mut p,
            &mut executor,
            &mut journal,
            &mut owner,
            200,
            &|| true,
        )
        .unwrap();
    assert_eq!(executor.consumers, 1);
    assert_eq!(executor.inner.starts, 2);
    assert_eq!(executor.inner.closes, 2);
    let observed = decode_trusted_observation(
        receipt.frame(),
        Commitment::of_bytes(receipt.frame()),
        MAX_OBSERVATION_BYTES,
        &|| true,
    )
    .unwrap();
    assert_eq!(
        observed.report().jobs[0]
            .output_values
            .as_ref()
            .unwrap()
            .get("artifact"),
        Some(VALUE)
    );
    let pin = owner.pin();
    drop(owner);
    drop(journal);
    drop(p);
    drop(c);
    let owner_before = fs::read(temp.attempt()).unwrap();
    let journal_before = fs::read(temp.journal()).unwrap();

    let mut c = coordinator();
    let mut p = enqueue(&mut c, 1, OUTPUT_SOURCE);
    let mut owner =
        FileWorkflowAttempt::open(&temp.attempt(), binding, Some(pin), &|| true).unwrap();
    let mut journal = FileCheckJournal::open(
        &temp.journal(),
        scope(),
        CheckJournalLimits::default(),
        Some(receipt.journal_pin()),
        &|| true,
    )
    .unwrap();
    // This executor deliberately has no output support: recovery only returns
    // archived evidence and must not preflight or run the workflow again.
    let mut no_work = Executor::new(temp.attempt());
    let again = c
        .execute_trusted_workflow_durable(
            &mut p,
            &mut no_work,
            &mut journal,
            &mut owner,
            200,
            &|| false,
        )
        .unwrap();
    assert_eq!(again, receipt);
    assert_eq!(no_work.starts, 0);
    assert_eq!(no_work.closes, 0);
    assert_eq!(owner.pin(), pin);
    assert!(c.eligible_jobs(p.run_id()).unwrap().is_empty());
    drop(owner);
    drop(journal);
    assert_eq!(fs::read(temp.attempt()).unwrap(), owner_before);
    assert_eq!(fs::read(temp.journal()).unwrap(), journal_before);

    // Changing an export binding cannot adopt the already completed attempt.
    let changed = OUTPUT_SOURCE.replace("steps.emit.outputs.value", "steps.emit.outputs.other");
    let mut other = coordinator();
    let p = enqueue(&mut other, 1, &changed);
    let changed_binding = other.trusted_attempt_binding(&p, scope(), 200).unwrap();
    assert_ne!(changed_binding, binding);
    assert_eq!(
        FileWorkflowAttempt::open(&temp.attempt(), changed_binding, Some(pin), &|| true).err(),
        Some(WorkflowAttemptRefusal::IdentityMismatch)
    );
}

#[test]
fn unsupported_output_executor_refuses_before_start_and_same_attempt_can_retry() {
    let temp = Temp::new();
    let mut c = coordinator();
    let mut p = enqueue(&mut c, 1, OUTPUT_SOURCE);
    let binding = c.trusted_attempt_binding(&p, scope(), 200).unwrap();
    let mut journal =
        FileCheckJournal::create(&temp.journal(), scope(), CheckJournalLimits::default()).unwrap();
    let mut owner = FileWorkflowAttempt::create(&temp.attempt(), binding).unwrap();
    let owner_pin = owner.pin();
    let journal_pin = journal.pin();
    let owner_before = fs::read(temp.attempt()).unwrap();
    let journal_before = fs::read(temp.journal()).unwrap();
    let pending = c.pending_check_fact_count();
    let mut unsupported = Executor::new(temp.attempt());
    let refusal = c
        .execute_trusted_workflow_durable(
            &mut p,
            &mut unsupported,
            &mut journal,
            &mut owner,
            200,
            &|| true,
        )
        .unwrap_err();
    assert_eq!(
        refusal,
        WorkflowAttemptRefusal::Execution(Box::new(crate::CoordinatorRefusal::WorkflowRefusal(
            crate::workflow::WorkflowError::UnsupportedOutputValues
        ),))
    );
    assert_eq!(owner.status(), WorkflowAttemptStatus::Prepared);
    assert_eq!(owner.pin(), owner_pin);
    assert_eq!(journal.pin(), journal_pin);
    assert_eq!(c.pending_check_fact_count(), pending);
    assert_eq!(unsupported.starts, 0);
    assert_eq!(unsupported.closes, 0);
    assert!(p.receipt().is_none());
    assert_eq!(fs::read(temp.attempt()).unwrap(), owner_before);
    assert_eq!(fs::read(temp.journal()).unwrap(), journal_before);

    let mut supported = OutputExecutor {
        inner: Executor::new(temp.attempt()),
        consumers: 0,
    };
    let receipt = c
        .execute_trusted_workflow_durable(
            &mut p,
            &mut supported,
            &mut journal,
            &mut owner,
            200,
            &|| true,
        )
        .unwrap();
    assert_eq!(owner.status(), WorkflowAttemptStatus::Completed);
    assert_eq!(supported.inner.starts, 2);
    assert_eq!(supported.inner.closes, 2);
    assert_eq!(supported.consumers, 1);
    assert_eq!(receipt.frame(), p.receipt().unwrap().frame());
    c.verify_quiescence().unwrap();
}

#[test]
fn named_step_output_framing_is_reserved_before_the_durable_start() {
    for named in [false, true] {
        let temp = Temp::new();
        let mut source = "name: bounded capture\non: push\njobs:\n  build:\n    runs-on: fgit-trusted-local\n    steps:\n".to_owned();
        for index in 0..32 {
            if named {
                let _ = writeln!(source, "      - id: step_{index}\n        run: step");
            } else {
                source.push_str("      - run: step\n");
            }
        }
        let mut c = coordinator();
        let mut p = enqueue(&mut c, 1, &source);
        let binding = c.trusted_attempt_binding(&p, scope(), 200).unwrap();
        let mut journal = FileCheckJournal::create(
            &temp.journal(),
            scope(),
            CheckJournalLimits {
                evidence_bytes: 120_000,
                ..CheckJournalLimits::default()
            },
        )
        .unwrap();
        let mut owner = FileWorkflowAttempt::create(&temp.attempt(), binding).unwrap();
        let pin = journal.pin();
        let owner_pin = owner.pin();
        let mut executor = OutputExecutor {
            inner: Executor::new(temp.attempt()),
            consumers: 0,
        };
        let result = c.execute_trusted_workflow_durable(
            &mut p,
            &mut executor,
            &mut journal,
            &mut owner,
            200,
            &|| true,
        );
        if named {
            assert_eq!(
                result.err(),
                Some(WorkflowAttemptRefusal::Custody(
                    CheckDeliveryRefusal::BatchTooLarge
                ))
            );
            assert_eq!(owner.status(), WorkflowAttemptStatus::Prepared);
            assert_eq!(owner.pin(), owner_pin);
            assert_eq!(journal.pin(), pin);
            assert_eq!(executor.inner.starts, 0);
            assert_eq!(executor.inner.closes, 0);
            assert!(p.receipt().is_none());
        } else {
            assert!(result.is_ok());
            assert_eq!(executor.inner.starts, 1);
            assert_eq!(executor.inner.closes, 1);
        }
    }
}
