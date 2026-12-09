//! Typed predicates over settled observations. Values remain literal data;
//! missing producers never become empty strings or successful inequalities.
use super::{JobOutcome, JobReport, StepOutcome, WorkerFailure, output_values};
use fgit_schema::workflow::matrix::MatrixBinding;
use fgit_schema::workflow::{
    Comparison, Condition, ConditionPredicate, ConditionReference, OutputValues, StatusGate,
};
use std::collections::BTreeMap;

/// Shared with the coordinator's independent admission check. Both consumers
/// see only final job outcomes and exports retained after workspace/log close.
pub(crate) fn job_condition(
    condition: &Condition,
    needs: &[String],
    completed: &BTreeMap<&str, JobOutcome>,
    exported: &BTreeMap<String, OutputValues>,
) -> Result<bool, WorkerFailure> {
    let states = needs
        .iter()
        .filter_map(|need| completed.get(need.as_str()).copied())
        .collect::<Vec<_>>();
    if states.len() != needs.len()
        || states
            .iter()
            .any(|state| matches!(state, JobOutcome::Cancelled | JobOutcome::Refused))
    {
        return Ok(false);
    }
    let gate = match condition.status_gate() {
        StatusGate::Success => states.iter().all(|state| *state == JobOutcome::Succeeded),
        StatusGate::Failure => states.iter().any(|state| {
            matches!(
                state,
                JobOutcome::Failed | JobOutcome::TimedOut | JobOutcome::OutputLimit
            )
        }),
        StatusGate::Always => true,
    };
    if !gate {
        return Ok(false);
    }
    condition.evaluate_predicates(|predicate| {
        let actual = dependency_value(&predicate.reference, completed, exported);
        compare(predicate, actual)
    })
}

/// Skips are scheduler state, never fabricated process observations. Keeping
/// them explicitly also prevents an absent, future or unobserved step from
/// silently acquiring the same status as a condition-false predecessor.
#[derive(Default)]
pub(super) struct StepStates<'a> {
    states: BTreeMap<&'a str, (&'static str, &'static str)>,
}
impl<'a> StepStates<'a> {
    pub(super) fn skipped(&mut self, id: Option<&'a str>) {
        if let Some(id) = id {
            self.states.insert(id, ("skipped", "skipped"));
        }
    }

    pub(super) fn observed(&mut self, id: Option<&'a str>, outcome: StepOutcome, tolerated: bool) {
        let Some(id) = id else { return };
        let outcome = match outcome {
            StepOutcome::Succeeded => "success",
            StepOutcome::Failed | StepOutcome::TimedOut | StepOutcome::OutputLimit => "failure",
            StepOutcome::Cancelled => "cancelled",
            // No later predicate may treat uncertain containment as an
            // ordinary command result, even if an adapter supplied an exit.
            StepOutcome::ContainmentFailure => return,
        };
        let conclusion = if tolerated { "success" } else { outcome };
        self.states.insert(id, (outcome, conclusion));
    }
}

pub(super) fn step_condition(
    condition: &Condition,
    ordinary_failed: bool,
    matrix: Option<&MatrixBinding>,
    completed: &BTreeMap<&str, JobOutcome>,
    exported: &BTreeMap<String, OutputValues>,
    states: &StepStates<'_>,
    report: &JobReport,
) -> Result<bool, WorkerFailure> {
    let gate = match condition.status_gate() {
        StatusGate::Success => !ordinary_failed,
        StatusGate::Failure => ordinary_failed,
        StatusGate::Always => true,
    };
    if !gate {
        return Ok(false);
    }
    condition.evaluate_predicates(|predicate| {
        let actual = match &predicate.reference {
            ConditionReference::MatrixValue { name } => matrix
                .and_then(|m| m.values().get(name))
                .map(String::as_str),
            ConditionReference::StepOutcome { step } => {
                states.states.get(step.as_str()).map(|state| state.0)
            }
            ConditionReference::StepConclusion { step } => {
                states.states.get(step.as_str()).map(|state| state.1)
            }
            ConditionReference::StepOutput(reference) => {
                output_values::observed_step_value(report, reference)
            }
            reference => dependency_value(reference, completed, exported),
        };
        compare(predicate, actual)
    })
}

fn dependency_value<'a>(
    reference: &ConditionReference,
    completed: &BTreeMap<&str, JobOutcome>,
    exported: &'a BTreeMap<String, OutputValues>,
) -> Option<&'a str> {
    match reference {
        ConditionReference::NeedsResult { job } => match completed.get(job.as_str())? {
            JobOutcome::Succeeded => Some("success"),
            JobOutcome::Failed | JobOutcome::TimedOut | JobOutcome::OutputLimit => Some("failure"),
            JobOutcome::Skipped => Some("skipped"),
            JobOutcome::Cancelled => Some("cancelled"),
            JobOutcome::Refused => None,
        },
        ConditionReference::NeedsOutput(reference)
            if completed.get(reference.job_id()) == Some(&JobOutcome::Succeeded) =>
        {
            exported
                .get(reference.job_id())?
                .get(reference.output_name())
        }
        _ => None,
    }
}

fn compare(predicate: &ConditionPredicate, actual: Option<&str>) -> Result<bool, WorkerFailure> {
    let actual = actual.ok_or_else(|| {
        WorkerFailure::new(
            "required condition value is unavailable from a settled producer",
            false,
        )
    })?;
    Ok(match predicate.comparison {
        Comparison::Eq => actual == predicate.value.as_str(),
        Comparison::Ne => actual != predicate.value.as_str(),
    })
}
