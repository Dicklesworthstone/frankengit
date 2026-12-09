//! Typed predicates over settled observations. Values remain literal data;
//! missing producers never become empty strings or successful inequalities.
use super::{JobOutcome, JobReport, StepOutcome, WorkerFailure, output_values};
use fgit_schema::workflow::matrix::MatrixBinding;
use fgit_schema::workflow::{
    Comparison, Condition, ConditionPredicate, ConditionReference, Job, OutputValues, StatusGate,
};
use std::collections::BTreeMap;

/// Extend only the private predicate context with complete matrix results.
/// Membership comes from the immutable compiled bindings, never ID spelling.
/// Callers retain the individual observations in reports, status and check facts;
/// these derived values do not represent additional executions or green checks.
pub(crate) fn extend_matrix_results<'a>(
    jobs: &'a [Job],
    completed: &mut BTreeMap<&'a str, JobOutcome>,
) {
    let mut groups = BTreeMap::new();
    for job in jobs {
        let Some(binding) = &job.matrix else { continue };
        let result = groups
            .entry(binding.source_job())
            .or_insert(Some(JobOutcome::Succeeded));
        *result = matrix_result_pair(*result, completed.get(job.id.as_str()).copied());
    }
    for (group, result) in groups {
        if let Some(result) = result {
            completed.insert(group, result);
        } else {
            completed.remove(group);
        }
    }
}

fn matrix_result_pair(left: Option<JobOutcome>, right: Option<JobOutcome>) -> Option<JobOutcome> {
    use JobOutcome::{Cancelled, Failed, OutputLimit, Refused, Skipped, Succeeded, TimedOut};
    match (left?, right?) {
        (Refused, _) | (_, Refused) => None,
        (Failed | TimedOut | OutputLimit, _) | (_, Failed | TimedOut | OutputLimit) => Some(Failed),
        (Cancelled, _) | (_, Cancelled) => Some(Cancelled),
        (Skipped, _) | (_, Skipped) => Some(Skipped),
        (Succeeded, Succeeded) => Some(Succeeded),
    }
}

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

#[cfg(test)]
mod matrix_result_tests {
    use super::*;

    #[test]
    fn complete_results_follow_the_declared_precedence_for_every_outcome_pair() {
        use JobOutcome::{
            Cancelled as C, Failed as F, OutputLimit as O, Refused as R, Skipped as K,
            Succeeded as S, TimedOut as T,
        };
        let outcomes = [S, F, T, O, C, K, R];
        let expected = [
            [Some(S), Some(F), Some(F), Some(F), Some(C), Some(K), None],
            [Some(F), Some(F), Some(F), Some(F), Some(F), Some(F), None],
            [Some(F), Some(F), Some(F), Some(F), Some(F), Some(F), None],
            [Some(F), Some(F), Some(F), Some(F), Some(F), Some(F), None],
            [Some(C), Some(F), Some(F), Some(F), Some(C), Some(C), None],
            [Some(K), Some(F), Some(F), Some(F), Some(C), Some(K), None],
            [None, None, None, None, None, None, None],
        ];
        for (i, left) in outcomes.into_iter().enumerate() {
            for (j, right) in outcomes.into_iter().enumerate() {
                assert_eq!(
                    matrix_result_pair(Some(left), Some(right)),
                    expected[i][j],
                    "{left:?}, {right:?}"
                );
            }
            assert_eq!(matrix_result_pair(None, Some(left)), None);
            assert_eq!(matrix_result_pair(Some(left), None), None);
        }
        assert_eq!(matrix_result_pair(None, None), None);
    }

    #[test]
    fn group_context_requires_all_exact_members_and_does_not_replace_observations() {
        let graph = fgit_schema::workflow::compile(
            "name: groups\non: push\njobs:\n  build:\n    runs-on: fgit-trusted-local\n    strategy:\n      matrix:\n        target: [one, two]\n    steps:\n      - run: true\n  build__matrix_decoy:\n    runs-on: fgit-trusted-local\n    steps:\n      - run: true\n",
            &fgit_schema::workflow::Limits::default(),
        ).unwrap();
        let mut completed = BTreeMap::from([
            ("build__matrix_000", JobOutcome::Succeeded),
            ("build__matrix_decoy", JobOutcome::Failed),
        ]);
        extend_matrix_results(&graph.jobs, &mut completed);
        assert!(!completed.contains_key("build"));
        completed.insert("build__matrix_001", JobOutcome::TimedOut);
        extend_matrix_results(&graph.jobs, &mut completed);
        assert_eq!(completed["build"], JobOutcome::Failed);
        assert_eq!(completed["build__matrix_001"], JobOutcome::TimedOut);
        assert_eq!(completed["build__matrix_decoy"], JobOutcome::Failed);
        completed.insert("build__matrix_001", JobOutcome::Succeeded);
        extend_matrix_results(&graph.jobs, &mut completed);
        assert_eq!(completed["build"], JobOutcome::Succeeded);
        completed.remove("build__matrix_000");
        extend_matrix_results(&graph.jobs, &mut completed);
        assert!(!completed.contains_key("build"));
        completed.insert("build__matrix_000", JobOutcome::Refused);
        extend_matrix_results(&graph.jobs, &mut completed);
        assert!(!completed.contains_key("build"));
    }
}
