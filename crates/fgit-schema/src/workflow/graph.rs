//! The versioned workflow graph and the lowering that produces it.
//!
//! # Determinism is the acceptance
//!
//! *"Identical source/profile produces byte-identical graph and diagnostics
//! across runs/worker counts/claimed targets."* Everything here is ordered by
//! a rule rather than by arrival:
//!
//! * triggers are sorted and deduplicated, so `[push, pull_request]` and
//!   `[pull_request, push, push]` lower to the same bytes;
//! * `needs` is sorted within a job for the same reason;
//! * jobs are emitted in **topological order with a lexicographic tie-break**,
//!   so two jobs that could run in either order always appear in one;
//! * steps keep source order, because for steps the order IS the meaning.
//!
//! Nothing iterates a map. [`CANONICAL_VERSION`] is stamped into the canonical
//! bytes so a future change to any of these rules is a visible version bump
//! rather than a silent reordering of everyone's goldens.

pub use super::conditions::Condition;
use crate::workflow::defaults::{DefaultsScope, RunDefaults};
use crate::workflow::registry;
use crate::workflow::yaml::{Node, Span};
use crate::workflow::{
    StepContext, StepOutputReference, TimeoutMinutes, WorkflowRefusal, conditions, context,
    deadline, inputs, matrix, outputs,
};
use std::collections::BTreeMap;

/// Version of the canonical byte form.
///
/// Bump this when an ordering or normalization rule changes. A golden that
/// moves without this moving is a bug.
pub const CANONICAL_VERSION: &str = "fgit-workflow/v1";

/// Extended graph form selected only when a step has explicit process context.
pub const CONTEXT_CANONICAL_VERSION: &str = "fgit-workflow/v2";

/// Static matrix variants bind origin and all values, even unused axes.
pub const MATRIX_CANONICAL_VERSION: &str = "fgit-workflow/v3";

/// Explicit job or step deadlines bind caps in addition to context and matrices.
pub const DEADLINE_CANONICAL_VERSION: &str = "fgit-workflow/v4";

/// Ordered branch filters are committed execution-selection inputs.
pub const TRIGGER_CANONICAL_VERSION: &str = "fgit-workflow/v5";
/// Complete changed-path selection bound to exact event coordinates.
pub const PATH_CANONICAL_VERSION: &str = "fgit-workflow/v6";
/// Explicit tag filters select the tag namespace without changing old graph bytes.
pub const TAG_CANONICAL_VERSION: &str = "fgit-workflow/v7";
/// Explicit closed shell profiles bind interpreter semantics without changing old graphs.
pub const SHELL_CANONICAL_VERSION: &str = "fgit-workflow/v8";
/// Default/explicit fail-fast matrix groups bind their execution policy.
/// Explicit fail-fast:false graphs retain their existing canonical version.
pub const MATRIX_FAIL_FAST_CANONICAL_VERSION: &str = "fgit-workflow/v9";
/// Explicit step-local ordinary-failure tolerance binds the execution policy.
/// Omitted and false values retain their existing canonical graph bytes.
pub const CONTINUE_ON_ERROR_CANONICAL_VERSION: &str = "fgit-workflow/v10";
/// Named step outputs and direct-dependency environment bindings.
/// Graphs without these inputs retain every existing canonical byte.
pub const OUTPUT_CANONICAL_VERSION: &str = "fgit-workflow/v11";
/// Earlier same-job step outputs used as literal environment inputs.
/// Output-only v11 graphs retain their existing canonical bytes.
pub const STEP_OUTPUT_CANONICAL_VERSION: &str = "fgit-workflow/v12";
/// Comparisons bind their status gate, typed reference, operation and literal.
/// Status-only conditions retain every previous canonical byte.
pub const CONDITION_CANONICAL_VERSION: &str = "fgit-workflow/v13";
/// Multiple comparisons with ordered short-circuit selection.
pub const COMPOUND_CONDITION_CANONICAL_VERSION: &str = "fgit-workflow/v14";
/// Step predicates over the immutable values selected for this matrix job.
pub const MATRIX_CONDITION_CANONICAL_VERSION: &str = "fgit-workflow/v15";
/// Result predicates over every settled member of a direct matrix dependency.
pub const MATRIX_RESULT_CANONICAL_VERSION: &str = "fgit-workflow/v16";
/// Typed manual input declarations and the complete one-shot resolved binding.
/// Workflows with no declared inputs retain their previous canonical bytes.
pub const DISPATCH_INPUT_CANONICAL_VERSION: &str = "fgit-workflow/v17";

/// One accepted trigger.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Trigger {
    /// Optional ordered branch filter.
    pub branch_filter: Option<super::triggers::BranchFilter>,
    /// Optional ordered tag filter. Only push triggers admit this selection.
    pub tag_filter: Option<super::triggers::TagFilter>,
    /// Optional complete changed-path selection.
    pub path_filter: Option<super::triggers::PathFilter>,
    /// Trigger name as written.
    pub name: String,
    /// Where it came from.
    pub span: Span,
}

/// One step of a job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    /// Optional stable output producer identity, unique within this job.
    pub id: Option<String>,
    /// Display name, absent when the step declares none.
    pub name: Option<String>,
    /// The command line, preserved verbatim.
    pub run: String,
    /// Native terminal-state predicate. Default is success().
    pub condition: Condition,
    /// Tolerate only an ordinary nonzero process exit, retaining its raw failure.
    /// Cancellation, resource refusal and lost containment are never tolerated.
    pub continue_on_error: bool,
    /// Literal process environment and workspace-relative directory.
    pub context: StepContext,
    /// Optional local cap, intersected with job and operator time ceilings.
    pub timeout_minutes: Option<TimeoutMinutes>,
    /// Where the step came from.
    pub span: Span,
}

/// One job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Job {
    /// Job identifier, unique within the workflow.
    pub id: String,
    /// Runner label.
    pub runs_on: String,
    /// Job identifiers this job depends on, sorted.
    pub needs: Vec<String>,
    /// Steps in source order, which is execution order.
    pub steps: Vec<Step>,
    /// Exact exported names bound to an explicitly identified step output.
    pub outputs: BTreeMap<String, StepOutputReference>,
    /// Dependency terminal-state predicate. Default is success().
    pub condition: Condition,
    /// Optional absolute job duration from workspace startup through cleanup.
    pub timeout_minutes: Option<TimeoutMinutes>,
    /// Origin and literal values for a static matrix variant.
    pub matrix: Option<matrix::MatrixBinding>,
    /// Where the job came from.
    pub span: Span,
}

/// A lowered workflow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkflowGraph {
    /// Display name.
    pub name: String,
    /// Triggers, sorted and deduplicated.
    pub triggers: Vec<Trigger>,
    /// Jobs in topological order with a lexicographic tie-break.
    pub jobs: Vec<Job>,
    /// Declaration and one-shot resolution state cannot be forged by callers.
    pub(super) dispatch_inputs: inputs::DispatchInputs,
    /// Span of the whole document.
    pub span: Span,
}

/// Escapes a field for the canonical byte form.
///
/// Tab and newline are the field and record separators, so a value containing
/// one has to be escaped or a crafted `run:` could forge a record. Backslash is
/// escaped first, otherwise `\t` in the source and an escaped tab would decode
/// to the same bytes.
pub(super) fn escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
}

impl WorkflowGraph {
    /// A nonempty manual input declaration, whether bound or not.
    #[must_use]
    pub fn has_dispatch_inputs(&self) -> bool {
        !self.dispatch_inputs.is_empty()
    }

    /// Definition graphs with declarations must be bound before any execution.
    /// Requiredness is checked at binding, so unselected workflows can compile.
    #[must_use]
    pub fn has_unbound_dispatch_inputs(&self) -> bool {
        self.dispatch_inputs.is_unbound()
    }

    /// Complete typed values, including defaults and unused declarations.
    #[must_use]
    pub const fn resolved_dispatch_inputs(
        &self,
    ) -> Option<&BTreeMap<String, super::DispatchInputValue>> {
        self.dispatch_inputs.resolved()
    }

    /// Validate an invocation and create an immutable resolved graph. Input
    /// values enter only owned environment strings, never executable text.
    pub fn bind_dispatch_inputs(
        &self,
        supplied: &[(String, String)],
    ) -> Result<Self, WorkflowRefusal> {
        inputs::bind(self, supplied)
    }

    /// The canonical byte form: one record per line, tab-separated fields.
    ///
    /// This is the normative identity of the graph. It is deliberately a flat
    /// text table rather than a nested encoding: a reviewer can read a diff of
    /// it, and every ordering rule the module doc states is visible in the
    /// output rather than implied by it.
    #[must_use]
    pub fn canonical_bytes(&self) -> String {
        let extended = self
            .jobs
            .iter()
            .any(|job| job.steps.iter().any(|step| !step.context.is_default()));
        let version = if self.has_dispatch_inputs() {
            DISPATCH_INPUT_CANONICAL_VERSION
        } else if self
            .conditions()
            .flat_map(Condition::predicates)
            .any(|term| match &term.reference {
                conditions::ConditionReference::NeedsResult { job } => {
                    self.jobs.iter().any(|member| {
                        member
                            .matrix
                            .as_ref()
                            .is_some_and(|binding| binding.source_job() == job)
                    })
                }
                _ => false,
            })
        {
            MATRIX_RESULT_CANONICAL_VERSION
        } else if self
            .conditions()
            .flat_map(Condition::predicates)
            .any(|term| {
                matches!(
                    term.reference,
                    conditions::ConditionReference::MatrixValue { .. }
                )
            })
        {
            MATRIX_CONDITION_CANONICAL_VERSION
        } else if self
            .conditions()
            .any(|condition| matches!(condition, Condition::Compound(_)))
        {
            COMPOUND_CONDITION_CANONICAL_VERSION
        } else if self.has_conditional_predicates() {
            CONDITION_CANONICAL_VERSION
        } else if self.has_step_output_bindings() {
            STEP_OUTPUT_CANONICAL_VERSION
        } else if self.has_output_values() {
            OUTPUT_CANONICAL_VERSION
        } else if self.has_continue_on_error() {
            CONTINUE_ON_ERROR_CANONICAL_VERSION
        } else if self.has_matrix_fail_fast() {
            MATRIX_FAIL_FAST_CANONICAL_VERSION
        } else if self.has_explicit_shells() {
            SHELL_CANONICAL_VERSION
        } else if self.has_tag_filters() {
            TAG_CANONICAL_VERSION
        } else if self.has_path_filters() {
            PATH_CANONICAL_VERSION
        } else if self.has_branch_filters() {
            TRIGGER_CANONICAL_VERSION
        } else if self.has_deadlines() {
            DEADLINE_CANONICAL_VERSION
        } else if self.jobs.iter().any(|job| job.matrix.is_some()) {
            MATRIX_CANONICAL_VERSION
        } else if extended {
            CONTEXT_CANONICAL_VERSION
        } else {
            CANONICAL_VERSION
        };
        let mut lines = vec![version.to_owned()];
        lines.push(format!("name\t{}", escape(&self.name)));
        self.dispatch_inputs.append_canonical(&mut lines);
        for trigger in &self.triggers {
            lines.push(format!("trigger\t{}", escape(&trigger.name)));
            if let Some(filter) = &trigger.branch_filter {
                for pattern in filter.patterns() {
                    lines.push(format!(
                        "trigger-branch\t{}\t{}\t{}",
                        escape(&trigger.name),
                        filter.field(),
                        escape(pattern)
                    ));
                }
            }
            if let Some(filter) = &trigger.tag_filter {
                for pattern in filter.patterns() {
                    lines.push(format!(
                        "trigger-tag\t{}\t{}\t{}",
                        escape(&trigger.name),
                        filter.field(),
                        escape(pattern)
                    ));
                }
            }
            if let Some(filter) = &trigger.path_filter {
                for pattern in filter.patterns() {
                    lines.push(format!(
                        "trigger-path\t{}\t{}\t{}",
                        escape(&trigger.name),
                        filter.field(),
                        escape(pattern)
                    ));
                }
            }
        }
        for job in &self.jobs {
            lines.push(format!(
                "job\t{}\t{}",
                escape(&job.id),
                escape(&job.runs_on)
            ));
            if let Some(binding) = &job.matrix {
                lines.push(format!(
                    "matrix-origin\t{}\t{}",
                    escape(&job.id),
                    escape(binding.source_job())
                ));
                if binding.fail_fast() {
                    lines.push(format!("matrix-fail-fast\t{}\ttrue", escape(&job.id)));
                }
                for (key, value) in binding.values() {
                    lines.push(format!(
                        "matrix-value\t{}\t{}\t{}",
                        escape(&job.id),
                        escape(key),
                        escape(value)
                    ));
                }
            }
            if job.condition != Condition::Success {
                lines.push(format!(
                    "job-if\t{}\t{}",
                    escape(&job.id),
                    escape(&job.condition.token())
                ));
            }
            if let Some(timeout) = job.timeout_minutes {
                lines.push(format!(
                    "job-timeout-minutes\t{}\t{}",
                    escape(&job.id),
                    timeout.minutes()
                ));
            }
            for need in &job.needs {
                lines.push(format!("need\t{}\t{}", escape(&job.id), escape(need)));
            }
            for (name, reference) in &job.outputs {
                lines.push(format!(
                    "job-output\t{}\t{}\t{}\t{}",
                    escape(&job.id),
                    escape(name),
                    escape(reference.step_id()),
                    escape(reference.output_name()),
                ));
            }
            for (index, step) in job.steps.iter().enumerate() {
                lines.push(format!(
                    "step\t{}\t{index}\t{}\t{}",
                    escape(&job.id),
                    escape(step.name.as_deref().unwrap_or("")),
                    escape(&step.run)
                ));
                if let Some(id) = &step.id {
                    lines.push(format!(
                        "step-id\t{}\t{index}\t{}",
                        escape(&job.id),
                        escape(id)
                    ));
                }
                for (key, value) in step.context.environment() {
                    lines.push(format!(
                        "step-env\t{}\t{index}\t{}\t{}",
                        escape(&job.id),
                        escape(key),
                        escape(value)
                    ));
                }
                for (key, reference) in step.context.needs_environment() {
                    lines.push(format!(
                        "step-env-output\t{}\t{index}\t{}\t{}\t{}",
                        escape(&job.id),
                        escape(key),
                        escape(reference.job_id()),
                        escape(reference.output_name()),
                    ));
                }
                for (key, reference) in step.context.step_environment() {
                    lines.push(format!(
                        "step-env-step-output\t{}\t{index}\t{}\t{}\t{}",
                        escape(&job.id),
                        escape(key),
                        escape(reference.step_id()),
                        escape(reference.output_name()),
                    ));
                }
                for (key, reference) in step.context.dispatch_environment() {
                    lines.push(format!(
                        "step-env-input\t{}\t{index}\t{}\t{}",
                        escape(&job.id),
                        escape(key),
                        escape(reference.name())
                    ));
                }
                if let Some(directory) = step.context.working_directory() {
                    lines.push(format!(
                        "step-cwd\t{}\t{index}\t{}",
                        escape(&job.id),
                        escape(directory)
                    ));
                }
                if let Some(shell) = step.context.shell() {
                    lines.push(format!(
                        "step-shell\t{}\t{index}\t{}",
                        escape(&job.id),
                        shell.token()
                    ));
                }
                if step.condition != Condition::Success {
                    lines.push(format!(
                        "step-if\t{}\t{index}\t{}",
                        escape(&job.id),
                        escape(&step.condition.token())
                    ));
                }
                if step.continue_on_error {
                    lines.push(format!(
                        "step-continue-on-error\t{}\t{index}\ttrue",
                        escape(&job.id)
                    ));
                }
                if let Some(timeout) = step.timeout_minutes {
                    lines.push(format!(
                        "step-timeout-minutes\t{}\t{index}\t{}",
                        escape(&job.id),
                        timeout.minutes()
                    ));
                }
            }
        }
        lines.join("\n") + "\n"
    }

    /// Job identifiers in emitted order.
    #[must_use]
    pub fn job_ids(&self) -> Vec<&str> {
        self.jobs.iter().map(|job| job.id.as_str()).collect()
    }

    /// Whether an execution adapter must implement workflow-authored time caps.
    #[must_use]
    pub fn has_deadlines(&self) -> bool {
        self.jobs.iter().any(|job| {
            job.timeout_minutes.is_some()
                || job.steps.iter().any(|step| step.timeout_minutes.is_some())
        })
    }

    /// Whether an execution adapter must implement explicit interpreter selection.
    #[must_use]
    pub fn has_explicit_shells(&self) -> bool {
        self.jobs
            .iter()
            .any(|job| job.steps.iter().any(|step| step.context.shell().is_some()))
    }

    /// Whether execution must preserve an explicitly tolerated ordinary failure.
    #[must_use]
    pub fn has_continue_on_error(&self) -> bool {
        self.jobs
            .iter()
            .any(|job| job.steps.iter().any(|step| step.continue_on_error))
    }

    /// Whether execution must evaluate comparisons over settled observations.
    #[must_use]
    pub fn has_conditional_predicates(&self) -> bool {
        self.conditions()
            .any(|condition| condition.predicates().next().is_some())
    }

    fn conditions(&self) -> impl Iterator<Item = &Condition> {
        self.jobs.iter().flat_map(|job| {
            std::iter::once(&job.condition).chain(job.steps.iter().map(|step| &step.condition))
        })
    }

    /// Whether execution requires native output capture and value resolution.
    #[must_use]
    pub fn has_output_values(&self) -> bool {
        self.jobs.iter().any(|job| {
            !job.outputs.is_empty()
                || job.steps.iter().any(|step| {
                    step.id.is_some()
                        || !step.context.needs_environment().is_empty()
                        || !step.context.step_environment().is_empty()
                })
        })
    }

    /// Whether execution resolves outputs from earlier steps of the same job.
    #[must_use]
    pub fn has_step_output_bindings(&self) -> bool {
        self.jobs.iter().any(|job| {
            job.steps
                .iter()
                .any(|step| !step.context.step_environment().is_empty())
        })
    }

    /// Whether an execution adapter must preserve matrix-local fail-fast.
    #[must_use]
    pub fn has_matrix_fail_fast(&self) -> bool {
        self.jobs.iter().any(|job| {
            job.matrix
                .as_ref()
                .is_some_and(matrix::MatrixBinding::fail_fast)
        })
    }
}

/// Refuses a construct that the registry marks unsupported or ambiguous.
fn refuse_construct(key: &'static str, span: Span) -> WorkflowRefusal {
    WorkflowRefusal::ConstructUnsupported {
        construct: key,
        reason: registry::reason_for(key),
        span,
    }
}

/// The scalar value of a node, or a shape refusal naming what was found.
fn expect_scalar<'a>(node: &'a Node, path: &'static str) -> Result<&'a str, WorkflowRefusal> {
    match node {
        Node::Scalar { value, .. } => Ok(value),
        other @ (Node::Mapping { .. } | Node::Sequence { .. }) => {
            Err(WorkflowRefusal::FieldShape {
                path,
                expected: "a scalar",
                observed: other.shape(),
                span: other.span(),
            })
        }
    }
}

/// A scalar or a sequence of scalars, as a list. The two spellings are the
/// normalization the registry promises for `workflow.on` and `job.needs`.
fn scalar_or_sequence(
    node: &Node,
    path: &'static str,
) -> Result<Vec<(String, Span)>, WorkflowRefusal> {
    match node {
        Node::Scalar { value, span } => Ok(vec![(value.clone(), *span)]),
        Node::Sequence { items, .. } => items
            .iter()
            .map(|item| expect_scalar(item, path).map(|value| (value.to_owned(), item.span())))
            .collect(),
        other @ Node::Mapping { .. } => Err(WorkflowRefusal::FieldShape {
            path,
            expected: "a scalar or a sequence of scalars",
            observed: other.shape(),
            span: other.span(),
        }),
    }
}

/// Checks every key of a mapping against an accepted set and the registry.
///
/// Three outcomes, and the middle one is why this is not a simple allow-list:
/// an accepted key passes, a key the registry knows and refuses produces the
/// registry's own reason, and anything else is [`WorkflowRefusal::FieldUnknown`].
/// An unrecognised key is never ignored — that would be the silent drop the
/// acceptance forbids.
fn check_keys(
    node: &Node,
    parent: &'static str,
    accepted: &[&str],
    known: &[(&str, &'static str)],
) -> Result<(), WorkflowRefusal> {
    let Node::Mapping { entries, .. } = node else {
        return Ok(());
    };
    for (key, _, span) in entries {
        if accepted.contains(&key.as_str()) {
            continue;
        }
        if let Some((_, construct)) = known.iter().find(|(name, _)| name == key) {
            return Err(refuse_construct(construct, *span));
        }
        return Err(WorkflowRefusal::FieldUnknown {
            key: key.clone().into(),
            parent,
            span: *span,
        });
    }
    Ok(())
}

/// Lowers one step.
fn lower_step(
    node: &Node,
    environment: &context::Environment,
    needs: &[String],
    defaults: RunDefaults<'_>,
    expanded_bytes: &mut usize,
) -> Result<Step, WorkflowRefusal> {
    check_keys(
        node,
        "a step",
        &[
            "id",
            "name",
            "run",
            "if",
            "env",
            "working-directory",
            "shell",
            "timeout-minutes",
            "continue-on-error",
        ],
        &[("uses", "step.uses"), ("with", "step.with")],
    )?;
    let Node::Mapping { .. } = node else {
        return Err(WorkflowRefusal::FieldShape {
            path: "jobs.<id>.steps[]",
            expected: "a mapping",
            observed: node.shape(),
            span: node.span(),
        });
    };
    let run = node
        .get("run")
        .ok_or_else(|| WorkflowRefusal::FieldMissing {
            path: "jobs.<id>.steps[].run",
            span: node.span(),
        })
        .and_then(|value| expect_scalar(value, "jobs.<id>.steps[].run"))?
        .to_owned();
    let name = match node.get("name") {
        Some(value) => Some(expect_scalar(value, "jobs.<id>.steps[].name")?.to_owned()),
        None => None,
    };
    let id = match node.get("id") {
        Some(value) => {
            let id = expect_scalar(value, "jobs.<id>.steps[].id")?;
            if !outputs::valid_output_identifier(id) {
                return Err(WorkflowRefusal::Malformed {
                    expected: "a 1..64-byte ASCII step identifier",
                    span: value.span(),
                });
            }
            Some(id.to_owned())
        }
        None => None,
    };
    Ok(Step {
        id,
        name,
        run,
        condition: conditions::lower(node.get("if"), "step.if", node.span())?,
        continue_on_error: continue_on_error(node.get("continue-on-error"))?,
        span: node.span(),
        context: context::lower(node, environment, needs, defaults, expanded_bytes)?,
        timeout_minutes: deadline::lower(node.get("timeout-minutes"), "step.timeout-minutes")?,
    })
}

/// Failure policy is a closed boolean, never an expression or YAML truthiness.
fn continue_on_error(node: Option<&Node>) -> Result<bool, WorkflowRefusal> {
    let Some(node) = node else {
        return Ok(false);
    };
    match expect_scalar(node, "jobs.<id>.steps[].continue-on-error")? {
        "false" => Ok(false),
        "true" => Ok(true),
        _ => Err(WorkflowRefusal::Malformed {
            expected: "literal true or false for step.continue-on-error",
            span: node.span(),
        }),
    }
}

/// Lowers one job.
pub(super) fn lower_job(
    id: &str,
    node: &Node,
    span: Span,
    workflow_environment: &context::Environment,
    workflow_defaults: RunDefaults<'_>,
    expanded_bytes: &mut usize,
) -> Result<Job, WorkflowRefusal> {
    check_keys(
        node,
        "a job",
        &[
            "runs-on",
            "needs",
            "steps",
            "outputs",
            "if",
            "timeout-minutes",
            "env",
            "defaults",
        ],
        &[
            ("strategy", "job.strategy"),
            ("permissions", "job.permissions"),
            ("environment", "job.environment"),
            ("services", "job.services"),
            ("container", "job.container"),
            ("continue-on-error", "job.continue-on-error"),
        ],
    )?;
    let runs_on = node
        .get("runs-on")
        .ok_or(WorkflowRefusal::FieldMissing {
            path: "jobs.<id>.runs-on",
            span,
        })
        .and_then(|value| expect_scalar(value, "jobs.<id>.runs-on"))?
        .to_owned();

    let mut needs: Vec<String> = match node.get("needs") {
        Some(value) => scalar_or_sequence(value, "jobs.<id>.needs")?
            .into_iter()
            .map(|(name, _)| name)
            .collect(),
        None => Vec::new(),
    };
    // Sorted and deduplicated: `needs: [a, b]` and `needs: [b, a, a]` express
    // the same dependency set and must produce the same bytes.
    needs.sort();
    needs.dedup();

    let steps_node = node.get("steps").ok_or(WorkflowRefusal::FieldMissing {
        path: "jobs.<id>.steps",
        span,
    })?;
    let Node::Sequence { items, .. } = steps_node else {
        return Err(WorkflowRefusal::FieldShape {
            path: "jobs.<id>.steps",
            expected: "a sequence",
            observed: steps_node.shape(),
            span: steps_node.span(),
        });
    };
    let explicit = context::lower_environment(node, context::EnvironmentScope::Job)?;
    context::validate_dependency_environment(&explicit, &needs, node.span())?;
    let environment =
        context::inherit_environment(workflow_environment, explicit, expanded_bytes, node.span())?;
    let defaults = RunDefaults::lower(node, DefaultsScope::Job)?.inherit(workflow_defaults);
    let steps = items
        .iter()
        .map(|step| lower_step(step, &environment, &needs, defaults, expanded_bytes))
        .collect::<Result<Vec<_>, _>>()?;

    let job = Job {
        id: id.to_owned(),
        matrix: None,
        runs_on,
        needs,
        steps,
        outputs: outputs::lower_exports(node)?,
        condition: conditions::lower(node.get("if"), "job.if", span)?,
        timeout_minutes: deadline::lower(node.get("timeout-minutes"), "job.timeout-minutes")?,
        span,
    };
    outputs::validate_job(&job)?;
    Ok(job)
}

/// Orders jobs topologically, breaking ties lexicographically.
///
/// Kahn's algorithm with the ready set kept sorted. The tie-break is the whole
/// point: without it two jobs with no dependency between them appear in
/// whichever order the input happened to list them, and the canonical bytes
/// stop being canonical.
fn topological_order(jobs: Vec<Job>, span: Span) -> Result<Vec<Job>, WorkflowRefusal> {
    let names: Vec<String> = jobs.iter().map(|job| job.id.clone()).collect();
    for job in &jobs {
        for need in &job.needs {
            if !names.contains(need) {
                return Err(WorkflowRefusal::NeedsUnknown {
                    job: job.id.clone().into(),
                    needs: need.clone().into(),
                    span: job.span,
                });
            }
        }
    }

    let mut remaining: Vec<Job> = jobs;
    let mut emitted: Vec<Job> = Vec::with_capacity(remaining.len());
    let mut done: Vec<String> = Vec::new();
    while !remaining.is_empty() {
        // Every job whose dependencies are already emitted, in name order.
        let mut ready: Vec<usize> = remaining
            .iter()
            .enumerate()
            .filter(|(_, job)| job.needs.iter().all(|need| done.contains(need)))
            .map(|(index, _)| index)
            .collect();
        ready.sort_by(|left, right| remaining[*left].id.cmp(&remaining[*right].id));

        let Some(&next) = ready.first() else {
            // Nothing is ready and jobs remain, so the rest form at least one
            // cycle. Report it in name order so the diagnostic is stable.
            let mut cycle: Vec<Box<str>> =
                remaining.iter().map(|job| job.id.clone().into()).collect();
            cycle.sort();
            return Err(WorkflowRefusal::NeedsCycle { cycle, span });
        };
        let job = remaining.remove(next);
        done.push(job.id.clone());
        emitted.push(job);
    }
    Ok(emitted)
}

/// Lowers a scanned document into a workflow graph.
pub fn lower(document: &Node) -> Result<WorkflowGraph, WorkflowRefusal> {
    let span = document.span();
    check_keys(
        document,
        "a workflow",
        &["name", "on", "jobs", "env", "defaults"],
        &[
            ("concurrency", "workflow.concurrency"),
            ("permissions", "job.permissions"),
            ("secrets", "workflow.secrets"),
        ],
    )?;
    let Node::Mapping { .. } = document else {
        return Err(WorkflowRefusal::FieldShape {
            path: "<document>",
            expected: "a mapping",
            observed: document.shape(),
            span,
        });
    };

    let name = document
        .get("name")
        .ok_or(WorkflowRefusal::FieldMissing { path: "name", span })
        .and_then(|value| expect_scalar(value, "name"))?
        .to_owned();

    let on = document
        .get("on")
        .ok_or(WorkflowRefusal::FieldMissing { path: "on", span })?;
    let triggers = super::triggers::lower(on)?;
    let dispatch_inputs = inputs::lower(on)?;
    inputs::validate_source_bindings(document, &dispatch_inputs)?;

    let jobs_node = document
        .get("jobs")
        .ok_or(WorkflowRefusal::FieldMissing { path: "jobs", span })?;
    let Node::Mapping { entries, .. } = jobs_node else {
        return Err(WorkflowRefusal::FieldShape {
            path: "jobs",
            expected: "a mapping of job identifier to job",
            observed: jobs_node.shape(),
            span: jobs_node.span(),
        });
    };
    let environment = context::lower_environment(document, context::EnvironmentScope::Workflow)?;
    let defaults = RunDefaults::lower(document, DefaultsScope::Workflow)?;
    outputs::validate_source_bindings(entries)?;
    conditions::validate_source_bindings(entries)?;
    let jobs = matrix::lower_jobs(entries, span, &environment, defaults)?;
    outputs::validate_dependencies(&jobs)?;
    conditions::validate_dependencies(&jobs)?;

    Ok(WorkflowGraph {
        name,
        triggers,
        jobs: topological_order(jobs, span)?,
        dispatch_inputs,
        span,
    })
}
