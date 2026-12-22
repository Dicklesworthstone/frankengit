//! Bounded manual inputs, committed before execution and used only as data.
//!
//! Definition compilation validates declarations and references without
//! inventing invocation values. Binding is a separate, one-shot operation;
//! even unused resolved values participate in the graph identity.

use super::{Node, Span, WorkflowGraph, WorkflowRefusal, graph, matrix, outputs, registry};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_INPUTS: usize = 64;
pub const MAX_INPUT_VALUE_BYTES: usize = 8192;
pub const MAX_INPUT_BYTES: usize = 64 * 1024;
pub const MAX_CHOICE_OPTIONS: usize = 64;
const MAX_REFERENCE_BYTES: usize = 128;

/// The resolved type is retained even though a process environment uses text.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DispatchInputValue {
    String(String),
    Boolean(bool),
    Choice(String),
}
impl DispatchInputValue {
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::String(value) | Self::Choice(value) => value,
            Self::Boolean(true) => "true",
            Self::Boolean(false) => "false",
        }
    }

    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::String(_) => "string",
            Self::Boolean(_) => "boolean",
            Self::Choice(_) => "choice",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DispatchInputRefusal {
    Identifier,
    Reference,
    Unknown,
    Duplicate,
    MissingRequired,
    Boolean,
    Choice,
    ChoiceDefault,
    Value,
    AlreadyBound,
}
impl DispatchInputRefusal {
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::Identifier => "expected a 1..64-byte ASCII input identifier",
            Self::Reference => "expected one whole-value inputs.NAME reference",
            Self::Unknown => "the name is not declared by this workflow",
            Self::Duplicate => "an input may be supplied only once",
            Self::MissingRequired => "a required input has no supplied value or explicit default",
            Self::Boolean => "a boolean input must be exactly true or false",
            Self::Choice => "a choice input must equal one of its declared options",
            Self::ChoiceDefault => "an optional choice requires an explicit allowed default",
            Self::Value => "an input value must contain at most 8192 UTF-8 bytes and no NUL",
            Self::AlreadyBound => "resolved dispatch inputs cannot be rebound",
        }
    }
}
impl std::fmt::Display for DispatchInputRefusal {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(self.description())
    }
}
impl std::error::Error for DispatchInputRefusal {}

/// A whole environment value selects exactly one declared manual input.
#[derive(Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
pub struct DispatchInputReference {
    name: String,
}
impl DispatchInputReference {
    pub fn parse(value: &str) -> Result<Self, DispatchInputRefusal> {
        if value.len() > MAX_REFERENCE_BYTES {
            return Err(DispatchInputRefusal::Reference);
        }
        let name = value
            .trim()
            .strip_prefix("${{")
            .and_then(|text| text.strip_suffix("}}"))
            .map(str::trim)
            .and_then(|text| text.strip_prefix("inputs."))
            .filter(|name| outputs::valid_output_identifier(name))
            .ok_or(DispatchInputRefusal::Reference)?;
        Ok(Self {
            name: name.to_owned(),
        })
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum InputKind {
    String,
    Boolean,
    Choice,
}
impl InputKind {
    const fn token(self) -> &'static str {
        match self {
            Self::String => "string",
            Self::Boolean => "boolean",
            Self::Choice => "choice",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Definition {
    kind: InputKind,
    description: Option<String>,
    required: bool,
    default: Option<DispatchInputValue>,
    options: Vec<String>,
    span: Span,
}
impl Definition {
    fn value(&self, name: &str, text: &str) -> Result<DispatchInputValue, WorkflowRefusal> {
        validate_value(text).map_err(|reason| refused(name, reason, self.span))?;
        match self.kind {
            InputKind::String => Ok(DispatchInputValue::String(text.to_owned())),
            InputKind::Boolean => match text {
                "true" => Ok(DispatchInputValue::Boolean(true)),
                "false" => Ok(DispatchInputValue::Boolean(false)),
                _ => Err(refused(name, DispatchInputRefusal::Boolean, self.span)),
            },
            InputKind::Choice if self.options.iter().any(|option| option == text) => {
                Ok(DispatchInputValue::Choice(text.to_owned()))
            }
            InputKind::Choice => Err(refused(name, DispatchInputRefusal::Choice, self.span)),
        }
    }
}

/// State is private so callers cannot manufacture a resolved-but-incomplete map.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct DispatchInputs {
    definitions: BTreeMap<String, Definition>,
    resolved: Option<BTreeMap<String, DispatchInputValue>>,
    declaration_bytes: usize,
}
impl DispatchInputs {
    pub(super) fn is_empty(&self) -> bool {
        self.definitions.is_empty()
    }

    pub(super) fn is_unbound(&self) -> bool {
        !self.is_empty() && self.resolved.is_none()
    }

    pub(super) const fn resolved(&self) -> Option<&BTreeMap<String, DispatchInputValue>> {
        self.resolved.as_ref()
    }

    pub(super) fn append_canonical(&self, lines: &mut Vec<String>) {
        if self.is_empty() {
            return;
        }
        lines.push(format!(
            "dispatch-input-state\t{}",
            if self.resolved.is_some() {
                "resolved"
            } else {
                "unbound"
            }
        ));
        for (name, definition) in &self.definitions {
            lines.push(format!(
                "dispatch-input\t{}\t{}\t{}",
                graph::escape(name),
                definition.kind.token(),
                definition.required
            ));
            if let Some(description) = &definition.description {
                lines.push(format!(
                    "dispatch-input-description\t{}\t{}",
                    graph::escape(name),
                    graph::escape(description)
                ));
            }
            if let Some(default) = &definition.default {
                lines.push(format!(
                    "dispatch-input-default\t{}\t{}",
                    graph::escape(name),
                    graph::escape(default.as_str())
                ));
            }
            for option in &definition.options {
                lines.push(format!(
                    "dispatch-input-option\t{}\t{}",
                    graph::escape(name),
                    graph::escape(option)
                ));
            }
        }
        if let Some(values) = &self.resolved {
            for (name, value) in values {
                lines.push(format!(
                    "dispatch-input-value\t{}\t{}\t{}",
                    graph::escape(name),
                    value.kind(),
                    graph::escape(value.as_str())
                ));
            }
        }
    }
}

fn refused(name: &str, reason: DispatchInputRefusal, span: Span) -> WorkflowRefusal {
    WorkflowRefusal::DispatchInput {
        input: name.into(),
        reason,
        span,
    }
}

fn validate_value(value: &str) -> Result<(), DispatchInputRefusal> {
    if value.len() > MAX_INPUT_VALUE_BYTES || value.contains('\0') {
        Err(DispatchInputRefusal::Value)
    } else {
        Ok(())
    }
}

fn bounded(
    limit: &'static str,
    observed: usize,
    allowed: usize,
    span: Span,
) -> Result<(), WorkflowRefusal> {
    if observed > allowed {
        Err(WorkflowRefusal::LimitExceeded {
            limit,
            allowed,
            observed,
            span,
        })
    } else {
        Ok(())
    }
}

fn charge(bytes: &mut usize, amount: usize, span: Span) -> Result<(), WorkflowRefusal> {
    *bytes = bytes.saturating_add(amount);
    bounded("dispatch input bytes", *bytes, MAX_INPUT_BYTES, span)
}

fn scalar<'a>(node: &'a Node, path: &'static str) -> Result<&'a str, WorkflowRefusal> {
    match node {
        Node::Scalar { value, .. } => Ok(value),
        other => Err(WorkflowRefusal::FieldShape {
            path,
            expected: "a literal scalar",
            observed: other.shape(),
            span: other.span(),
        }),
    }
}

/// The trigger lowerer admits only this field on workflow_dispatch. Keeping
/// declaration parsing here leaves triggers and bound invocation state distinct.
pub(super) fn lower(on: &Node) -> Result<DispatchInputs, WorkflowRefusal> {
    let mut inputs = DispatchInputs::default();
    let Some(node) = on
        .get("workflow_dispatch")
        .and_then(|event| event.get("inputs"))
    else {
        return Ok(inputs);
    };
    let Node::Mapping { entries, span } = node else {
        return Err(WorkflowRefusal::FieldShape {
            path: "on.workflow_dispatch.inputs",
            expected: "a mapping of input names to declarations",
            observed: node.shape(),
            span: node.span(),
        });
    };
    bounded(
        "dispatch input declarations",
        entries.len(),
        MAX_INPUTS,
        *span,
    )?;
    for (name, node, key_span) in entries {
        if !outputs::valid_output_identifier(name) {
            return Err(refused("", DispatchInputRefusal::Identifier, *key_span));
        }
        if inputs.definitions.contains_key(name) {
            return Err(WorkflowRefusal::DuplicateKey {
                key: name.clone().into(),
                span: *key_span,
            });
        }
        charge(&mut inputs.declaration_bytes, name.len(), *key_span)?;
        let definition = lower_definition(name, node, &mut inputs.declaration_bytes)?;
        inputs.definitions.insert(name.clone(), definition);
    }
    Ok(inputs)
}

fn lower_definition(
    name: &str,
    node: &Node,
    bytes: &mut usize,
) -> Result<Definition, WorkflowRefusal> {
    let Node::Mapping { entries, span } = node else {
        return Err(WorkflowRefusal::FieldShape {
            path: "on.workflow_dispatch.inputs.<name>",
            expected: "an input declaration mapping",
            observed: node.shape(),
            span: node.span(),
        });
    };
    let mut seen = BTreeSet::new();
    for (key, _, key_span) in entries {
        if !matches!(
            key.as_str(),
            "description" | "type" | "required" | "default" | "options"
        ) {
            return Err(WorkflowRefusal::FieldUnknown {
                key: key.clone().into(),
                parent: "on.workflow_dispatch.inputs.<name>",
                span: *key_span,
            });
        }
        if !seen.insert(key) {
            return Err(WorkflowRefusal::DuplicateKey {
                key: key.clone().into(),
                span: *key_span,
            });
        }
    }
    let type_node = node.get("type").ok_or(WorkflowRefusal::FieldMissing {
        path: "on.workflow_dispatch.inputs.<name>.type",
        span: *span,
    })?;
    let kind = match scalar(type_node, "on.workflow_dispatch.inputs.<name>.type")? {
        "string" => InputKind::String,
        "boolean" => InputKind::Boolean,
        "choice" => InputKind::Choice,
        "number" => {
            return Err(WorkflowRefusal::ConstructUnsupported {
                construct: "trigger.inputs.number",
                reason: registry::reason_for("trigger.inputs.number"),
                span: type_node.span(),
            });
        }
        "environment" => {
            return Err(WorkflowRefusal::ConstructUnsupported {
                construct: "trigger.inputs.environment",
                reason: registry::reason_for("trigger.inputs.environment"),
                span: type_node.span(),
            });
        }
        _ => {
            return Err(WorkflowRefusal::Malformed {
                expected: "an input type of string, boolean or choice",
                span: type_node.span(),
            });
        }
    };
    let required = if let Some(required) = node.get("required") {
        match scalar(required, "on.workflow_dispatch.inputs.<name>.required")? {
            "true" => true,
            "false" => false,
            _ => {
                return Err(refused(
                    name,
                    DispatchInputRefusal::Boolean,
                    required.span(),
                ));
            }
        }
    } else {
        false
    };
    let description = if let Some(description) = node.get("description") {
        let text = scalar(
            description,
            "on.workflow_dispatch.inputs.<name>.description",
        )?;
        validate_value(text).map_err(|reason| refused(name, reason, description.span()))?;
        charge(bytes, text.len(), description.span())?;
        Some(text.to_owned())
    } else {
        None
    };
    let mut options = Vec::new();
    if let Some(options_node) = node.get("options") {
        if kind != InputKind::Choice {
            return Err(WorkflowRefusal::Malformed {
                expected: "options only for a choice input",
                span: options_node.span(),
            });
        }
        let Node::Sequence { items, span } = options_node else {
            return Err(WorkflowRefusal::FieldShape {
                path: "on.workflow_dispatch.inputs.<name>.options",
                expected: "a nonempty sequence of distinct literal choices",
                observed: options_node.shape(),
                span: options_node.span(),
            });
        };
        bounded(
            "dispatch choice options",
            items.len(),
            MAX_CHOICE_OPTIONS,
            *span,
        )?;
        for item in items {
            let value = scalar(item, "on.workflow_dispatch.inputs.<name>.options[]")?;
            validate_value(value).map_err(|reason| refused(name, reason, item.span()))?;
            if value.is_empty() || options.iter().any(|option| option == value) {
                return Err(WorkflowRefusal::Malformed {
                    expected: "distinct nonempty choice options",
                    span: item.span(),
                });
            }
            charge(bytes, value.len(), item.span())?;
            options.push(value.to_owned());
        }
    }
    if kind == InputKind::Choice && options.is_empty() {
        return Err(WorkflowRefusal::Malformed {
            expected: "a nonempty choice options sequence",
            span: *span,
        });
    }
    let mut definition = Definition {
        kind,
        description,
        required,
        default: None,
        options,
        span: *span,
    };
    if let Some(default) = node.get("default") {
        let text = scalar(default, "on.workflow_dispatch.inputs.<name>.default")?;
        charge(bytes, text.len(), default.span())?;
        definition.default = Some(definition.value(name, text)?);
    } else if kind == InputKind::Choice && !required {
        return Err(refused(name, DispatchInputRefusal::ChoiceDefault, *span));
    }
    Ok(definition)
}

/// Validate every declared source layer, including references later shadowed by
/// a child. Matrix lowering may copy these references but never creates names.
pub(super) fn validate_source_bindings(
    document: &Node,
    inputs: &DispatchInputs,
) -> Result<(), WorkflowRefusal> {
    validate_environment(document, inputs)?;
    if let Some(Node::Mapping { entries, .. }) = document.get("jobs") {
        for (_, job, _) in entries {
            validate_environment(job, inputs)?;
            if let Some(Node::Sequence { items, .. }) = job.get("steps") {
                for step in items {
                    validate_environment(step, inputs)?;
                }
            }
        }
    }
    Ok(())
}

fn validate_environment(node: &Node, inputs: &DispatchInputs) -> Result<(), WorkflowRefusal> {
    if let Some(Node::Mapping { entries, .. }) = node.get("env") {
        for (_, value, _) in entries {
            if let Node::Scalar { value, span } = value
                && let Ok(reference) = DispatchInputReference::parse(value)
                && !inputs.definitions.contains_key(reference.name())
            {
                return Err(refused(
                    reference.name(),
                    DispatchInputRefusal::Unknown,
                    *span,
                ));
            }
        }
    }
    Ok(())
}

pub(super) fn bind(
    graph: &WorkflowGraph,
    supplied: &[(String, String)],
) -> Result<WorkflowGraph, WorkflowRefusal> {
    let inputs = &graph.dispatch_inputs;
    if inputs.resolved.is_some() {
        return Err(refused("", DispatchInputRefusal::AlreadyBound, graph.span));
    }
    bounded(
        "supplied dispatch inputs",
        supplied.len(),
        MAX_INPUTS,
        graph.span,
    )?;
    let mut supplied_bytes = 0usize;
    let mut selected = BTreeMap::new();
    for (name, value) in supplied {
        if !outputs::valid_output_identifier(name) {
            return Err(refused("", DispatchInputRefusal::Identifier, graph.span));
        }
        validate_value(value).map_err(|reason| refused(name, reason, graph.span))?;
        charge(
            &mut supplied_bytes,
            name.len().saturating_add(value.len()),
            graph.span,
        )?;
        if !inputs.definitions.contains_key(name) {
            return Err(refused(name, DispatchInputRefusal::Unknown, graph.span));
        }
        if selected.insert(name.as_str(), value.as_str()).is_some() {
            return Err(refused(name, DispatchInputRefusal::Duplicate, graph.span));
        }
    }
    if inputs.is_empty() {
        return Ok(graph.clone());
    }
    let mut values = BTreeMap::new();
    let mut bytes = 0usize;
    for (name, definition) in &inputs.definitions {
        let text = if let Some(value) = selected.get(name.as_str()) {
            *value
        } else if let Some(default) = &definition.default {
            default.as_str()
        } else if definition.required {
            return Err(refused(
                name,
                DispatchInputRefusal::MissingRequired,
                definition.span,
            ));
        } else {
            match definition.kind {
                InputKind::String => "",
                InputKind::Boolean => "false",
                InputKind::Choice => {
                    return Err(refused(
                        name,
                        DispatchInputRefusal::ChoiceDefault,
                        definition.span,
                    ));
                }
            }
        };
        charge(
            &mut bytes,
            name.len().saturating_add(text.len()),
            definition.span,
        )?;
        values.insert(name.clone(), definition.value(name, text)?);
    }
    preflight_allocation(graph, &values)?;
    let mut result = graph.clone();
    for job in &mut result.jobs {
        for step in &mut job.steps {
            step.context = step
                .context
                .resolve_dispatch_inputs(&values)
                .map_err(|error| WorkflowRefusal::Malformed {
                    expected: error.description(),
                    span: step.span,
                })?;
        }
    }
    result.dispatch_inputs.resolved = Some(values);
    Ok(result)
}

/// Charge a conservative representation of the complete bound graph before
/// cloning it or expanding any input into hundreds of step environments.
fn preflight_allocation(
    graph: &WorkflowGraph,
    values: &BTreeMap<String, DispatchInputValue>,
) -> Result<(), WorkflowRefusal> {
    let mut bytes = graph
        .name
        .len()
        .saturating_add(1024)
        .saturating_add(graph.dispatch_inputs.declaration_bytes)
        .saturating_add(graph.dispatch_inputs.definitions.len().saturating_mul(512));
    for definition in graph.dispatch_inputs.definitions.values() {
        matrix::charge_allocation(
            &mut bytes,
            definition.options.len().saturating_mul(128),
            definition.span,
        )?;
    }
    for (name, value) in values {
        matrix::charge_allocation(
            &mut bytes,
            name.len()
                .saturating_add(value.as_str().len())
                .saturating_add(128),
            graph.span,
        )?;
    }
    for trigger in &graph.triggers {
        matrix::charge_allocation(
            &mut bytes,
            trigger.name.len().saturating_add(256),
            trigger.span,
        )?;
        for pattern in trigger
            .branch_filter
            .iter()
            .flat_map(|filter| filter.patterns())
            .chain(
                trigger
                    .path_filter
                    .iter()
                    .flat_map(|filter| filter.patterns()),
            )
            .chain(
                trigger
                    .tag_filter
                    .iter()
                    .flat_map(|filter| filter.patterns()),
            )
        {
            matrix::charge_allocation(
                &mut bytes,
                pattern.len().saturating_mul(32).saturating_add(128),
                trigger.span,
            )?;
        }
    }
    for job in &graph.jobs {
        matrix::charge_allocation(
            &mut bytes,
            job.id
                .len()
                .saturating_add(job.runs_on.len())
                .saturating_add(512),
            job.span,
        )?;
        for need in &job.needs {
            matrix::charge_allocation(&mut bytes, need.len().saturating_add(64), job.span)?;
        }
        for (name, reference) in &job.outputs {
            matrix::charge_allocation(
                &mut bytes,
                name.len()
                    .saturating_add(reference.step_id().len())
                    .saturating_add(reference.output_name().len())
                    .saturating_add(128),
                job.span,
            )?;
        }
        if let Some(binding) = &job.matrix {
            matrix::charge_allocation(
                &mut bytes,
                binding.source_job().len().saturating_add(128),
                job.span,
            )?;
            for (name, value) in binding.values() {
                matrix::charge_allocation(
                    &mut bytes,
                    name.len().saturating_add(value.len()).saturating_add(128),
                    job.span,
                )?;
            }
        }
        for condition in
            std::iter::once(&job.condition).chain(job.steps.iter().map(|step| &step.condition))
        {
            for term in condition.predicates() {
                use super::ConditionReference;
                let reference_bytes = match &term.reference {
                    ConditionReference::NeedsResult { job } => job.len(),
                    ConditionReference::NeedsOutput(reference) => reference
                        .job_id()
                        .len()
                        .saturating_add(reference.output_name().len()),
                    ConditionReference::StepOutcome { step }
                    | ConditionReference::StepConclusion { step } => step.len(),
                    ConditionReference::StepOutput(reference) => reference
                        .step_id()
                        .len()
                        .saturating_add(reference.output_name().len()),
                    ConditionReference::MatrixValue { name } => name.len(),
                };
                matrix::charge_allocation(
                    &mut bytes,
                    term.value
                        .len()
                        .saturating_add(reference_bytes)
                        .saturating_add(256),
                    job.span,
                )?;
            }
        }
        for step in &job.steps {
            let context_bytes =
                step.context
                    .dispatch_allocation_bytes(values)
                    .map_err(|error| WorkflowRefusal::Malformed {
                        expected: error.description(),
                        span: step.span,
                    })?;
            matrix::charge_allocation(
                &mut bytes,
                context_bytes
                    .saturating_add(step.run.len())
                    .saturating_add(step.name.as_ref().map_or(0, String::len))
                    .saturating_add(step.id.as_ref().map_or(0, String::len))
                    .saturating_add(512),
                step.span,
            )?;
        }
    }
    Ok(())
}
