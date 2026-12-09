//! Closed workflow output references and bounded, literal runtime values.
//!
//! References select already observed data. They never interpolate scripts,
//! choose commands, widen capabilities, or imply successful execution.

use super::{Job, Node, Span, WorkflowRefusal};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_OUTPUT_ENTRIES: usize = 64;
pub const MAX_OUTPUT_NAME_BYTES: usize = 64;
pub const MAX_OUTPUT_VALUE_BYTES: usize = 8192;
/// Combined decoded name and value bytes in one step or exported job map.
pub const MAX_OUTPUT_BYTES: usize = 64 * 1024;
const MAX_REFERENCE_BYTES: usize = 512;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutputRefusal {
    Identifier,
    Reference,
    Entries,
    DuplicateName,
    Value,
    Bytes,
}
impl std::fmt::Display for OutputRefusal {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "workflow output refused: {self:?}")
    }
}
impl std::error::Error for OutputRefusal {}

#[must_use]
pub fn valid_output_identifier(value: &str) -> bool {
    identifier(value, MAX_OUTPUT_NAME_BYTES)
}

fn identifier(value: &str, maximum: usize) -> bool {
    let mut bytes = value.bytes();
    value.len() <= maximum
        && bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

pub fn validate_output_value(value: &str) -> Result<(), OutputRefusal> {
    if value.len() > MAX_OUTPUT_VALUE_BYTES || value.contains('\0') {
        Err(OutputRefusal::Value)
    } else {
        Ok(())
    }
}

/// Immutable validated values. Empty values are real values, not missing data.
/// Text resembling an expression remains literal and is never evaluated again.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct OutputValues {
    entries: BTreeMap<String, String>,
    bytes: usize,
}
impl OutputValues {
    pub fn new(entries: impl IntoIterator<Item = (String, String)>) -> Result<Self, OutputRefusal> {
        let mut result = Self::default();
        for (name, value) in entries {
            if result.entries.len() == MAX_OUTPUT_ENTRIES {
                return Err(OutputRefusal::Entries);
            }
            if !valid_output_identifier(&name) {
                return Err(OutputRefusal::Identifier);
            }
            validate_output_value(&value)?;
            result.bytes = result
                .bytes
                .checked_add(name.len())
                .and_then(|n| n.checked_add(value.len()))
                .filter(|n| *n <= MAX_OUTPUT_BYTES)
                .ok_or(OutputRefusal::Bytes)?;
            if result.entries.insert(name, value).is_some() {
                return Err(OutputRefusal::DuplicateName);
            }
        }
        Ok(result)
    }

    #[must_use]
    pub const fn entries(&self) -> &BTreeMap<String, String> {
        &self.entries
    }
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&str> {
        self.entries.get(name).map(String::as_str)
    }
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    #[must_use]
    pub const fn decoded_bytes(&self) -> usize {
        self.bytes
    }
}

/// One named step's observed output, selected by a job export or a later step.
#[derive(Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
pub struct StepOutputReference {
    step: String,
    output: String,
}
impl StepOutputReference {
    pub fn parse(value: &str) -> Result<Self, OutputRefusal> {
        let (step, output) = reference(value, "steps", MAX_OUTPUT_NAME_BYTES)?;
        Ok(Self {
            step: step.to_owned(),
            output: output.to_owned(),
        })
    }
    #[must_use]
    pub fn step_id(&self) -> &str {
        &self.step
    }
    #[must_use]
    pub fn output_name(&self) -> &str {
        &self.output
    }
}

/// One direct dependency's declared job output, resolved before a step starts.
#[derive(Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
pub struct NeedsOutputReference {
    job: String,
    output: String,
}
impl NeedsOutputReference {
    pub fn parse(value: &str) -> Result<Self, OutputRefusal> {
        let (job, output) = reference(value, "needs", 128)?;
        Ok(Self {
            job: job.to_owned(),
            output: output.to_owned(),
        })
    }
    #[must_use]
    pub fn job_id(&self) -> &str {
        &self.job
    }
    #[must_use]
    pub fn output_name(&self) -> &str {
        &self.output
    }
}

fn reference<'a>(
    value: &'a str,
    scope: &str,
    maximum_subject: usize,
) -> Result<(&'a str, &'a str), OutputRefusal> {
    if value.len() > MAX_REFERENCE_BYTES {
        return Err(OutputRefusal::Reference);
    }
    let text = value
        .trim()
        .strip_prefix("${{")
        .and_then(|v| v.strip_suffix("}}"))
        .ok_or(OutputRefusal::Reference)?
        .trim();
    let mut fields = text.split('.');
    let prefix = fields.next();
    let subject = fields.next().ok_or(OutputRefusal::Reference)?;
    let kind = fields.next();
    let output = fields.next().ok_or(OutputRefusal::Reference)?;
    if prefix != Some(scope)
        || kind != Some("outputs")
        || fields.next().is_some()
        || !identifier(subject, maximum_subject)
        || !valid_output_identifier(output)
    {
        return Err(OutputRefusal::Reference);
    }
    Ok((subject, output))
}

pub(super) fn lower_exports(
    node: &Node,
) -> Result<BTreeMap<String, StepOutputReference>, WorkflowRefusal> {
    let Some(outputs) = node.get("outputs") else {
        return Ok(BTreeMap::new());
    };
    let Node::Mapping { entries, .. } = outputs else {
        return Err(invalid(
            "a nonempty mapping of named step output references",
            outputs.span(),
        ));
    };
    if entries.is_empty() || entries.len() > MAX_OUTPUT_ENTRIES {
        return Err(invalid("1..64 declared job outputs", outputs.span()));
    }
    let mut result = BTreeMap::new();
    for (name, value, span) in entries {
        if !valid_output_identifier(name) {
            return Err(invalid("a 1..64-byte ASCII output identifier", *span));
        }
        let Node::Scalar { value: text, .. } = value else {
            return Err(invalid(
                "one whole-value steps.ID.outputs.NAME reference",
                value.span(),
            ));
        };
        let selected = StepOutputReference::parse(text).map_err(|_| {
            invalid(
                "one whole-value steps.ID.outputs.NAME reference",
                value.span(),
            )
        })?;
        if result.insert(name.clone(), selected).is_some() {
            return Err(invalid("distinct declared output names", *span));
        }
    }
    Ok(result)
}

pub(super) fn validate_job(job: &Job) -> Result<(), WorkflowRefusal> {
    let mut ids = BTreeSet::new();
    for step in &job.steps {
        // Resolve only previous source-order names. Adding this step's ID
        // afterwards makes self/forward references fail before any run starts.
        for reference in step.context.step_environment().values() {
            if !ids.contains(reference.step_id()) {
                return Err(invalid(
                    "step outputs referring to an earlier named step in this job",
                    step.span,
                ));
            }
        }
        if let Some(id) = &step.id {
            if !valid_output_identifier(id) || !ids.insert(id.as_str()) {
                return Err(invalid(
                    "distinct 1..64-byte ASCII step identifiers within a job",
                    step.span,
                ));
            }
        }
    }
    for reference in job.outputs.values() {
        if !ids.contains(reference.step_id()) {
            return Err(invalid(
                "job outputs referring to an explicitly named step in this job",
                job.span,
            ));
        }
    }
    Ok(())
}

/// Validate declared bindings before inheritance can shadow one and before a
/// matrix can expand its producer identity. Other expressions keep their owning
/// parser's diagnostics; only this closed reference form is inspected here.
pub(super) fn validate_source_bindings(
    entries: &[(String, Node, Span)],
) -> Result<(), WorkflowRefusal> {
    let sources: BTreeMap<_, _> = entries
        .iter()
        .map(|(name, node, _)| (name.as_str(), node))
        .collect();
    for (_, job, _) in entries {
        validate_source_environment(job, &sources)?;
        if let Some(Node::Sequence { items, .. }) = job.get("steps") {
            for step in items {
                validate_source_environment(step, &sources)?;
            }
        }
    }
    Ok(())
}

fn validate_source_environment(
    node: &Node,
    sources: &BTreeMap<&str, &Node>,
) -> Result<(), WorkflowRefusal> {
    let Some(Node::Mapping { entries, .. }) = node.get("env") else {
        return Ok(());
    };
    for (_, value, _) in entries {
        let Node::Scalar { value: text, .. } = value else {
            continue;
        };
        let Ok(reference) = NeedsOutputReference::parse(text) else {
            continue;
        };
        let producer = sources.get(reference.job_id()).ok_or_else(|| {
            invalid(
                "an output declared by a direct nonmatrix dependency",
                value.span(),
            )
        })?;
        if producer.get("strategy").is_some()
            || producer
                .get("outputs")
                .and_then(|outputs| outputs.get(reference.output_name()))
                .is_none()
        {
            return Err(invalid(
                "an output declared by a direct nonmatrix dependency",
                value.span(),
            ));
        }
    }
    Ok(())
}

/// Expanded matrix variants must not create an implicit last-writer rule.
pub(super) fn validate_dependencies(jobs: &[Job]) -> Result<(), WorkflowRefusal> {
    let by_name: BTreeMap<_, _> = jobs.iter().map(|job| (job.id.as_str(), job)).collect();
    for job in jobs {
        for step in &job.steps {
            for reference in step.context.needs_environment().values() {
                if !job.needs.iter().any(|name| name == reference.job_id()) {
                    return Err(invalid(
                        "output inputs from declared direct nonmatrix dependencies",
                        step.span,
                    ));
                }
                let producer = by_name.get(reference.job_id()).ok_or_else(|| {
                    invalid(
                        "output inputs from declared direct nonmatrix dependencies",
                        step.span,
                    )
                })?;
                if producer.matrix.is_some()
                    || !producer.outputs.contains_key(reference.output_name())
                {
                    return Err(invalid(
                        "an output declared by a direct nonmatrix dependency",
                        step.span,
                    ));
                }
            }
        }
    }
    Ok(())
}

const fn invalid(expected: &'static str, span: Span) -> WorkflowRefusal {
    WorkflowRefusal::Malformed { expected, span }
}
