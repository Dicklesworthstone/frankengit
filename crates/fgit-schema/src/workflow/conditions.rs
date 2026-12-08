//! Closed, bounded workflow predicates over settled native observations.
//!
//! Comparisons use exact, case-sensitive UTF-8 bytes. There is no truthiness,
//! numeric coercion, interpolation, general expression evaluator or shell
//! substitution. A predicate contains one reference, one comparison and one
//! literal, with an optional explicit status gate.
use super::{Job, NeedsOutputReference, Node, Span, StepOutputReference, WorkflowRefusal, outputs};
use std::collections::{BTreeMap, BTreeSet};

/// Bounds are checked before allocating parsed references or literal values.
pub const MAX_CONDITION_BYTES: usize = 16 * 1024;
pub const MAX_CONDITION_VALUE_BYTES: usize = outputs::MAX_OUTPUT_VALUE_BYTES;
const MAX_CONDITION_REFERENCE_BYTES: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum StatusGate {
    Success,
    Failure,
    Always,
}
impl StatusGate {
    #[must_use]
    pub const fn token(self) -> &'static str {
        match self {
            Self::Success => "success()",
            Self::Failure => "failure()",
            Self::Always => "always()",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Comparison {
    Eq,
    Ne,
}
impl Comparison {
    #[must_use]
    pub const fn token(self) -> &'static str {
        match self {
            Self::Eq => "==",
            Self::Ne => "!=",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ConditionReference {
    NeedsResult { job: String },
    NeedsOutput(NeedsOutputReference),
    StepOutcome { step: String },
    StepConclusion { step: String },
    StepOutput(StepOutputReference),
}
impl ConditionReference {
    #[must_use]
    pub fn token(&self) -> String {
        match self {
            Self::NeedsResult { job } => format!("needs.{job}.result"),
            Self::NeedsOutput(reference) => format!(
                "needs.{}.outputs.{}",
                reference.job_id(),
                reference.output_name()
            ),
            Self::StepOutcome { step } => format!("steps.{step}.outcome"),
            Self::StepConclusion { step } => format!("steps.{step}.conclusion"),
            Self::StepOutput(reference) => format!(
                "steps.{}.outputs.{}",
                reference.step_id(),
                reference.output_name()
            ),
        }
    }

    fn dependency(&self) -> Option<&str> {
        match self {
            Self::NeedsResult { job } => Some(job),
            Self::NeedsOutput(reference) => Some(reference.job_id()),
            _ => None,
        }
    }

    fn step(&self) -> Option<&str> {
        match self {
            Self::StepOutcome { step } | Self::StepConclusion { step } => Some(step),
            Self::StepOutput(reference) => Some(reference.step_id()),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ConditionPredicate {
    pub gate: StatusGate,
    pub reference: ConditionReference,
    pub comparison: Comparison,
    pub value: String,
}

/// Status-only conditions retain their historical canonical representation.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Condition {
    Success,
    Failure,
    Always,
    Predicate(ConditionPredicate),
}
impl Condition {
    #[must_use]
    pub const fn status_gate(&self) -> StatusGate {
        match self {
            Self::Success => StatusGate::Success,
            Self::Failure => StatusGate::Failure,
            Self::Always => StatusGate::Always,
            Self::Predicate(predicate) => predicate.gate,
        }
    }

    #[must_use]
    pub const fn predicate(&self) -> Option<&ConditionPredicate> {
        match self {
            Self::Predicate(predicate) => Some(predicate),
            _ => None,
        }
    }

    /// A canonical expression, subsequently escaped as one graph record field.
    /// Single quotes in literal data are doubled; data is never evaluated again.
    #[must_use]
    pub fn token(&self) -> String {
        match self {
            Self::Predicate(predicate) => format!(
                "{} && {} {} '{}'",
                predicate.gate.token(),
                predicate.reference.token(),
                predicate.comparison.token(),
                predicate.value.replace('\'', "''")
            ),
            _ => self.status_gate().token().to_owned(),
        }
    }
}

pub(super) fn lower(
    node: Option<&Node>,
    construct: &'static str,
    fallback_span: Span,
) -> Result<Condition, WorkflowRefusal> {
    let Some(node) = node else {
        return Ok(Condition::Success);
    };
    let Node::Scalar { value, span } = node else {
        return Err(WorkflowRefusal::FieldShape {
            path: "if",
            expected: "a scalar",
            observed: node.shape(),
            span: node.span(),
        });
    };
    let span = if span.is_empty() {
        fallback_span
    } else {
        *span
    };
    if value.len() > MAX_CONDITION_BYTES {
        return Err(WorkflowRefusal::LimitExceeded {
            limit: "workflow condition bytes",
            allowed: MAX_CONDITION_BYTES,
            observed: value.len(),
            span,
        });
    }
    parse(value).ok_or_else(|| {
        invalid(
            if construct == "job.if" {
                "one closed status gate or bounded needs comparison (job.if)"
            } else {
                "one closed status gate or bounded needs/steps comparison (step.if)"
            },
            span,
        )
    })
}

fn parse(value: &str) -> Option<Condition> {
    let mut text = value.trim();
    if let Some(inner) = text.strip_prefix("${{") {
        text = inner.strip_suffix("}}")?.trim();
    }
    for (token, condition) in [
        ("success()", Condition::Success),
        ("failure()", Condition::Failure),
        ("always()", Condition::Always),
    ] {
        if text == token {
            return Some(condition);
        }
    }
    let mut gate = StatusGate::Success;
    for candidate in [StatusGate::Success, StatusGate::Failure, StatusGate::Always] {
        if let Some(rest) = text.strip_prefix(candidate.token()) {
            text = rest.trim_start().strip_prefix("&&")?.trim_start();
            gate = candidate;
            break;
        }
    }
    let end = text.find(|c: char| c.is_whitespace() || matches!(c, '=' | '!'))?;
    let reference = reference(&text[..end])?;
    let tail = text[end..].trim_start();
    let (comparison, literal) = if let Some(tail) = tail.strip_prefix("==") {
        (Comparison::Eq, tail)
    } else {
        (Comparison::Ne, tail.strip_prefix("!=")?)
    };
    let value = literal_value(literal.trim())?;
    if matches!(
        reference,
        ConditionReference::NeedsResult { .. }
            | ConditionReference::StepOutcome { .. }
            | ConditionReference::StepConclusion { .. }
    ) && !matches!(
        value.as_str(),
        "success" | "failure" | "skipped" | "cancelled"
    ) {
        return None;
    }
    Some(Condition::Predicate(ConditionPredicate {
        gate,
        reference,
        comparison,
        value,
    }))
}

fn reference(text: &str) -> Option<ConditionReference> {
    if text.len() > MAX_CONDITION_REFERENCE_BYTES {
        return None;
    }
    let mut fields = text.split('.');
    let scope = fields.next()?;
    let id = fields.next()?;
    let kind = fields.next()?;
    match (scope, kind) {
        ("needs", "result") if valid_job_identifier(id) && fields.next().is_none() => {
            Some(ConditionReference::NeedsResult { job: id.to_owned() })
        }
        ("steps", "outcome" | "conclusion")
            if outputs::valid_output_identifier(id) && fields.next().is_none() =>
        {
            Some(if kind == "outcome" {
                ConditionReference::StepOutcome {
                    step: id.to_owned(),
                }
            } else {
                ConditionReference::StepConclusion {
                    step: id.to_owned(),
                }
            })
        }
        ("needs", "outputs") => NeedsOutputReference::parse(&format!("${{{{ {text} }}}}"))
            .ok()
            .map(ConditionReference::NeedsOutput),
        ("steps", "outputs") => StepOutputReference::parse(&format!("${{{{ {text} }}}}"))
            .ok()
            .map(ConditionReference::StepOutput),
        _ => None,
    }
}

fn valid_job_identifier(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn literal_value(text: &str) -> Option<String> {
    let mut chars = text.strip_prefix('\'')?.chars().peekable();
    let mut value = String::with_capacity(text.len().min(MAX_CONDITION_VALUE_BYTES));
    while let Some(character) = chars.next() {
        let character = if character == '\'' {
            if chars.peek() != Some(&'\'') {
                return chars.all(char::is_whitespace).then_some(value);
            }
            chars.next();
            '\''
        } else {
            character
        };
        if character == '\0' || value.len() + character.len_utf8() > MAX_CONDITION_VALUE_BYTES {
            return None;
        }
        value.push(character);
    }
    None
}

/// Validate original names before matrix expansion can introduce generated IDs.
pub(super) fn validate_source_bindings(
    entries: &[(String, Node, Span)],
) -> Result<(), WorkflowRefusal> {
    let sources: BTreeMap<_, _> = entries
        .iter()
        .map(|(name, node, _)| (name.as_str(), node))
        .collect();
    for (_, job, _) in entries {
        let mut earlier = BTreeSet::new();
        validate_source_condition(job.get("if"), "job.if", job, &sources, None)?;
        if let Some(Node::Sequence { items, .. }) = job.get("steps") {
            for step in items {
                validate_source_condition(
                    step.get("if"),
                    "step.if",
                    job,
                    &sources,
                    Some(&earlier),
                )?;
                if let Some(Node::Scalar { value, .. }) = step.get("id") {
                    earlier.insert(value.as_str());
                }
            }
        }
    }
    Ok(())
}

fn validate_source_condition(
    node: Option<&Node>,
    construct: &'static str,
    job: &Node,
    sources: &BTreeMap<&str, &Node>,
    earlier: Option<&BTreeSet<&str>>,
) -> Result<(), WorkflowRefusal> {
    let Some(node) = node else { return Ok(()) };
    let condition = lower(Some(node), construct, node.span())?;
    let Some(predicate) = condition.predicate() else {
        return Ok(());
    };
    if let Some(step) = predicate.reference.step()
        && earlier.is_none_or(|ids| !ids.contains(step))
    {
        return Err(invalid(
            "a condition reference to an earlier named step in the same job",
            node.span(),
        ));
    }
    if let Some(need) = predicate.reference.dependency() {
        let direct = match job.get("needs") {
            Some(Node::Scalar { value, .. }) => value == need,
            Some(Node::Sequence { items, .. }) => items
                .iter()
                .any(|item| matches!(item, Node::Scalar { value, .. } if value == need)),
            _ => false,
        };
        let producer = sources.get(need).filter(|_| direct).ok_or_else(|| {
            invalid(
                "a condition reference to a declared direct nonmatrix dependency",
                node.span(),
            )
        })?;
        if producer.get("strategy").is_some() {
            return Err(invalid(
                "a condition reference to a declared direct nonmatrix dependency",
                node.span(),
            ));
        }
        if let ConditionReference::NeedsOutput(reference) = &predicate.reference
            && producer
                .get("outputs")
                .and_then(|outputs| outputs.get(reference.output_name()))
                .is_none()
        {
            return Err(invalid(
                "a condition output declared by its direct nonmatrix dependency",
                node.span(),
            ));
        }
    }
    Ok(())
}

/// Check lowered identities again after the matrix expansion rewrites edges.
pub(super) fn validate_dependencies(jobs: &[Job]) -> Result<(), WorkflowRefusal> {
    let by_name: BTreeMap<_, _> = jobs.iter().map(|job| (job.id.as_str(), job)).collect();
    for job in jobs {
        let mut earlier = BTreeSet::new();
        validate_condition(&job.condition, job.span, job, &by_name, None)?;
        for step in &job.steps {
            validate_condition(&step.condition, step.span, job, &by_name, Some(&earlier))?;
            if let Some(id) = &step.id {
                earlier.insert(id.as_str());
            }
        }
    }
    Ok(())
}

fn validate_condition(
    condition: &Condition,
    span: Span,
    job: &Job,
    by_name: &BTreeMap<&str, &Job>,
    earlier: Option<&BTreeSet<&str>>,
) -> Result<(), WorkflowRefusal> {
    let Some(predicate) = condition.predicate() else {
        return Ok(());
    };
    if let Some(step) = predicate.reference.step()
        && earlier.is_none_or(|ids| !ids.contains(step))
    {
        return Err(invalid(
            "a condition reference to an earlier named step in the same job",
            span,
        ));
    }
    if let Some(need) = predicate.reference.dependency() {
        let producer = by_name
            .get(need)
            .filter(|producer| producer.matrix.is_none() && job.needs.iter().any(|id| id == need))
            .ok_or_else(|| {
                invalid(
                    "a condition reference to a declared direct nonmatrix dependency",
                    span,
                )
            })?;
        if let ConditionReference::NeedsOutput(reference) = &predicate.reference
            && !producer.outputs.contains_key(reference.output_name())
        {
            return Err(invalid(
                "a condition output declared by its direct nonmatrix dependency",
                span,
            ));
        }
    }
    Ok(())
}

const fn invalid(expected: &'static str, span: Span) -> WorkflowRefusal {
    WorkflowRefusal::Malformed { expected, span }
}
