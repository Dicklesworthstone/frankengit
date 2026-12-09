//! Closed, bounded workflow predicates over settled native observations.
//!
//! Comparisons use exact, case-sensitive UTF-8 bytes. There is no truthiness,
//! numeric coercion, interpolation, general expression evaluator or shell
//! substitution. A single status gate controls an ordered disjunction of
//! conjunctions. Each term compares one typed reference with one literal.
use super::{Job, NeedsOutputReference, Node, Span, StepOutputReference, WorkflowRefusal, outputs};
use std::collections::{BTreeMap, BTreeSet};

/// Bounds are checked before allocating parsed references or literal values.
pub const MAX_CONDITION_BYTES: usize = 16 * 1024;
pub const MAX_CONDITION_VALUE_BYTES: usize = outputs::MAX_OUTPUT_VALUE_BYTES;
pub const MAX_CONDITION_TERMS: usize = 16;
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
    MatrixValue { name: String },
}
impl ConditionReference {
    #[must_use]
    pub fn token(&self) -> String {
        match self {
            Self::MatrixValue { name } => format!("matrix.{name}"),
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

impl ConditionPredicate {
    fn token(&self) -> String {
        format!(
            "{} {} '{}'",
            self.reference.token(),
            self.comparison.token(),
            self.value.replace('\'', "''")
        )
    }
}

/// Nonempty, bounded alternatives of ordered conjunctions.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CompoundCondition {
    gate: StatusGate,
    groups: Vec<Vec<ConditionPredicate>>,
}

/// Status-only conditions retain their historical canonical representation.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Condition {
    Success,
    Failure,
    Always,
    Predicate(ConditionPredicate),
    Compound(CompoundCondition),
}
impl Condition {
    #[must_use]
    pub const fn status_gate(&self) -> StatusGate {
        match self {
            Self::Success => StatusGate::Success,
            Self::Failure => StatusGate::Failure,
            Self::Always => StatusGate::Always,
            Self::Predicate(predicate) => predicate.gate,
            Self::Compound(compound) => compound.gate,
        }
    }

    #[must_use]
    pub const fn predicate(&self) -> Option<&ConditionPredicate> {
        match self {
            Self::Predicate(predicate) => Some(predicate),
            _ => None,
        }
    }

    pub fn predicates(&self) -> impl Iterator<Item = &ConditionPredicate> {
        let groups = match self {
            Self::Compound(compound) => compound.groups.as_slice(),
            _ => &[],
        };
        self.predicate().into_iter().chain(groups.iter().flatten())
    }

    /// Called only after status and containment gates have admitted evaluation.
    pub fn evaluate_predicates<E>(
        &self,
        mut test: impl FnMut(&ConditionPredicate) -> Result<bool, E>,
    ) -> Result<bool, E> {
        match self {
            Self::Predicate(predicate) => test(predicate),
            Self::Compound(compound) => {
                'alternatives: for group in &compound.groups {
                    for term in group {
                        if !test(term)? {
                            continue 'alternatives;
                        }
                    }
                    return Ok(true);
                }
                Ok(false)
            }
            _ => Ok(true),
        }
    }

    /// Canonical text, subsequently escaped as one graph record field.
    #[must_use]
    pub fn token(&self) -> String {
        let gate = self.status_gate().token();
        match self {
            Self::Predicate(predicate) => format!("{gate} && {}", predicate.token()),
            Self::Compound(compound) => {
                let groups = compound
                    .groups
                    .iter()
                    .map(|group| {
                        group
                            .iter()
                            .map(ConditionPredicate::token)
                            .collect::<Vec<_>>()
                            .join(" && ")
                    })
                    .collect::<Vec<_>>();
                format!("{gate} && ({})", groups.join(" || "))
            }
            _ => gate.to_owned(),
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
                "a status gate with bounded needs comparisons (job.if)"
            } else {
                "a status gate with bounded matrix/needs/steps comparisons (step.if)"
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
    let mut explicit_gate = false;
    for candidate in [StatusGate::Success, StatusGate::Failure, StatusGate::Always] {
        if let Some(rest) = text.strip_prefix(candidate.token()) {
            text = rest.trim_start().strip_prefix("&&")?.trim_start();
            gate = candidate;
            explicit_gate = true;
            break;
        }
    }
    let grouped = text.starts_with('(');
    if grouped {
        text = text.strip_prefix('(')?.strip_suffix(')')?.trim();
    }
    let (first, mut rest) = parse_term(text, gate)?;
    if rest.is_empty() {
        return Some(Condition::Predicate(first));
    }
    let mut groups = Vec::new();
    let mut group = vec![first];
    let mut count = 1;
    while !rest.is_empty() {
        if count == MAX_CONDITION_TERMS {
            return None;
        }
        if let Some(next) = rest.strip_prefix("&&") {
            rest = next;
        } else {
            rest = rest.strip_prefix("||")?;
            // Keep the explicit gate outside every branch. In ordinary Boolean
            // syntax "gate && a || b" would allow b to bypass the gate.
            if explicit_gate && !grouped {
                return None;
            }
            groups.push(std::mem::take(&mut group));
        }
        let (term, next) = parse_term(rest.trim_start(), gate)?;
        group.push(term);
        rest = next;
        count += 1;
    }
    groups.push(group);
    Some(Condition::Compound(CompoundCondition { gate, groups }))
}

fn parse_term(text: &str, gate: StatusGate) -> Option<(ConditionPredicate, &str)> {
    let end = text.find(|c: char| c.is_whitespace() || matches!(c, '=' | '!'))?;
    let reference = reference(&text[..end])?;
    let tail = text[end..].trim_start();
    let (comparison, literal) = if let Some(tail) = tail.strip_prefix("==") {
        (Comparison::Eq, tail)
    } else {
        (Comparison::Ne, tail.strip_prefix("!=")?)
    };
    let (value, rest) = literal_value(literal.trim_start())?;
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
    Some((
        ConditionPredicate {
            gate,
            reference,
            comparison,
            value,
        },
        rest.trim_start(),
    ))
}

fn reference(text: &str) -> Option<ConditionReference> {
    if text.len() > MAX_CONDITION_REFERENCE_BYTES {
        return None;
    }
    let mut fields = text.split('.');
    let scope = fields.next()?;
    let id = fields.next()?;
    if scope == "matrix" {
        return (outputs::valid_output_identifier(id) && fields.next().is_none()).then(|| {
            ConditionReference::MatrixValue {
                name: id.to_owned(),
            }
        });
    }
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

fn literal_value(text: &str) -> Option<(String, &str)> {
    let content = text.strip_prefix('\'')?;
    let mut chars = content.char_indices().peekable();
    let mut value = String::new();
    while let Some((index, character)) = chars.next() {
        let character = if character == '\'' {
            if !matches!(chars.peek(), Some((_, '\''))) {
                return Some((value, &content[index + 1..]));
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
    for predicate in condition.predicates() {
        if matches!(&predicate.reference, ConditionReference::MatrixValue { .. })
            && (earlier.is_none() || job.get("strategy").is_none())
        {
            return Err(invalid(
                "a matrix value in a step of a matrix job",
                node.span(),
            ));
        }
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
                    "a condition reference to a declared direct dependency",
                    node.span(),
                )
            })?;
            if producer.get("strategy").is_some()
                && !matches!(predicate.reference, ConditionReference::NeedsResult { .. })
            {
                return Err(invalid(
                    "a condition output from a declared direct nonmatrix dependency",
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
    }
    Ok(())
}

/// Check lowered identities again after the matrix expansion rewrites edges.
pub(super) fn validate_dependencies(jobs: &[Job]) -> Result<(), WorkflowRefusal> {
    let by_name: BTreeMap<_, _> = jobs.iter().map(|job| (job.id.as_str(), job)).collect();
    let mut matrix_groups = BTreeMap::<&str, Vec<&str>>::new();
    for job in jobs {
        if let Some(binding) = &job.matrix {
            matrix_groups
                .entry(binding.source_job())
                .or_default()
                .push(job.id.as_str());
        }
    }
    for job in jobs {
        let mut earlier = BTreeSet::new();
        validate_condition(
            &job.condition,
            job.span,
            job,
            &by_name,
            &matrix_groups,
            None,
        )?;
        for step in &job.steps {
            validate_condition(
                &step.condition,
                step.span,
                job,
                &by_name,
                &matrix_groups,
                Some(&earlier),
            )?;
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
    matrix_groups: &BTreeMap<&str, Vec<&str>>,
    earlier: Option<&BTreeSet<&str>>,
) -> Result<(), WorkflowRefusal> {
    for predicate in condition.predicates() {
        if let ConditionReference::MatrixValue { name } = &predicate.reference
            && (earlier.is_none()
                || !job
                    .matrix
                    .as_ref()
                    .is_some_and(|m| m.values().contains_key(name)))
        {
            return Err(invalid(
                "a step condition matrix value present in every selected row",
                span,
            ));
        }
        if let Some(step) = predicate.reference.step()
            && earlier.is_none_or(|ids| !ids.contains(step))
        {
            return Err(invalid(
                "a condition reference to an earlier named step in the same job",
                span,
            ));
        }
        if let Some(need) = predicate.reference.dependency() {
            if matches!(predicate.reference, ConditionReference::NeedsResult { .. })
                && !by_name.contains_key(need)
                && matrix_groups.get(need).is_some_and(|members| {
                    // A source group is meaningful only as the entire direct
                    // dependency. Generated names never imply membership.
                    !members.is_empty()
                        && members
                            .iter()
                            .all(|member| job.needs.iter().any(|id| id.as_str() == *member))
                })
            {
                continue;
            }
            let producer = by_name
                .get(need)
                .filter(|producer| {
                    producer.matrix.is_none() && job.needs.iter().any(|id| id == need)
                })
                .ok_or_else(|| {
                    invalid(
                        "a condition reference to a direct dependency or complete matrix result group",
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
    }
    Ok(())
}

const fn invalid(expected: &'static str, span: Span) -> WorkflowRefusal {
    WorkflowRefusal::Malformed { expected, span }
}

#[cfg(test)]
mod matrix_result_tests {
    use super::*;

    #[test]
    fn lowered_binding_validation_requires_the_complete_direct_group() {
        let source = "name: results\non: push\njobs:\n  build:\n    runs-on: local\n    strategy:\n      matrix:\n        target: [one, two]\n    steps:\n      - run: build\n  report:\n    runs-on: local\n    needs: build\n    if: needs.build.result == 'success'\n    steps:\n      - if: needs.build.result != 'failure'\n        run: report\n";
        let graph = crate::workflow::compile(source, &crate::workflow::Limits::default()).unwrap();
        validate_dependencies(&graph.jobs).unwrap();
        for needs in [
            vec![],
            vec!["build__matrix_000".into()],
            vec!["build__matrix_001".into()],
            vec!["build".into()],
        ] {
            let mut jobs = graph.jobs.clone();
            jobs[2].needs = needs;
            assert!(validate_dependencies(&jobs).is_err());
            // Step validation must independently enforce the same binding.
            jobs[2].condition = Condition::Success;
            assert!(validate_dependencies(&jobs).is_err());
        }
        let mut jobs = graph.jobs.clone();
        if let Condition::Predicate(predicate) = &mut jobs[2].condition {
            predicate.reference = ConditionReference::NeedsResult {
                job: "build__matrix_000".into(),
            };
        }
        assert!(validate_dependencies(&jobs).is_err());
        // A generated spelling without a binding is not a matrix group.
        let mut jobs = graph.jobs;
        jobs[0].matrix = None;
        jobs[1].matrix = None;
        assert!(validate_dependencies(&jobs).is_err());
    }
}
