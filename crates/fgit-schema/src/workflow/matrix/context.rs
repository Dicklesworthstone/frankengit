//! Resolve only whole-value matrix lookups in job/step environment and directories.
//! In particular, no matrix data is ever interpolated into executable scripts.
use super::{Variables, invalid};
use crate::workflow::{Node, WorkflowRefusal};

pub(super) fn resolve(job: &mut Node, variables: &Variables) -> Result<(), WorkflowRefusal> {
    environment(job, variables)?;
    if let Some(directory) = field(job, "defaults")
        .and_then(|defaults| field(defaults, "run"))
        .and_then(|run| field(run, "working-directory"))
    {
        scalar(directory, variables)?;
    }
    let Some(Node::Sequence { items, .. }) = field(job, "steps") else {
        return Ok(());
    };
    for step in items {
        environment(step, variables)?;
        if let Some(directory) = field(step, "working-directory") {
            scalar(directory, variables)?;
        }
    }
    Ok(())
}
fn environment(node: &mut Node, variables: &Variables) -> Result<(), WorkflowRefusal> {
    if let Some(Node::Mapping { entries, .. }) = field(node, "env") {
        for (_, value, _) in entries {
            if let Node::Scalar { value, .. } = value
                && (crate::workflow::NeedsOutputReference::parse(value).is_ok()
                    || crate::workflow::StepOutputReference::parse(value).is_ok()
                    || crate::workflow::DispatchInputReference::parse(value).is_ok())
            {
                continue;
            }
            scalar(value, variables)?;
        }
    }
    Ok(())
}
fn field<'a>(node: &'a mut Node, name: &str) -> Option<&'a mut Node> {
    match node {
        Node::Mapping { entries, .. } => entries
            .iter_mut()
            .find(|(k, _, _)| k == name)
            .map(|(_, value, _)| value),
        _ => None,
    }
}
fn scalar(node: &mut Node, variables: &Variables) -> Result<(), WorkflowRefusal> {
    let Node::Scalar { value, span } = node else {
        return Ok(());
    };
    if !value.contains("${{") {
        return Ok(());
    }
    let token = value
        .trim()
        .strip_prefix("${{")
        .and_then(|s| s.strip_suffix("}}"))
        .map(str::trim)
        .and_then(|s| s.strip_prefix("matrix."))
        .ok_or_else(|| {
            invalid(
                "one whole-value matrix lookup, without interpolation or other expressions",
                *span,
            )
        })?;
    let literal = variables.get(token).ok_or_else(|| {
        invalid(
            "a matrix variable present in every selected combination",
            *span,
        )
    })?;
    *value = literal.clone();
    Ok(())
}
