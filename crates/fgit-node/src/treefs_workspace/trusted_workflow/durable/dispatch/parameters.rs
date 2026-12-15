//! Explicit manual values, resolved before any batch or child is reserved.
use super::{
    DispatchInputs, TreePath, TrustedWorkflowFailure, WorkflowDefinition, WorkflowPlan, hex,
    workflow_child,
};
use std::collections::BTreeSet;

pub(super) fn validate(
    directory: &[u8],
    event: &str,
    inputs: &DispatchInputs,
) -> Result<(), TrustedWorkflowFailure> {
    let invalid = TrustedWorkflowFailure::InvalidInput;
    if !inputs.is_empty() && event != "workflow_dispatch" {
        return Err(invalid(
            "manual input values require the workflow_dispatch event",
        ));
    }
    if inputs.len() > super::MAX_WORKFLOWS {
        return Err(invalid("manual inputs exceed the workflow count limit"));
    }
    let mut count = 0usize;
    let mut bytes = 0usize;
    for (path, values) in inputs {
        if path.len() > 4096
            || TreePath::parse_default(path).is_err()
            || !workflow_child(path, directory)
            || values.is_empty()
        {
            return Err(invalid(
                "manual input selectors require a direct workflow child and values",
            ));
        }
        bytes = bytes
            .checked_add(path.len())
            .ok_or_else(|| invalid("manual input bytes overflow"))?;
        let mut names = BTreeSet::new();
        for (name, value) in values {
            count = count
                .checked_add(1)
                .ok_or_else(|| invalid("manual input count overflow"))?;
            bytes = bytes
                .checked_add(name.len())
                .and_then(|n| n.checked_add(value.len()))
                .ok_or_else(|| invalid("manual input bytes overflow"))?;
            if count > 64
                || bytes > 64 * 1024
                || value.len() > 8192
                || value.contains('\0')
                || !fgit_schema::workflow::outputs::valid_output_identifier(name)
                || !names.insert(name)
            {
                return Err(invalid(
                    "manual inputs require unique identifiers, bounded values and at most 64 entries / 64 KiB",
                ));
            }
        }
    }
    Ok(())
}

pub(super) fn bind(
    definition: WorkflowDefinition,
    event: &str,
    supplied: &[(String, String)],
) -> Result<WorkflowPlan, TrustedWorkflowFailure> {
    if definition.graph().has_dispatch_inputs() && event != "workflow_dispatch" {
        return Err(TrustedWorkflowFailure::InvalidInput(
            "input-declaring workflows require explicit workflow_dispatch execution",
        ));
    }
    definition
        .bind_dispatch_inputs(supplied)
        .map_err(TrustedWorkflowFailure::Workflow)
}

// The manifest retains exact typed values for review/recovery. Empty schemas
// emit no new fields, preserving every legacy dispatch manifest byte.
pub(super) fn resolved_json(plan: Option<&WorkflowPlan>) -> String {
    let Some(values) = plan.and_then(|plan| plan.graph().resolved_dispatch_inputs()) else {
        return String::new();
    };
    if values.is_empty() {
        return String::new();
    }
    let entries = values
        .iter()
        .map(|(name, value)| {
            format!(
                "{{\"name\":\"{name}\",\"type\":\"{}\",\"value_hex\":\"{}\"}}",
                value.kind(),
                hex(value.as_str().as_bytes()),
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    format!(",\"dispatch_inputs\":{{\"profile\":\"typed-manual-v1\",\"values\":[{entries}]}}")
}

#[cfg(test)]
mod tests {
    use super::*;
    const SOURCE: &str = "name: release\non:\n  workflow_dispatch:\n    inputs:\n      version:\n        type: string\n        required: true\n      mode:\n        type: choice\n        options: [debug, release]\n        default: debug\njobs:\n  build:\n    runs-on: fgit-trusted-local\n    env:\n      VERSION: ${{ inputs.version }}\n    steps:\n      - run: printf '%s' \"$VERSION\"\n";

    #[test]
    fn manual_values_bind_the_preflight_plan_and_retained_manifest() {
        let plan = bind(
            WorkflowDefinition::compile(SOURCE).unwrap(),
            "workflow_dispatch",
            &[("version".into(), "1.2.3\n$(untouched)".into())],
        )
        .unwrap();
        assert_eq!(
            plan.graph().jobs[0].steps[0].context.environment()["VERSION"],
            "1.2.3\n$(untouched)"
        );
        let manifest = resolved_json(Some(&plan));
        assert!(
            manifest.contains("\"name\":\"mode\",\"type\":\"choice\",\"value_hex\":\"6465627567\"")
        );
        assert!(manifest.contains(&hex(b"1.2.3\n$(untouched)")));
        assert!(!manifest.contains("$(untouched)"));
        let other = bind(
            WorkflowDefinition::compile(SOURCE).unwrap(),
            "workflow_dispatch",
            &[
                ("version".into(), "1.2.3\n$(untouched)".into()),
                ("mode".into(), "release".into()),
            ],
        )
        .unwrap();
        assert_ne!(plan.graph_commitment(), other.graph_commitment());
        assert_eq!(plan.source_commitment(), other.source_commitment());
    }

    #[test]
    fn required_unknown_duplicate_and_nonmanual_values_refuse() {
        for supplied in [
            vec![],
            vec![("unknown".into(), "x".into())],
            vec![
                ("version".into(), "one".into()),
                ("version".into(), "two".into()),
            ],
        ] {
            assert!(
                bind(
                    WorkflowDefinition::compile(SOURCE).unwrap(),
                    "workflow_dispatch",
                    &supplied
                )
                .is_err()
            );
        }
        assert!(
            bind(
                WorkflowDefinition::compile(SOURCE).unwrap(),
                "push",
                &[("version".into(), "x".into())]
            )
            .is_err()
        );
    }

    #[test]
    fn batch_selection_is_bounded_and_uses_exact_direct_workflow_paths() {
        let values = vec![("version".into(), "1.0".into())];
        let good = DispatchInputs::from([(b"ci/release.yml".to_vec(), values.clone())]);
        assert!(validate(b"ci", "workflow_dispatch", &good).is_ok());
        assert!(validate(b"ci", "push", &good).is_err());
        for path in [
            b"ci/nested/release.yml".as_slice(),
            b"ci/../release.yml",
            b"other/release.yml",
        ] {
            assert!(
                validate(
                    b"ci",
                    "workflow_dispatch",
                    &DispatchInputs::from([(path.to_vec(), values.clone())])
                )
                .is_err()
            );
        }
        let duplicate = DispatchInputs::from([(
            b"ci/release.yml".to_vec(),
            [values.clone(), values].concat(),
        )]);
        assert!(validate(b"ci", "workflow_dispatch", &duplicate).is_err());
        let large = DispatchInputs::from([(
            b"ci/release.yml".to_vec(),
            vec![("version".into(), "x".repeat(8193))],
        )]);
        assert!(validate(b"ci", "workflow_dispatch", &large).is_err());
    }

    #[test]
    fn legacy_plans_add_no_parameter_manifest_fields() {
        let source = "name: legacy\non: push\njobs:\n  test:\n    runs-on: fgit-trusted-local\n    steps:\n      - run: true\n";
        let plan = bind(WorkflowDefinition::compile(source).unwrap(), "push", &[]).unwrap();
        assert_eq!(resolved_json(Some(&plan)), "");
        assert_eq!(resolved_json(None), "");
        assert_eq!(
            plan.graph_commitment(),
            WorkflowPlan::compile(source).unwrap().graph_commitment()
        );
    }
}
