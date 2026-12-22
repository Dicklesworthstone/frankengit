#![forbid(unsafe_code)]
use fgit_runner::workflow::{WorkflowDefinition, WorkflowPlan};

const SOURCE: &str = "name: manual\non:\n  workflow_dispatch:\n    inputs:\n      version:\n        type: string\n        required: true\n      ship:\n        type: boolean\n        default: false\njobs:\n  build:\n    runs-on: fgit-trusted-local\n    env:\n      VERSION: ${{ inputs.version }}\n    steps:\n      - run: printf '%s' \"$VERSION\"\n";

#[test]
fn selection_can_inspect_required_inputs_but_only_binding_creates_an_executable_plan() {
    let definition = WorkflowDefinition::compile(SOURCE).unwrap();
    assert!(definition.graph().has_unbound_dispatch_inputs());
    assert!(
        definition
            .graph()
            .triggers
            .iter()
            .any(|trigger| trigger.name == "workflow_dispatch")
    );
    assert!(WorkflowPlan::compile(SOURCE).is_err());
    let plan = definition
        .bind_dispatch_inputs(&[("version".into(), "v1".into())])
        .unwrap();
    assert!(!plan.graph().has_unbound_dispatch_inputs());
    assert_eq!(
        plan.graph().jobs[0].steps[0].context.environment()["VERSION"],
        "v1"
    );
}

#[test]
fn unused_inputs_change_the_attempt_graph_but_not_source_identity() {
    let values = vec![("version".into(), "v1".into())];
    let a = WorkflowPlan::compile_with_dispatch_inputs(SOURCE, &values).unwrap();
    let b = WorkflowPlan::compile_with_dispatch_inputs(
        SOURCE,
        &[
            ("version".into(), "v1".into()),
            ("ship".into(), "true".into()),
        ],
    )
    .unwrap();
    assert_eq!(a.source_commitment(), b.source_commitment());
    assert_ne!(a.graph_commitment(), b.graph_commitment());
    assert_eq!(a.graph().jobs, b.graph().jobs);
    let default = WorkflowPlan::compile_with_dispatch_inputs(
        SOURCE,
        &[
            ("ship".into(), "false".into()),
            ("version".into(), "v1".into()),
        ],
    )
    .unwrap();
    assert_eq!(a.graph_commitment(), default.graph_commitment());
}

#[test]
fn typed_environment_data_never_becomes_script_source() {
    let data = "$(touch should_not_exist);${{ inputs.ship }}\nλ";
    let plan =
        WorkflowPlan::compile_with_dispatch_inputs(SOURCE, &[("version".into(), data.into())])
            .unwrap();
    let step = &plan.graph().jobs[0].steps[0];
    assert_eq!(step.context.environment()["VERSION"], data);
    assert_eq!(step.run, "printf '%s' \"$VERSION\"");
    let interpolated = SOURCE.replace("printf '%s' \"$VERSION\"", "printf '${{ inputs.version }}'");
    assert!(
        WorkflowPlan::compile_with_dispatch_inputs(
            &interpolated,
            &[("version".into(), data.into())]
        )
        .is_err()
    );
}

#[test]
fn parameter_free_workflows_preserve_existing_graph_bytes() {
    let source = "name: legacy\non: push\njobs:\n  test:\n    runs-on: fgit-trusted-local\n    steps:\n      - run: true\n";
    let graph = fgit_schema::workflow::compile(source, &Default::default()).unwrap();
    assert_eq!(
        WorkflowPlan::compile(source)
            .unwrap()
            .graph()
            .canonical_bytes(),
        graph.canonical_bytes()
    );
    assert!(
        WorkflowPlan::compile_with_dispatch_inputs(source, &[("ignored".into(), "x".into())])
            .is_err()
    );
}
