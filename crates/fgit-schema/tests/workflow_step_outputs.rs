#![forbid(unsafe_code)]

use fgit_schema::workflow::graph::STEP_OUTPUT_CANONICAL_VERSION;
use fgit_schema::workflow::{ContextRefusal, Limits, WorkflowGraph, compile};

const SOURCE: &str = "name: local outputs\non: push\njobs:\n  build:\n    runs-on: fgit-trusted-local\n    steps:\n      - id: emit\n        run: produce\n      - run: consume\n        env:\n          VERSION: '${{ steps.emit.outputs.version }}'\n";

fn graph(source: &str) -> WorkflowGraph {
    compile(source, &Limits::default()).unwrap()
}

fn refuse(source: &str) {
    let error = compile(source, &Limits::default()).unwrap_err();
    assert!(!error.span().is_empty());
    assert!(!error.to_string().contains("PRIVATE_VALUE"));
}

#[test]
fn earlier_step_bindings_have_exact_versioned_bytes_and_resolve_only_as_literal_data() {
    let plan = graph(SOURCE);
    let context = &plan.jobs[0].steps[1].context;
    assert!(plan.has_output_values());
    assert!(plan.has_step_output_bindings());
    assert!(context.environment().is_empty());
    assert!(context.needs_environment().is_empty());
    assert_eq!(context.step_environment()["VERSION"].step_id(), "emit");
    assert_eq!(
        context.step_environment()["VERSION"].output_name(),
        "version"
    );
    let value = "雪; $(touch PRIVATE_VALUE) ${{ steps.other.outputs.value }}\nsecond line";
    let resolved = context
        .resolve_step_outputs(|reference| {
            assert_eq!(reference.step_id(), "emit");
            assert_eq!(reference.output_name(), "version");
            Some(value)
        })
        .unwrap();
    assert_eq!(resolved.environment()["VERSION"], value);
    assert!(resolved.step_environment().is_empty());
    assert_eq!(context.step_environment().len(), 1);
    assert_eq!(plan.jobs[0].steps[1].run, "consume");
    assert_eq!(
        context.resolve_step_outputs(|_| None),
        Err(ContextRefusal::MissingStepOutput)
    );
    assert_eq!(
        context
            .resolve_step_outputs(|_| Some(""))
            .unwrap()
            .environment()["VERSION"],
        ""
    );
    // Resolving dependency outputs cannot reinterpret a step binding as literal text.
    assert_eq!(context.resolve_outputs(|_| None).unwrap(), *context);

    let expected = concat!(
        "fgit-workflow/v12\nname\tlocal outputs\ntrigger\tpush\n",
        "job\tbuild\tfgit-trusted-local\n",
        "step\tbuild\t0\t\tproduce\nstep-id\tbuild\t0\temit\n",
        "step\tbuild\t1\t\tconsume\nstep-env-step-output\tbuild\t1\tVERSION\temit\tversion\n",
    );
    assert_eq!(expected.lines().next(), Some(STEP_OUTPUT_CANONICAL_VERSION));
    assert_eq!(plan.canonical_bytes(), expected);
    assert_eq!(
        graph(&SOURCE.replace(
            "${{ steps.emit.outputs.version }}",
            "  ${{steps.emit.outputs.version}}  "
        ))
        .canonical_bytes(),
        expected
    );
    for replacement in [
        SOURCE.replace("emit", "produce_step"),
        SOURCE.replace("outputs.version", "outputs.release"),
    ] {
        assert_ne!(graph(&replacement).canonical_bytes(), expected);
    }
}

#[test]
fn self_forward_unknown_cross_job_and_non_step_scope_references_refuse_before_execution() {
    for reference in [
        "${{ steps.unknown.outputs.version }}",
        "${{ steps.consumer.outputs.version }}",
        "${{ steps.later.outputs.version }}",
        "${{ steps.emit.outputs.version }} suffix",
        "prefix ${{ steps.emit.outputs.version }}",
        "${{ steps.emit.outputs.version || 'PRIVATE_VALUE' }}",
        "${{ steps['emit'].outputs.version }}",
        "${{ steps.emit.outputs.* }}",
        "${{ steps.emit.outputs.version.extra }}",
    ] {
        let source = SOURCE
            .replace(
                "      - run: consume",
                "      - id: consumer\n        run: consume",
            )
            .replace("${{ steps.emit.outputs.version }}", reference)
            + "      - id: later\n        run: after\n";
        refuse(&source);
    }
    refuse(&SOURCE.replace(
        "      - run: consume",
        "      - id: emit\n        run: consume",
    ));
    refuse(&SOURCE.replace(
        "      - run: consume",
        "  other:\n    runs-on: fgit-trusted-local\n    steps:\n      - run: consume",
    ));
    // Source declarations are validated before a child can shadow them.
    for source in [
        SOURCE.replace(
            "on: push\n",
            "on: push\nenv:\n  VERSION: '${{ steps.emit.outputs.version }}'\n",
        ),
        SOURCE.replace(
            "    steps:\n",
            "    env:\n      VERSION: '${{ steps.emit.outputs.version }}'\n    steps:\n",
        ),
    ] {
        refuse(&source.replace(
            "          VERSION: '${{ steps.emit.outputs.version }}'",
            "          VERSION: literal",
        ));
    }
    for name in ["FGIT_OUTPUT", "GITHUB_OUTPUT", "LD_PRELOAD", "BASH_ENV"] {
        refuse(&SOURCE.replace("          VERSION:", &format!("          {name}:")));
    }
}

#[test]
fn step_references_preserve_matrix_local_identity_and_environment_precedence() {
    let source = SOURCE
        .replace("on: push\n", "on: push\nenv:\n  VERSION: workflow-default\n  ROOT: root\n")
        .replace("  build:\n", "  build:\n    strategy:\n      matrix:\n        platform: [one, two]\n    env:\n      VERSION: job-default\n      PLATFORM: '${{ matrix.platform }}'\n")
        .replace("      - run: consume", "      - run: consume\n        working-directory: src\n        shell: bash");
    let plan = graph(&source);
    assert_eq!(plan.jobs.len(), 2);
    for (job, platform) in plan.jobs.iter().zip(["one", "two"]) {
        assert_eq!(job.steps[0].context.environment()["VERSION"], "job-default");
        let context = &job.steps[1].context;
        assert_eq!(context.environment()["ROOT"], "root");
        assert_eq!(context.environment()["PLATFORM"], platform);
        assert!(!context.environment().contains_key("VERSION"));
        assert_eq!(context.step_environment()["VERSION"].step_id(), "emit");
        let resolved = context.resolve_step_outputs(|_| Some(platform)).unwrap();
        assert_eq!(resolved.environment()["VERSION"], platform);
        assert_eq!(resolved.working_directory(), Some("src"));
        assert_eq!(resolved.shell(), context.shell());
    }
    refuse(&source.replace("steps.emit.outputs.version", "steps.future.outputs.version"));
    refuse(&source.replace(
        "      VERSION: job-default",
        "      VERSION: '${{ steps.emit.outputs.version }}'",
    ));
}

#[test]
fn dependency_and_step_bindings_resolve_independently_under_one_environment_budget() {
    let source = SOURCE.replace(
        "  build:\n",
        "  upstream:\n    runs-on: fgit-trusted-local\n    outputs:\n      version: '${{ steps.emit.outputs.version }}'\n    steps:\n      - id: emit\n        run: upstream\n  build:\n    needs: upstream\n    env:\n      VERSION: '${{ needs.upstream.outputs.version }}'\n      PREVIOUS: '${{ needs.upstream.outputs.version }}'\n",
    );
    let plan = graph(&source);
    let context = &plan
        .jobs
        .iter()
        .find(|job| job.id == "build")
        .unwrap()
        .steps[1]
        .context;
    assert_eq!(context.needs_environment().len(), 1);
    assert_eq!(context.step_environment().len(), 1);
    let first = context.resolve_outputs(|_| Some("old")).unwrap();
    assert_eq!(first.environment()["PREVIOUS"], "old");
    assert_eq!(first.step_environment().len(), 1);
    let first = first.resolve_step_outputs(|_| Some("new")).unwrap();
    let second = context
        .resolve_step_outputs(|_| Some("new"))
        .unwrap()
        .resolve_outputs(|_| Some("old"))
        .unwrap();
    assert_eq!(first, second);
    assert_eq!(first.environment()["VERSION"], "new");

    let bindings = (0..8)
        .map(|n| format!("          K{n}: '${{{{ steps.emit.outputs.version }}}}'\n"))
        .collect::<String>();
    let source = SOURCE.replace(
        "          VERSION: '${{ steps.emit.outputs.version }}'\n",
        &bindings,
    );
    let plan = graph(&source);
    let context = &plan.jobs[0].steps[1].context;
    let exact = "x".repeat((65536 - 16) / 8);
    assert!(context.resolve_step_outputs(|_| Some(&exact)).is_ok());
    let over = exact + "x";
    assert_eq!(
        context.resolve_step_outputs(|_| Some(&over)),
        Err(ContextRefusal::Bytes)
    );
    assert_eq!(
        context.resolve_step_outputs(|_| Some("invalid\0value")),
        Err(ContextRefusal::Value)
    );
    let oversized = "x".repeat(8193);
    assert_eq!(
        context.resolve_step_outputs(|_| Some(&oversized)),
        Err(ContextRefusal::Value)
    );
}
