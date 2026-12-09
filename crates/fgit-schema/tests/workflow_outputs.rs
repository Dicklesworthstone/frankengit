#![forbid(unsafe_code)]

use fgit_schema::workflow::graph::OUTPUT_CANONICAL_VERSION;
use fgit_schema::workflow::outputs::{
    MAX_OUTPUT_BYTES, MAX_OUTPUT_ENTRIES, MAX_OUTPUT_VALUE_BYTES, OutputValues,
};
use fgit_schema::workflow::{
    ConstructStatus, ContextRefusal, Limits, NeedsOutputReference, OutputRefusal, StepContext,
    StepOutputReference, WorkflowGraph, compile, registry,
};

const SOURCE: &str = "name: native outputs\non: push\njobs:\n  build:\n    runs-on: fgit-trusted-local\n    outputs:\n      version: '${{ steps.identify.outputs.version }}'\n    steps:\n      - id: identify\n        run: produce\n  verify:\n    needs: build\n    runs-on: fgit-trusted-local\n    env:\n      VERSION: '${{ needs.build.outputs.version }}'\n    steps:\n      - run: consume\n";

fn graph(source: &str) -> WorkflowGraph {
    compile(source, &Limits::default()).unwrap()
}

fn refuse(source: &str) {
    let error = compile(source, &Limits::default()).unwrap_err();
    assert!(
        !error.span().is_empty(),
        "refusals must identify source input"
    );
    assert!(!error.to_string().contains("PRIVATE_VALUE"));
}

#[test]
fn named_outputs_bind_the_exact_graph_and_resolve_only_as_environment_data() {
    let plan = graph(SOURCE);
    assert!(plan.has_output_values());
    let export = &plan.jobs[0].outputs["version"];
    assert_eq!(export.step_id(), "identify");
    assert_eq!(export.output_name(), "version");
    assert_eq!(plan.jobs[0].steps[0].id.as_deref(), Some("identify"));
    let context = &plan.jobs[1].steps[0].context;
    assert!(context.environment().is_empty());
    let binding = &context.needs_environment()["VERSION"];
    assert_eq!(binding.job_id(), "build");
    assert_eq!(binding.output_name(), "version");

    let observed = OutputValues::new([(
        "version".to_owned(),
        "v1; $(no_command) ${{ secrets.PRIVATE_VALUE }}\nsecond line".to_owned(),
    )])
    .unwrap();
    let resolved = context
        .resolve_outputs(|reference| {
            assert_eq!(reference.job_id(), "build");
            observed.get(reference.output_name())
        })
        .unwrap();
    assert_eq!(
        resolved.environment()["VERSION"],
        observed.get("version").unwrap()
    );
    assert!(resolved.needs_environment().is_empty());
    assert_eq!(plan.jobs[1].steps[0].run, "consume");
    assert_eq!(
        context.resolve_outputs(|_| None),
        Err(ContextRefusal::MissingOutput)
    );
    let empty = context.resolve_outputs(|_| Some("")).unwrap();
    assert_eq!(empty.environment()["VERSION"], "");
    assert_eq!(
        context.needs_environment().len(),
        1,
        "resolution cannot mutate the plan"
    );

    let expected = concat!(
        "fgit-workflow/v11\nname\tnative outputs\ntrigger\tpush\n",
        "job\tbuild\tfgit-trusted-local\njob-output\tbuild\tversion\tidentify\tversion\n",
        "step\tbuild\t0\t\tproduce\nstep-id\tbuild\t0\tidentify\n",
        "job\tverify\tfgit-trusted-local\nneed\tverify\tbuild\n",
        "step\tverify\t0\t\tconsume\nstep-env-output\tverify\t0\tVERSION\tbuild\tversion\n",
    );
    assert_eq!(plan.canonical_bytes(), expected);
    assert_eq!(expected.lines().next(), Some(OUTPUT_CANONICAL_VERSION));
    for _ in 0..8 {
        assert_eq!(graph(SOURCE).canonical_bytes(), expected);
    }
    assert_ne!(
        graph(&SOURCE.replace("identify", "identify_other")).canonical_bytes(),
        expected
    );
    assert_ne!(
        graph(
            &SOURCE
                .replace("outputs.version", "outputs.release")
                .replace("      version:", "      release:")
        )
        .canonical_bytes(),
        expected
    );
}

#[test]
fn effective_environment_inheritance_is_typed_and_normalizes_reference_whitespace() {
    let source = SOURCE.replace("name: native outputs\n", "name: native outputs\nenv:\n  BASE: root\n  VERSION: literal\n")
        .replace("      - run: consume\n", "      - run: consume\n        env:\n          VERSION: override\n          STEP: '${{ needs.build.outputs.version }}'\n        working-directory: ./src\n        shell: bash\n      - run: consume-again\n");
    let plan = graph(&source);
    let first = &plan.jobs[1].steps[0].context;
    assert_eq!(first.environment()["BASE"], "root");
    assert_eq!(first.environment()["VERSION"], "override");
    assert_eq!(first.needs_environment().len(), 1);
    assert!(first.needs_environment().contains_key("STEP"));
    assert_eq!(first.working_directory(), Some("src"));
    let resolved = first.resolve_outputs(|_| Some("selected")).unwrap();
    assert_eq!(resolved.environment()["STEP"], "selected");
    assert_eq!(resolved.shell(), first.shell());
    assert_eq!(resolved.working_directory(), first.working_directory());
    assert!(
        plan.jobs[1].steps[1]
            .context
            .needs_environment()
            .contains_key("VERSION")
    );
    assert!(
        !plan.jobs[1].steps[1]
            .context
            .environment()
            .contains_key("STEP")
    );

    let compact = source
        .replace(
            "${{ needs.build.outputs.version }}",
            "${{needs.build.outputs.version}}",
        )
        .replace(
            "${{ steps.identify.outputs.version }}",
            "  ${{steps.identify.outputs.version}}  ",
        );
    assert_eq!(plan.canonical_bytes(), graph(&compact).canonical_bytes());

    // An invalid overridden source binding must not disappear during inheritance.
    refuse(&source.replace(
        "      VERSION: '${{ needs.build.outputs.version }}'",
        "      VERSION: '${{ needs.unrelated.outputs.version }}'",
    ));
    refuse(&source.replace(
        "      VERSION: '${{ needs.build.outputs.version }}'",
        "      VERSION: '${{ secrets.PRIVATE_VALUE }}'",
    ));
    refuse(&source.replace(
        "      VERSION: '${{ needs.build.outputs.version }}'",
        "      VERSION: '${{ needs.build.outputs.undeclared }}'",
    ));
}

#[test]
fn missing_ambiguous_and_non_dependency_sources_refuse_before_a_run() {
    for source in [
        SOURCE.replace(
            "steps.identify.outputs.version",
            "steps.unknown.outputs.version",
        ),
        SOURCE.replace(
            "      - id: identify",
            "      - id: duplicate\n        run: first\n      - id: duplicate",
        ),
        SOURCE.replace("    needs: build\n", ""),
        SOURCE.replace("needs.build.outputs.version", "needs.build.outputs.unknown"),
        SOURCE.replace(
            "needs.build.outputs.version",
            "needs.verify.outputs.version",
        ),
        SOURCE.replace(
            "    outputs:\n      version: '${{ steps.identify.outputs.version }}'",
            "    outputs: {}",
        ),
        SOURCE.replace(
            "    outputs:\n      version: '${{ steps.identify.outputs.version }}'",
            "    outputs: literal",
        ),
        SOURCE.replace(
            "      version: '${{ steps.identify.outputs.version }}'",
            "      version: literal",
        ),
    ] {
        refuse(&source);
    }
    let transitive = SOURCE.replace("  verify:\n    needs: build", "  bridge:\n    runs-on: fgit-trusted-local\n    needs: build\n    steps:\n      - run: bridge\n  verify:\n    needs: bridge");
    refuse(&transitive);

    for invalid in [
        "",
        "bad.id",
        "bad name",
        "9number",
        "naïve",
        "PRIVATE_VALUE/escape",
    ] {
        refuse(&SOURCE.replace("id: identify", &format!("id: '{invalid}'")));
        refuse(&SOURCE.replace("      version:", &format!("      '{invalid}':")));
    }
    let named = format!("_{}", "x".repeat(63));
    assert!(graph(&SOURCE.replace("identify", &named)).has_output_values());
    refuse(&SOURCE.replace("identify", &(named + "x")));
}

#[test]
fn expressions_are_closed_and_never_open_workflow_secrets_scripts_or_directories() {
    for reference in [
        "prefix ${{ needs.build.outputs.version }}",
        "${{ needs.build.outputs.version }} suffix",
        "${{ needs.build.outputs.version || 'fallback' }}",
        "${{ needs['build'].outputs.version }}",
        "${{ steps.identify.outputs.version }}",
        "${{ secrets.PRIVATE_VALUE }}",
        "${{ needs.build.outputs.version.extra }}",
        "${{ needs.build.outputs.* }}",
    ] {
        refuse(&SOURCE.replace("${{ needs.build.outputs.version }}", reference));
    }
    for reference in [
        "${{ needs.build.outputs.version }}",
        "${{ steps.identify.outputs.version || 'fallback' }}",
        "prefix ${{ steps.identify.outputs.version }}",
        "${{ steps.identify.version }}",
    ] {
        refuse(&SOURCE.replace("${{ steps.identify.outputs.version }}", reference));
    }
    refuse(&SOURCE.replace(
        "jobs:\n",
        "env:\n  VALUE: '${{ needs.build.outputs.version }}'\njobs:\n",
    ));
    refuse(&SOURCE.replace(
        "      - run: consume",
        "      - run: consume\n        working-directory: '${{ needs.build.outputs.version }}'",
    ));
    refuse(&SOURCE.replace(
        "      - run: consume",
        "      - run: consume\n        shell: '${{ needs.build.outputs.version }}'",
    ));
    refuse(&SOURCE.replace("      VERSION:", "      FGIT_OUTPUT:"));
    refuse(&SOURCE.replace("      VERSION:", "      GITHUB_OUTPUT:"));
    assert_eq!(
        StepContext::new(
            vec![("VALUE".into(), "${{ needs.build.outputs.version }}".into())],
            None
        ),
        Err(ContextRefusal::Value),
    );
}

#[test]
fn matrix_consumers_can_bind_one_producer_without_aggregating_matrix_outputs() {
    let source = SOURCE
        .replace(
            "  verify:\n",
            "  verify:\n    strategy:\n      matrix:\n        platform: [one, two]\n",
        )
        .replace(
            "      VERSION:",
            "      PLATFORM: '${{ matrix.platform }}'\n      VERSION:",
        );
    let plan = graph(&source);
    assert_eq!(plan.jobs.len(), 3);
    assert_eq!(
        plan.jobs[1].steps[0].context.environment()["PLATFORM"],
        "one"
    );
    assert_eq!(
        plan.jobs[2].steps[0].context.environment()["PLATFORM"],
        "two"
    );
    for job in &plan.jobs[1..] {
        assert_eq!(job.needs, ["build"]);
        assert_eq!(
            job.steps[0].context.needs_environment()["VERSION"].job_id(),
            "build"
        );
    }
    for axis in ["[one]", "[one, two]"] {
        refuse(&SOURCE.replace(
            "  build:\n",
            &format!("  build:\n    strategy:\n      matrix:\n        platform: {axis}\n"),
        ));
    }
    refuse(&source.replace(
        "${{ needs.build.outputs.version }}",
        "x${{ needs.build.outputs.version }}",
    ));
}

#[test]
fn values_and_resolved_environments_enforce_exact_byte_and_entry_limits() {
    let value = "x".repeat(MAX_OUTPUT_VALUE_BYTES);
    assert_eq!(
        OutputValues::new([("value".into(), value.clone())])
            .unwrap()
            .get("value"),
        Some(value.as_str())
    );
    assert_eq!(
        OutputValues::new([("value".into(), value.clone() + "x")]),
        Err(OutputRefusal::Value)
    );
    assert_eq!(
        OutputValues::new([("value".into(), "bad\0value".into())]),
        Err(OutputRefusal::Value)
    );
    assert_eq!(
        OutputValues::new([
            ("same".into(), "first".into()),
            ("same".into(), "second".into())
        ]),
        Err(OutputRefusal::DuplicateName)
    );
    assert!(
        OutputValues::new((0..MAX_OUTPUT_ENTRIES).map(|n| (format!("n{n}"), String::new())))
            .is_ok()
    );
    assert_eq!(
        OutputValues::new((0..=MAX_OUTPUT_ENTRIES).map(|n| (format!("n{n}"), String::new()))),
        Err(OutputRefusal::Entries)
    );
    // Eight 2-byte names plus eight values exactly fill the decoded map cap.
    let exact = (0..8)
        .map(|n| (format!("n{n}"), "x".repeat(8190)))
        .collect::<Vec<_>>();
    let map = OutputValues::new(exact.clone()).unwrap();
    assert_eq!(map.decoded_bytes(), MAX_OUTPUT_BYTES);
    let mut overflow = exact;
    overflow[0].1.push('x');
    assert_eq!(OutputValues::new(overflow), Err(OutputRefusal::Bytes));

    let bindings = (0..8)
        .map(|n| format!("      N{n}: '${{{{ needs.build.outputs.version }}}}'\n"))
        .collect::<String>();
    let source = SOURCE.replace(
        "      VERSION: '${{ needs.build.outputs.version }}'\n",
        &bindings,
    );
    let plan = graph(&source);
    let context = &plan.jobs[1].steps[0].context;
    let exactly = "x".repeat(8190);
    assert!(context.resolve_outputs(|_| Some(&exactly)).is_ok());
    let over = exactly + "x";
    assert_eq!(
        context.resolve_outputs(|_| Some(&over)),
        Err(ContextRefusal::Bytes)
    );
    assert_eq!(
        context.resolve_outputs(|_| Some("bad\0value")),
        Err(ContextRefusal::Value)
    );

    let exports = (0..MAX_OUTPUT_ENTRIES)
        .map(|n| format!("      n{n}: '${{{{ steps.identify.outputs.version }}}}'\n"))
        .collect::<String>();
    let source = SOURCE
        .replace(
            "      version: '${{ steps.identify.outputs.version }}'\n",
            &exports,
        )
        .replace("needs.build.outputs.version", "needs.build.outputs.n0");
    assert_eq!(graph(&source).jobs[0].outputs.len(), MAX_OUTPUT_ENTRIES);
    refuse(&source.replace(
        "    steps:\n      - id: identify",
        "      extra: '${{ steps.identify.outputs.version }}'\n    steps:\n      - id: identify",
    ));
}

#[test]
fn absence_preserves_the_existing_graph_versions_and_named_steps_change_identity() {
    let base = "name: original\non: push\njobs:\n  build:\n    runs-on: fgit-trusted-local\n    steps:\n      - run: true\n";
    let matrix = base.replace("    steps:\n", "    strategy:\n      fail-fast: false\n      matrix:\n        kind: [one, two]\n    steps:\n");
    let cases = [
        (1, base.to_owned()),
        (
            2,
            base.replace(
                "      - run: true",
                "      - run: true\n        env:\n          VALUE: literal",
            ),
        ),
        (3, matrix.clone()),
        (
            4,
            base.replace(
                "      - run: true",
                "      - run: true\n        timeout-minutes: 1",
            ),
        ),
        (
            5,
            base.replace("on: push", "on:\n  push:\n    branches: [main]"),
        ),
        (
            6,
            base.replace("on: push", "on:\n  push:\n    paths: ['src/**']"),
        ),
        (
            7,
            base.replace("on: push", "on:\n  push:\n    tags: ['v*']"),
        ),
        (
            8,
            base.replace(
                "      - run: true",
                "      - run: true\n        shell: bash",
            ),
        ),
        (9, matrix.replace("      fail-fast: false\n", "")),
        (
            10,
            base.replace(
                "      - run: true",
                "      - run: true\n        continue-on-error: true",
            ),
        ),
    ];
    for (version, source) in cases {
        let legacy = graph(&source);
        assert!(!legacy.has_output_values());
        assert!(
            legacy
                .canonical_bytes()
                .starts_with(&format!("fgit-workflow/v{version}\n"))
        );
        let named = graph(&source.replace(
            "      - run: true",
            "      - run: true\n        id: observed",
        ));
        assert!(named.has_output_values());
        assert!(named.canonical_bytes().starts_with("fgit-workflow/v11\n"));
        let restored = named
            .canonical_bytes()
            .lines()
            .skip(1)
            .filter(|line| !line.starts_with("step-id\t"))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(
            restored,
            legacy
                .canonical_bytes()
                .lines()
                .skip(1)
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
}

#[test]
fn registry_and_public_reference_parsers_share_the_closed_profile() {
    for key in ["step.id", "job.outputs", "job.env", "step.env"] {
        assert_eq!(
            registry::lookup(key).unwrap().status,
            ConstructStatus::Normalized
        );
    }
    let step = StepOutputReference::parse("${{ steps.build-step.outputs.version-name }}").unwrap();
    assert_eq!(step.step_id(), "build-step");
    assert_eq!(step.output_name(), "version-name");
    let needed =
        NeedsOutputReference::parse("${{ needs.build-job.outputs.version-name }}").unwrap();
    assert_eq!(needed.job_id(), "build-job");
    assert_eq!(needed.output_name(), "version-name");
    for input in [
        "literal",
        "${{ steps.build.outputs.value }}",
        "${{ needs.build.outputs.value + 1 }}",
    ] {
        assert!(NeedsOutputReference::parse(input).is_err());
    }
}
