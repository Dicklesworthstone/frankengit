//! Matrix result references bind complete source groups, never a selected row.
use fgit_schema::workflow::{ConditionReference, Limits, WorkflowGraph, compile};

fn source(job_if: &str, step_if: &str) -> String {
    format!(
        "name: matrix results\non: push\njobs:\n  build:\n    runs-on: fgit-trusted-local\n    strategy:\n      matrix:\n        target: [one, two]\n    steps:\n      - run: build\n  report:\n    runs-on: fgit-trusted-local\n    needs: build\n    if: {job_if}\n    steps:\n      - if: {step_if}\n        run: report\n"
    )
}

fn graph(source: &str) -> WorkflowGraph {
    compile(source, &Limits::default()).unwrap()
}

fn refuse(source: &str) {
    let error = compile(source, &Limits::default()).unwrap_err();
    assert!(!error.span().is_empty(), "{error}");
}

#[test]
fn job_and_step_result_references_bind_every_variant_and_exact_v16_bytes() {
    let graph = graph(&source(
        "always() && needs.build.result != 'cancelled'",
        "needs.build.result == 'success'",
    ));
    let report = &graph.jobs[2];
    assert_eq!(report.needs, ["build__matrix_000", "build__matrix_001"]);
    for condition in [&report.condition, &report.steps[0].condition] {
        assert_eq!(
            condition.predicate().unwrap().reference,
            ConditionReference::NeedsResult {
                job: "build".into()
            }
        );
    }
    assert_eq!(
        graph.canonical_bytes(),
        concat!(
            "fgit-workflow/v16\nname\tmatrix results\ntrigger\tpush\n",
            "job\tbuild__matrix_000\tfgit-trusted-local\n",
            "matrix-origin\tbuild__matrix_000\tbuild\n",
            "matrix-fail-fast\tbuild__matrix_000\ttrue\n",
            "matrix-value\tbuild__matrix_000\ttarget\tone\n",
            "step\tbuild__matrix_000\t0\t\tbuild\n",
            "job\tbuild__matrix_001\tfgit-trusted-local\n",
            "matrix-origin\tbuild__matrix_001\tbuild\n",
            "matrix-fail-fast\tbuild__matrix_001\ttrue\n",
            "matrix-value\tbuild__matrix_001\ttarget\ttwo\n",
            "step\tbuild__matrix_001\t0\t\tbuild\n",
            "job\treport\tfgit-trusted-local\n",
            "job-if\treport\talways() && needs.build.result != 'cancelled'\n",
            "need\treport\tbuild__matrix_000\nneed\treport\tbuild__matrix_001\n",
            "step\treport\t0\t\treport\n",
            "step-if\treport\t0\tsuccess() && needs.build.result == 'success'\n"
        )
    );
}

#[test]
fn identity_commits_group_membership_policy_and_predicate_without_source_spelling() {
    let original = source("needs.build.result == 'success'", "success()");
    let canonical = graph(&original).canonical_bytes();
    assert_eq!(
        graph(&original.replace(
            "needs.build.result == 'success'",
            "${{ success() && needs.build.result=='success' }}",
        ))
        .canonical_bytes(),
        canonical
    );
    for changed in [
        original.replace("[one, two]", "[one]"),
        original.replace("[one, two]", "[one, three]"),
        original.replace("      matrix:", "      fail-fast: false\n      matrix:"),
        original.replace("== 'success'", "!= 'success'"),
        original
            .replace("needs.build.result", "needs.renamed.result")
            .replace("  build:", "  renamed:")
            .replace("needs: build", "needs: renamed"),
    ] {
        assert_ne!(graph(&changed).canonical_bytes(), canonical);
    }
}

#[test]
fn single_row_include_rows_and_matrix_consumers_use_whole_groups() {
    let original = source(
        "needs.build.result == 'success'",
        "needs.build.result != 'failure'",
    );
    for (source, count) in [
        (original.replace("[one, two]", "[one]"), 1),
        (original.clone(), 2),
        (
            original.replace(
                "target: [one, two]",
                "target: [one, two]\n        include:\n          - target: three",
            ),
            3,
        ),
    ] {
        let graph = graph(&source);
        assert_eq!(graph.jobs.last().unwrap().needs.len(), count);
        assert!(graph.canonical_bytes().starts_with("fgit-workflow/v16\n"));
    }
    let graph = graph(&original.replace(
        "  report:\n",
        "  report:\n    strategy:\n      matrix:\n        format: [plain, json]\n",
    ));
    assert_eq!(graph.jobs.len(), 4);
    for job in graph
        .jobs
        .iter()
        .filter(|job| job.id.starts_with("report__"))
    {
        assert_eq!(job.needs, ["build__matrix_000", "build__matrix_001"]);
        assert_eq!(job.condition.predicates().count(), 1);
        assert_eq!(job.steps[0].condition.predicates().count(), 1);
    }
}

#[test]
fn unknown_unrelated_transitive_and_generated_row_references_refuse() {
    let original = source("needs.build.result == 'success'", "success()");
    for reference in [
        "unknown",
        "report",
        "build__matrix_000",
        "build__matrix_001",
    ] {
        refuse(&original.replace("needs.build.result", &format!("needs.{reference}.result")));
    }
    refuse(&original.replace("    needs: build\n", ""));
    refuse(&original.replace("needs: build", "needs: build__matrix_000"));
    let transitive = original.replace(
        "  report:\n",
        "  relay:\n    runs-on: fgit-trusted-local\n    needs: build\n    steps:\n      - run: relay\n  report:\n",
    );
    refuse(&transitive.replace(
        "  report:\n    runs-on: fgit-trusted-local\n    needs: build",
        "  report:\n    runs-on: fgit-trusted-local\n    needs: relay",
    ));
    // Source validation checks every term, including an apparently unreachable branch.
    refuse(&original.replace(
        "needs.build.result == 'success'",
        "needs.build.result == 'success' || needs.build__matrix_000.result == 'success'",
    ));
}

#[test]
fn matrix_output_selection_remains_ambiguous_even_when_every_variant_declares_it() {
    let original = source("needs.build.result == 'success'", "success()")
        .replace(
            "    strategy:",
            "    outputs:\n      flag: ${{ steps.emit.outputs.flag }}\n    strategy:",
        )
        .replace("      - run: build", "      - id: emit\n        run: build");
    graph(&original);
    refuse(&original.replace(
        "needs.build.result == 'success'",
        "needs.build.outputs.flag == 'ready'",
    ));
    refuse(&original.replace(
        "      - if: success()",
        "      - if: needs.build.outputs.flag == 'ready'",
    ));
}

#[test]
fn existing_profiles_and_literal_generated_looking_names_keep_their_versions() {
    let legacy = source("success()", "success()");
    assert!(
        graph(&legacy)
            .canonical_bytes()
            .starts_with("fgit-workflow/v9\n")
    );
    let matrix_value = legacy.replace(
        "      - run: build",
        "      - if: matrix.target == 'one'\n        run: build",
    );
    assert!(
        graph(&matrix_value)
            .canonical_bytes()
            .starts_with("fgit-workflow/v15\n")
    );
    let ordinary = source("needs.build.result == 'success'", "success()").replace(
        "    strategy:\n      matrix:\n        target: [one, two]\n",
        "",
    );
    assert!(
        graph(&ordinary)
            .canonical_bytes()
            .starts_with("fgit-workflow/v13\n")
    );
    assert!(
        graph(&ordinary.replace("build", "build__matrix_000"))
            .canonical_bytes()
            .starts_with("fgit-workflow/v13\n")
    );
    let consumer_matrix = ordinary.replace(
        "  report:\n",
        "  report:\n    strategy:\n      matrix:\n        target: [one, two]\n",
    );
    assert!(
        graph(&consumer_matrix)
            .canonical_bytes()
            .starts_with("fgit-workflow/v13\n")
    );
}

#[test]
fn whole_group_reference_keeps_existing_expansion_bounds() {
    let original = source("needs.build.result == 'success'", "success()");
    let rows = (0..64)
        .map(|n| format!("target{n}"))
        .collect::<Vec<_>>()
        .join(", ");
    let axes = format!("target: [{rows}]\n        mode: [one, two]");
    let expanded = original.replace("target: [one, two]", &axes);
    let selected = expanded.replace(
        "        mode: [one, two]",
        "        mode: [one, two]\n        exclude:\n          - target: target63\n            mode: two",
    );
    let graph = graph(&selected);
    assert_eq!(graph.jobs.len(), 128);
    assert_eq!(graph.jobs.last().unwrap().needs.len(), 127);
    refuse(&expanded);
}
