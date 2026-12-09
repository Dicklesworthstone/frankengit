#![forbid(unsafe_code)]

use fgit_schema::workflow::conditions::{MAX_CONDITION_BYTES, MAX_CONDITION_VALUE_BYTES};
use fgit_schema::workflow::{
    Comparison, Condition, ConditionReference, Limits, NeedsOutputReference, StatusGate,
    StepOutputReference, WorkflowGraph, WorkflowRefusal, compile,
};

fn source(job_if: &str, step_if: &str) -> String {
    format!(
        "name: predicates\non: push\njobs:\n  build:\n    runs-on: fgit-trusted-local\n    outputs:\n      flag: '${{{{ steps.emit.outputs.flag }}}}'\n    steps:\n      - id: emit\n        run: produce\n  diagnose:\n    runs-on: fgit-trusted-local\n    needs: build\n    if: {job_if}\n    steps:\n      - id: before\n        run: inspect\n      - id: collect\n        if: {step_if}\n        run: collect\n      - id: later\n        run: after\n"
    )
}

fn graph(source: &str) -> WorkflowGraph {
    compile(source, &Limits::default()).unwrap()
}

fn refuse(source: &str) -> WorkflowRefusal {
    let error = compile(source, &Limits::default()).unwrap_err();
    assert!(!error.span().is_empty());
    assert!(!error.to_string().contains("PRIVATE_VALUE"));
    error
}

#[test]
fn every_reference_lowers_to_an_exact_typed_predicate() {
    for (expression, expected, value) in [
        (
            "needs.build.result == 'success'",
            ConditionReference::NeedsResult {
                job: "build".into(),
            },
            "success",
        ),
        (
            "needs.build.outputs.flag == 'yes'",
            ConditionReference::NeedsOutput(
                NeedsOutputReference::parse("${{ needs.build.outputs.flag }}").unwrap(),
            ),
            "yes",
        ),
        (
            "steps.before.outcome == 'failure'",
            ConditionReference::StepOutcome {
                step: "before".into(),
            },
            "failure",
        ),
        (
            "steps.before.conclusion == 'success'",
            ConditionReference::StepConclusion {
                step: "before".into(),
            },
            "success",
        ),
        (
            "steps.before.outputs.flag == ''",
            ConditionReference::StepOutput(
                StepOutputReference::parse("${{ steps.before.outputs.flag }}").unwrap(),
            ),
            "",
        ),
    ] {
        let graph = graph(&source("success()", expression));
        let job = graph.jobs.iter().find(|job| job.id == "diagnose").unwrap();
        let condition = &job.steps[1].condition;
        let predicate = condition.predicate().unwrap();
        assert_eq!(condition.status_gate(), StatusGate::Success);
        assert_eq!(predicate.gate, StatusGate::Success);
        assert_eq!(predicate.comparison, Comparison::Eq);
        assert_eq!(predicate.reference, expected);
        assert_eq!(predicate.value, value);
        assert!(graph.has_conditional_predicates());
        assert!(graph.canonical_bytes().starts_with("fgit-workflow/v13\n"));
    }
}

#[test]
fn canonical_identity_binds_gate_reference_operator_and_literal() {
    let base = source("needs.build.outputs.flag == 'yes'", "success()");
    let canonical = graph(&base).canonical_bytes();
    assert!(
        canonical.contains("job-if\tdiagnose\tsuccess() && needs.build.outputs.flag == 'yes'\n")
    );
    for condition in [
        "success() && needs.build.outputs.flag == 'yes'",
        "${{ needs.build.outputs.flag == 'yes' }}",
        "${{  success()  &&  needs.build.outputs.flag=='yes'  }}",
    ] {
        assert_eq!(
            graph(&source(condition, "success()")).canonical_bytes(),
            canonical
        );
    }
    for condition in [
        "always() && needs.build.outputs.flag == 'yes'",
        "failure() && needs.build.outputs.flag == 'yes'",
        "needs.build.outputs.flag != 'yes'",
        "needs.build.outputs.flag == 'Yes'",
        "needs.build.outputs.flag == 'yes '",
        "needs.build.outputs.flag == '1'",
        "needs.build.outputs.flag == '01'",
        "needs.build.result == 'success'",
    ] {
        assert_ne!(
            graph(&source(condition, "success()")).canonical_bytes(),
            canonical
        );
    }
    let other = base
        .replace("      flag:", "      alternate:")
        .replace("needs.build.outputs.flag", "needs.build.outputs.alternate");
    assert_ne!(graph(&other).canonical_bytes(), canonical);
    for _ in 0..3 {
        assert_eq!(graph(&base).canonical_bytes(), canonical);
    }
    let legacy = graph(&source("success()", "success()"));
    assert!(!legacy.has_conditional_predicates());
    assert!(legacy.canonical_bytes().starts_with("fgit-workflow/v11\n"));
}

#[test]
fn literal_data_is_not_reparsed_or_able_to_forge_canonical_records() {
    let expression =
        "steps.before.outputs.flag == '雪; $(PRIVATE_VALUE); ${{ unknown.code }}; it''s literal'";
    let plan = graph(&source("success()", expression));
    let predicate = plan.jobs[1].steps[1].condition.predicate().unwrap();
    assert_eq!(
        predicate.value,
        "雪; $(PRIVATE_VALUE); ${{ unknown.code }}; it's literal"
    );
    assert_eq!(plan.jobs[1].steps[1].run, "collect");
    assert!(plan.canonical_bytes().contains("it''s literal"));

    let expression = "\"steps.before.outputs.flag == 'first\\njob\\tforged\\\\tail'\"";
    let plan = graph(&source("success()", expression));
    assert_eq!(
        plan.jobs[1].steps[1].condition.predicate().unwrap().value,
        "first\njob\tforged\\tail"
    );
    let canonical = plan.canonical_bytes();
    assert_eq!(
        canonical
            .lines()
            .filter(|line| line.starts_with("job\t"))
            .count(),
        2
    );
    assert!(canonical.contains("'first\\njob\\tforged\\\\tail'\n"));
}

#[test]
fn unsupported_operators_and_expression_syntax_refuse_at_if_span() {
    for expression in [
        "always() || needs.build.result == 'failure'",
        "always() && needs.build.result == 'failure' && true",
        "needs.build.result == 'failure' || true",
        "always() && !needs.build.result == 'success'",
        "needs.build.result === 'success'",
        "needs.build.result > 'success'",
        "contains(needs.build.result, 'success')",
        "needs['build'].result == 'success'",
        "needs.build.result.extra == 'success'",
        "needs.build.result == true",
        "needs.build.result == 1",
        "needs.build.result == 'Success'",
        "needs.build.result == ''",
        "needs.build.result == 'success' PRIVATE_VALUE",
        "${{ needs.build.result == 'success' }} PRIVATE_VALUE",
        "${{ needs.build.result == 'success'",
        "cancelled() && needs.build.result == 'cancelled'",
        "success() && always()",
    ] {
        let error = refuse(&source(expression, "success()"));
        assert!(matches!(error, WorkflowRefusal::Malformed { .. }));
        assert_eq!(error.span().line, 14, "{expression}");
    }
    for expression in [
        "needs.build.result == 'success'",
        "always() && needs.build.result != 'failure'",
        "failure() && needs.build.result == 'failure'",
        "${{ always() && needs.build.result == 'cancelled' }}",
    ] {
        assert!(graph(&source(expression, "success()")).has_conditional_predicates());
    }
}

#[test]
fn dependency_references_require_direct_sources_and_nonmatrix_exports() {
    for expression in [
        "needs.unknown.result == 'success'",
        "needs.unknown.outputs.flag == 'yes'",
        "needs.build.outputs.undeclared != ''",
        "steps.emit.outcome == 'success'",
        "steps.emit.outputs.flag == 'yes'",
    ] {
        refuse(&source(expression, "success()"));
    }
    let valid = source(
        "needs.build.outputs.flag == 'yes'",
        "needs.build.result != 'failure'",
    );
    assert!(graph(&valid).has_conditional_predicates());
    refuse(&valid.replace("    needs: build\n", ""));
    let transit = valid.replace(
        "  diagnose:\n",
        "  relay:\n    runs-on: fgit-trusted-local\n    needs: build\n    steps:\n      - run: relay\n  diagnose:\n",
    );
    refuse(&transit.replace(
        "  diagnose:\n    runs-on: fgit-trusted-local\n    needs: build",
        "  diagnose:\n    runs-on: fgit-trusted-local\n    needs: relay",
    ));

    let matrix = valid.replace(
        "  build:\n",
        "  build:\n    strategy:\n      matrix:\n        platform: [one, two]\n",
    );
    refuse(&matrix);
    assert!(
        graph(&matrix.replace(
            "needs.build.outputs.flag == 'yes'",
            "needs.build.result == 'success'",
        ))
        .canonical_bytes()
        .starts_with("fgit-workflow/v16\n")
    );
    refuse(
        &matrix
            .replace("    needs: build\n", "    needs: build__matrix_000\n")
            .replace("needs.build.", "needs.build__matrix_000."),
    );
    assert!(
        graph(
            &matrix
                .replace("needs.build.outputs.flag == 'yes'", "success()")
                .replace("needs.build.result != 'failure'", "success()")
        )
        .has_matrix_fail_fast()
    );

    // A literal source job with this spelling is distinct from an expanded identity.
    let literal_name = valid.replace("build", "build__matrix_000");
    assert!(graph(&literal_name).has_conditional_predicates());
}

#[test]
fn local_references_require_earlier_unique_ids_and_survive_matrix_expansion() {
    for reference in [
        "steps.unknown.outcome",
        "steps.collect.outcome",
        "steps.later.conclusion",
        "steps.emit.outcome",
    ] {
        refuse(&source("success()", &format!("{reference} == 'success'")));
    }
    for reference in ["steps.collect.outputs.flag", "steps.later.outputs.flag"] {
        refuse(&source("success()", &format!("{reference} != ''")));
    }
    let local = source("success()", "steps.before.conclusion == 'success'");
    assert!(graph(&local).has_conditional_predicates());
    refuse(&local.replace(
        "      - id: before\n        run: inspect",
        "      - name: before\n        run: inspect",
    ));
    refuse(&local.replace("      - id: later", "      - id: before"));
    let matrix = local.replace(
        "  diagnose:\n",
        "  diagnose:\n    strategy:\n      matrix:\n        platform: [one, two]\n",
    );
    let plan = graph(&matrix);
    assert_eq!(plan.jobs.len(), 3);
    for job in plan.jobs.iter().filter(|job| job.matrix.is_some()) {
        assert_eq!(
            job.steps[1].condition.predicate().unwrap().reference,
            ConditionReference::StepConclusion {
                step: "before".into()
            }
        );
    }
}

#[test]
fn expression_and_decoded_literal_bounds_are_independent_of_yaml_limits() {
    let limits = Limits {
        max_scalar_bytes: MAX_CONDITION_BYTES * 2,
        ..Limits::default()
    };
    for length in [0, MAX_CONDITION_VALUE_BYTES] {
        let literal = "a".repeat(length);
        let input = source(
            "success()",
            &format!("steps.before.outputs.flag == '{literal}'"),
        );
        let plan = compile(&input, &limits).unwrap();
        assert_eq!(
            plan.jobs[1].steps[1]
                .condition
                .predicate()
                .unwrap()
                .value
                .len(),
            length
        );
    }
    let overflow = "a".repeat(MAX_CONDITION_VALUE_BYTES + 1);
    assert!(matches!(
        compile(
            &source(
                "success()",
                &format!("steps.before.outputs.flag == '{overflow}'")
            ),
            &limits
        ),
        Err(WorkflowRefusal::Malformed { .. })
    ));
    let oversized = "a".repeat(MAX_CONDITION_BYTES);
    assert!(matches!(
        compile(
            &source(
                "success()",
                &format!("steps.before.outputs.flag == '{oversized}'")
            ),
            &limits
        ),
        Err(WorkflowRefusal::LimitExceeded {
            limit: "workflow condition bytes",
            ..
        })
    ));
    let unicode = "雪".repeat(MAX_CONDITION_VALUE_BYTES / 3);
    assert!(
        compile(
            &source(
                "success()",
                &format!("steps.before.outputs.flag == '{unicode}'")
            ),
            &limits
        )
        .is_ok()
    );
    assert!(
        compile(
            &source(
                "success()",
                &format!("steps.before.outputs.flag == '{unicode}雪'")
            ),
            &limits
        )
        .is_err()
    );
    let named = source("success()", "steps.before.outputs.flag == 'yes'");
    assert!(graph(&named.replace("before", &"a".repeat(64))).has_conditional_predicates());
    refuse(&named.replace("before", &"a".repeat(65)));
    let dependency = source("needs.build.result == 'success'", "success()");
    assert!(graph(&dependency.replace("build", &"a".repeat(128))).has_conditional_predicates());
    refuse(&dependency.replace("build", &"a".repeat(129)));
}

#[test]
fn plain_status_and_output_reference_apis_remain_distinct() {
    assert_eq!(Condition::Success.predicate(), None);
    assert_eq!(Condition::Failure.status_gate(), StatusGate::Failure);
    assert_eq!(Condition::Always.token(), "always()");
    assert!(NeedsOutputReference::parse("${{ needs.build.result }}").is_err());
    assert!(StepOutputReference::parse("${{ steps.before.outcome }}").is_err());
}

#[test]
fn compound_conditions_bind_order_operators_and_every_reference() {
    let a = "needs.build.result == 'success'";
    let b = "needs.build.outputs.flag == 'one && two || ) it''s'";
    let c = "needs.build.outputs.flag != ''";
    let compile_condition = |condition: &str| graph(&source(condition, "success()"));
    let plan = compile_condition(&format!("{a} || {b} && {c}"));
    assert!(plan.canonical_bytes().starts_with("fgit-workflow/v14\n"));
    assert_eq!(
        plan.canonical_bytes(),
        compile_condition(&format!("success() && ({a} || {b} && {c})")).canonical_bytes()
    );
    assert_ne!(
        plan.canonical_bytes(),
        compile_condition(&format!("{b} && {c} || {a}")).canonical_bytes()
    );
    assert_ne!(
        plan.canonical_bytes(),
        compile_condition(&format!("{a} && {b} && {c}")).canonical_bytes()
    );
    for rejected in [
        format!("success() && {a} || {b}"),
        format!("{a} || needs.unknown.result == 'success'"),
        format!("{a} && needs.build.outputs.undeclared == ''"),
        format!("{a} ||"),
        format!("({a}) && {b}"),
        format!("{a} && ({b} || {c})"),
        std::iter::repeat_n(a, 17).collect::<Vec<_>>().join(" && "),
    ] {
        refuse(&source(&rejected, "success()"));
    }
    let maximum = std::iter::repeat_n(a, 16).collect::<Vec<_>>().join(" || ");
    assert!(compile_condition(&maximum).has_conditional_predicates());
    refuse(&source(
        "success()",
        "steps.before.outcome == 'success' || steps.later.outcome == 'success'",
    ));
}

#[test]
fn compound_selection_resolves_only_needed_terms_in_source_order() {
    let plan = graph(&source(
        "always() && (needs.build.outputs.flag == 'a' && needs.build.outputs.flag == 'b' || needs.build.outputs.flag == 'c' && needs.build.outputs.flag == 'd')",
        "success()",
    ));
    let condition = &plan.jobs[1].condition;
    for (values, result, visited) in [
        ([Some(false), None, Some(true), Some(true)], Ok(true), "acd"),
        ([Some(true), Some(true), None, None], Ok(true), "ab"),
        ([Some(true), None, Some(true), Some(true)], Err(()), "ab"),
        ([Some(false), None, Some(false), None], Ok(false), "ac"),
    ] {
        let mut seen = String::new();
        let selected = condition.evaluate_predicates(|term| {
            seen.push_str(&term.value);
            let index = usize::from(term.value.as_bytes()[0] - b'a');
            values[index].ok_or(())
        });
        assert_eq!((selected, seen.as_str()), (result, visited));
    }
}

#[test]
fn matrix_step_conditions_bind_the_selected_values_and_all_predicate_terms() {
    let matrix = "name: targeted tests\non: push\njobs:\n  build:\n    runs-on: fgit-trusted-local\n    strategy:\n      matrix:\n        include:\n          - target: desktop\n            mode: debug\n          - target: server\n            mode: release\n    steps:\n      - if: matrix.mode == 'release' && matrix.target != 'Desktop'\n        run: release\n";
    let compiled = graph(matrix);
    assert!(
        compiled
            .canonical_bytes()
            .starts_with("fgit-workflow/v15\n")
    );
    assert_eq!(compiled.jobs.len(), 2);
    for job in &compiled.jobs {
        let terms = job.steps[0].condition.predicates().collect::<Vec<_>>();
        assert!(
            matches!(&terms[0].reference, ConditionReference::MatrixValue { name } if name == "mode")
        );
        assert_eq!(terms[1].reference.token(), "matrix.target");
    }
    assert_eq!(
        compiled.canonical_bytes(),
        graph(&matrix.replace(
            "if: matrix.mode == 'release' && matrix.target != 'Desktop'",
            "if: ${{ success() && (matrix.mode == 'release' && matrix.target != 'Desktop') }}"
        ))
        .canonical_bytes()
    );
    for change in [
        matrix.replace("mode: release", "mode: Release"),
        matrix.replace("matrix.mode ==", "matrix.target =="),
        matrix.replace("!= 'Desktop'", "== 'Desktop'"),
    ] {
        assert_ne!(compiled.canonical_bytes(), graph(&change).canonical_bytes());
    }
    for invalid in [
        matrix.replace("            mode: release\n", ""),
        matrix.replace("&& matrix.target", "|| matrix.missing"),
        matrix.replace(
            "    strategy:",
            "    if: matrix.mode == 'release'\n    strategy:",
        ),
        matrix.replace("matrix.mode", "matrix.mode.extra"),
        matrix.replace("matrix.mode", "matrix.9arg"),
        source("success()", "matrix.mode == 'release'"),
    ] {
        assert!(compile(&invalid, &Limits::default()).is_err(), "{invalid}");
    }
}
