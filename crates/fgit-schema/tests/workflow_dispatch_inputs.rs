#![forbid(unsafe_code)]

use fgit_schema::workflow::{
    DispatchInputReference, DispatchInputRefusal, DispatchInputValue, Limits, WorkflowGraph,
    WorkflowRefusal, compile,
};

fn source(declarations: &str, context: &str) -> String {
    format!(
        "name: manual\non:\n  workflow_dispatch:\n    inputs:\n{declarations}jobs:\n  build:\n    runs-on: fgit-trusted-local\n    steps:\n      - run: printf '%s' \"$VALUE\"\n{context}"
    )
}

fn graph(declarations: &str, context: &str) -> WorkflowGraph {
    compile(&source(declarations, context), &Limits::default()).unwrap()
}

fn pairs(values: &[(&str, &str)]) -> Vec<(String, String)> {
    values
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect()
}

fn reason(result: Result<WorkflowGraph, WorkflowRefusal>, expected: DispatchInputRefusal) {
    let error = result.unwrap_err();
    assert!(
        matches!(error, WorkflowRefusal::DispatchInput { reason, .. } if reason == expected),
        "{error:?}"
    );
    assert_eq!(error.kind(), "dispatch_input");
    assert!(!error.span().is_empty());
}

#[test]
fn definition_compiles_unbound_then_resolves_all_typed_values_once() {
    let original = graph(
        "      message: {type: string, required: true}\n      enabled: {type: boolean}\n      color: {type: choice, options: [red, blue], default: blue}\n",
        "        env:\n          VALUE: '${{ inputs.message }}'\n          ENABLED: '${{ inputs.enabled }}'\n          COLOR: '${{ inputs.color }}'\n",
    );
    assert!(original.has_dispatch_inputs());
    assert!(original.has_unbound_dispatch_inputs());
    assert_eq!(original.resolved_dispatch_inputs(), None);
    assert!(original.jobs[0].steps[0].context.environment().is_empty());
    assert_eq!(
        original.jobs[0].steps[0]
            .context
            .dispatch_environment()
            .len(),
        3
    );
    reason(
        original.bind_dispatch_inputs(&[]),
        DispatchInputRefusal::MissingRequired,
    );

    let bound = original
        .bind_dispatch_inputs(&pairs(&[("message", "héllo"), ("enabled", "true")]))
        .unwrap();
    assert!(original.has_unbound_dispatch_inputs());
    assert!(bound.has_dispatch_inputs());
    assert!(!bound.has_unbound_dispatch_inputs());
    let values = bound.resolved_dispatch_inputs().unwrap();
    assert_eq!(
        values["message"],
        DispatchInputValue::String("héllo".into())
    );
    assert_eq!(values["enabled"], DispatchInputValue::Boolean(true));
    assert_eq!(values["color"], DispatchInputValue::Choice("blue".into()));
    assert_eq!(values["color"].kind(), "choice");
    let context = &bound.jobs[0].steps[0].context;
    assert_eq!(context.environment()["VALUE"], "héllo");
    assert_eq!(context.environment()["ENABLED"], "true");
    assert_eq!(context.environment()["COLOR"], "blue");
    assert!(context.dispatch_environment().is_empty());
    reason(
        bound.bind_dispatch_inputs(&[]),
        DispatchInputRefusal::AlreadyBound,
    );
    reason(
        bound.bind_dispatch_inputs(&pairs(&[("message", "héllo")])),
        DispatchInputRefusal::AlreadyBound,
    );
}

#[test]
fn required_is_presence_and_defaults_are_explicit_typed_values() {
    let required = graph("      value: {type: boolean, required: true}\n", "");
    reason(
        required.bind_dispatch_inputs(&[]),
        DispatchInputRefusal::MissingRequired,
    );
    let false_value = required
        .bind_dispatch_inputs(&pairs(&[("value", "false")]))
        .unwrap();
    assert_eq!(
        false_value.resolved_dispatch_inputs().unwrap()["value"],
        DispatchInputValue::Boolean(false)
    );
    let empty = graph("      value: {type: string, required: true}\n", "")
        .bind_dispatch_inputs(&pairs(&[("value", "")]))
        .unwrap();
    assert_eq!(
        empty.resolved_dispatch_inputs().unwrap()["value"].as_str(),
        ""
    );

    let defaults = graph(
        "      text: {type: string}\n      flag: {type: boolean}\n      required_flag: {type: boolean, required: true, default: false}\n      selected: {type: choice, required: true, options: [one, two], default: one}\n",
        "",
    ).bind_dispatch_inputs(&[]).unwrap();
    let values = defaults.resolved_dispatch_inputs().unwrap();
    assert_eq!(values["text"].as_str(), "");
    assert_eq!(values["flag"].as_str(), "false");
    assert_eq!(values["required_flag"].as_str(), "false");
    assert_eq!(values["selected"].as_str(), "one");
}

#[test]
fn canonical_v17_binds_unused_values_types_schema_and_resolution_state() {
    let definition = graph(
        "      unused: {type: string, default: base}\n      flag: {type: boolean, default: false}\n",
        "",
    );
    let unbound = definition.canonical_bytes();
    assert!(unbound.starts_with("fgit-workflow/v17\n"));
    assert!(unbound.contains("dispatch-input-state\tunbound\n"));
    let default = definition
        .bind_dispatch_inputs(&[])
        .unwrap()
        .canonical_bytes();
    assert_ne!(unbound, default);
    assert!(default.contains("dispatch-input-state\tresolved\n"));
    assert!(default.contains("dispatch-input-value\tunused\tstring\tbase\n"));
    assert_eq!(
        default,
        definition
            .bind_dispatch_inputs(&pairs(&[("unused", "base"), ("flag", "false")]))
            .unwrap()
            .canonical_bytes()
    );
    assert_eq!(
        default,
        definition
            .bind_dispatch_inputs(&pairs(&[("flag", "false"), ("unused", "base")]))
            .unwrap()
            .canonical_bytes()
    );
    assert_ne!(
        default,
        definition
            .bind_dispatch_inputs(&pairs(&[("unused", "changed")]))
            .unwrap()
            .canonical_bytes()
    );
    let reordered = graph(
        "      flag: {type: boolean, default: false}\n      unused: {type: string, default: base}\n",
        "",
    );
    assert_eq!(unbound, reordered.canonical_bytes());
    for declaration in [
        "      unused: {type: string, default: base, description: visible}\n      flag: {type: boolean, default: false}\n",
        "      unused: {type: string, default: base, required: true}\n      flag: {type: boolean, default: false}\n",
        "      unused: {type: choice, options: [base, other], default: base}\n      flag: {type: boolean, default: false}\n",
    ] {
        assert_ne!(
            default,
            graph(declaration, "")
                .bind_dispatch_inputs(&[])
                .unwrap()
                .canonical_bytes()
        );
    }
}

#[test]
fn workflows_without_inputs_keep_legacy_bytes_including_explicit_empty_schema() {
    let legacy = "name: manual\non: workflow_dispatch\njobs:\n  build:\n    runs-on: fgit-trusted-local\n    steps:\n      - run: true\n";
    let graph = compile(legacy, &Limits::default()).unwrap();
    assert!(!graph.has_dispatch_inputs());
    assert!(!graph.has_unbound_dispatch_inputs());
    assert!(graph.canonical_bytes().starts_with("fgit-workflow/v1\n"));
    assert_eq!(
        graph.canonical_bytes(),
        graph.bind_dispatch_inputs(&[]).unwrap().canonical_bytes()
    );
    let empty = legacy.replace(
        "on: workflow_dispatch",
        "on: {workflow_dispatch: {inputs: {}}}",
    );
    assert_eq!(
        graph.canonical_bytes(),
        compile(&empty, &Limits::default())
            .unwrap()
            .bind_dispatch_inputs(&[])
            .unwrap()
            .canonical_bytes()
    );
    reason(
        graph.bind_dispatch_inputs(&pairs(&[("extra", "secret-value")])),
        DispatchInputRefusal::Unknown,
    );
}

#[test]
fn supplied_duplicates_unknown_names_and_invalid_typed_values_refuse_without_echoing_values() {
    let graph = graph(
        "      flag: {type: boolean}\n      pick: {type: choice, required: true, options: [one, two]}\n",
        "",
    );
    for (values, expected) in [
        (
            vec![("flag", "true"), ("flag", "true")],
            DispatchInputRefusal::Duplicate,
        ),
        (
            vec![("unknown", "secret-value")],
            DispatchInputRefusal::Unknown,
        ),
        (
            vec![("9bad", "secret-value")],
            DispatchInputRefusal::Identifier,
        ),
        (
            vec![("flag", "TRUE"), ("pick", "one")],
            DispatchInputRefusal::Boolean,
        ),
        (
            vec![("flag", "1"), ("pick", "one")],
            DispatchInputRefusal::Boolean,
        ),
        (
            vec![("flag", ""), ("pick", "one")],
            DispatchInputRefusal::Boolean,
        ),
        (vec![("pick", "secret-value")], DispatchInputRefusal::Choice),
        (vec![("pick", "ONE")], DispatchInputRefusal::Choice),
    ] {
        let result = graph.bind_dispatch_inputs(&pairs(&values));
        assert!(
            !result
                .as_ref()
                .unwrap_err()
                .to_string()
                .contains("secret-value")
        );
        reason(result, expected);
    }
    assert!(
        graph
            .bind_dispatch_inputs(&pairs(&[("flag", "false"), ("pick", "one")]))
            .is_ok()
    );
}

#[test]
fn invalid_declarations_and_named_unsupported_types_refuse_at_source_spans() {
    for declaration in [
        "      value: text\n",
        "      value: {}\n",
        "      value: {type: unknown}\n",
        "      value: {type: [string]}\n",
        "      value: {type: string, required: yes}\n",
        "      value: {type: string, options: [one]}\n",
        "      value: {type: string, unknown: secret-value}\n",
        "      value: {type: boolean, default: secret-value}\n",
        "      value: {type: choice, options: [one, one], default: one}\n",
        "      value: {type: choice, options: [], required: true}\n",
        "      value: {type: choice, options: [''], required: true}\n",
        "      value: {type: choice, options: [one, two]}\n",
        "      value: {type: choice, options: [one, two], default: secret-value}\n",
        "      value: {type: choice, options: one, required: true}\n",
        "      value: {type: string, description: {nested: no}}\n",
        "      9bad: {type: string}\n",
        "      value: {type: string}\n      value: {type: string}\n",
    ] {
        let error = compile(&source(declaration, ""), &Limits::default()).unwrap_err();
        assert!(!error.span().is_empty(), "{declaration}: {error:?}");
        assert!(!error.to_string().contains("secret-value"), "{error:?}");
    }
    for (kind, construct) in [
        ("number", "trigger.inputs.number"),
        ("environment", "trigger.inputs.environment"),
    ] {
        let error = compile(
            &source(&format!("      value: {{type: {kind}}}\n"), ""),
            &Limits::default(),
        )
        .unwrap_err();
        assert!(
            matches!(error, WorkflowRefusal::ConstructUnsupported { construct: key, .. } if key == construct)
        );
    }
    let other_event =
        source("      value: {type: string}\n", "").replace("workflow_dispatch:", "push:");
    assert!(compile(&other_event, &Limits::default()).is_err());
}

#[test]
fn references_require_one_whole_declared_name_and_reserved_environments_stay_closed() {
    assert_eq!(
        DispatchInputReference::parse(" ${{ inputs.message-name }} ")
            .unwrap()
            .name(),
        "message-name"
    );
    for reference in [
        "inputs.name",
        "${{ inputs. }}",
        "${{ inputs.name.more }}",
        "prefix ${{ inputs.name }}",
        "${{ inputs.name }} suffix",
        "${{ secrets.name }}",
    ] {
        assert_eq!(
            DispatchInputReference::parse(reference),
            Err(DispatchInputRefusal::Reference)
        );
        assert!(
            compile(
                &source(
                    "      name: {type: string}\n",
                    &format!("        env:\n          VALUE: '{reference}'\n")
                ),
                &Limits::default()
            )
            .is_err()
                || !reference.contains("${{")
        );
    }
    reason(
        compile(
            &source(
                "      name: {type: string}\n",
                "        env:\n          VALUE: '${{ inputs.absent }}'\n",
            ),
            &Limits::default(),
        ),
        DispatchInputRefusal::Unknown,
    );
    for reserved in [
        "FGIT_RUN_ID",
        "GITHUB_TOKEN",
        "LD_PRELOAD",
        "BASH_ENV",
        "ENV",
        "RUNNER_NAME",
    ] {
        assert!(
            compile(
                &source(
                    "      name: {type: string}\n",
                    &format!("        env:\n          {reserved}: '${{{{ inputs.name }}}}'\n")
                ),
                &Limits::default()
            )
            .is_err()
        );
    }
}

#[test]
fn workflow_job_step_inheritance_validates_hidden_references_and_resolves_literal_data_once() {
    let source = "name: inheritance\non: {workflow_dispatch: {inputs: {a: {type: string}, b: {type: string}, c: {type: string}}}}\nenv:\n  GLOBAL: '${{ inputs.a }}'\n  OVERRIDE: '${{ inputs.a }}'\njobs:\n  build:\n    runs-on: fgit-trusted-local\n    env:\n      JOB: '${{ inputs.b }}'\n      OVERRIDE: '${{ inputs.b }}'\n    steps:\n      - run: printf '%s' \"$GLOBAL\"\n        env:\n          OVERRIDE: '${{ inputs.c }}'\n";
    let graph = compile(source, &Limits::default()).unwrap();
    let text = "${{ inputs.c }}; $(touch /not-executed)\nrecord\tdata\\tail";
    let bound = graph
        .bind_dispatch_inputs(&pairs(&[("a", text), ("b", "job"), ("c", "step")]))
        .unwrap();
    let environment = bound.jobs[0].steps[0].context.environment();
    assert_eq!(environment["GLOBAL"], text);
    assert_eq!(environment["JOB"], "job");
    assert_eq!(environment["OVERRIDE"], "step");
    assert_eq!(bound.jobs[0].steps[0].run, "printf '%s' \"$GLOBAL\"");
    assert!(bound.canonical_bytes().contains("\\nrecord\\tdata\\\\tail"));
    let hidden = source.replace(
        "OVERRIDE: '${{ inputs.a }}'",
        "OVERRIDE: '${{ inputs.absent }}'",
    );
    reason(
        compile(&hidden, &Limits::default()),
        DispatchInputRefusal::Unknown,
    );
    let hidden_job = source.replace(
        "OVERRIDE: '${{ inputs.b }}'",
        "OVERRIDE: '${{ inputs.absent }}'",
    );
    reason(
        compile(&hidden_job, &Limits::default()),
        DispatchInputRefusal::Unknown,
    );
}

#[test]
fn default_expression_shaped_text_remains_literal_and_canonical_delimiters_cannot_forge_records() {
    let graph = graph(
        "      name: {type: string, default: '${{ secrets.UNAVAILABLE }}'}\n",
        "        env:\n          VALUE: '${{ inputs.name }}'\n",
    );
    let bound = graph.bind_dispatch_inputs(&[]).unwrap();
    assert_eq!(
        bound.jobs[0].steps[0].context.environment()["VALUE"],
        "${{ secrets.UNAVAILABLE }}"
    );
    let first = graph
        .bind_dispatch_inputs(&pairs(&[(
            "name",
            "x\ndispatch-input-value\tother\tstring\tforged",
        )]))
        .unwrap()
        .canonical_bytes();
    let second = graph
        .bind_dispatch_inputs(&pairs(&[(
            "name",
            "x\\ndispatch-input-value\\tother\\tstring\\tforged",
        )]))
        .unwrap()
        .canonical_bytes();
    assert_ne!(first, second);
    assert_eq!(
        first
            .lines()
            .filter(|line| line.starts_with("dispatch-input-value\t"))
            .count(),
        1
    );
}

#[test]
fn matrix_variants_preserve_manual_bindings_and_dependency_outputs_stay_typed() {
    let source = "name: mixed\non: {workflow_dispatch: {inputs: {message: {type: string, required: true}}}}\njobs:\n  producer:\n    runs-on: fgit-trusted-local\n    outputs: {result: '${{ steps.make.outputs.result }}'}\n    steps:\n      - id: make\n        run: true\n  consumer:\n    runs-on: fgit-trusted-local\n    needs: producer\n    strategy:\n      matrix: {os: [first, second]}\n    env:\n      MESSAGE: '${{ inputs.message }}'\n      RESULT: '${{ needs.producer.outputs.result }}'\n    steps:\n      - id: previous\n        run: true\n      - run: true\n        env:\n          OS: '${{ matrix.os }}'\n          PREVIOUS: '${{ steps.previous.outputs.value }}'\n";
    let graph = compile(source, &Limits::default()).unwrap();
    assert_eq!(graph.jobs.len(), 3);
    let bound = graph
        .bind_dispatch_inputs(&pairs(&[("message", "literal")]))
        .unwrap();
    for job in bound.jobs.iter().filter(|job| job.matrix.is_some()) {
        let context = &job.steps[1].context;
        assert_eq!(context.environment()["MESSAGE"], "literal");
        assert_eq!(
            context.environment()["OS"],
            job.matrix.as_ref().unwrap().values()["os"]
        );
        assert!(context.dispatch_environment().is_empty());
        assert_eq!(context.needs_environment().len(), 1);
        assert_eq!(context.step_environment().len(), 1);
        let resolved = context
            .resolve_outputs(|_| Some("dependency"))
            .unwrap()
            .resolve_step_outputs(|_| Some("previous"))
            .unwrap();
        assert_eq!(resolved.environment()["MESSAGE"], "literal");
        assert_eq!(resolved.environment()["RESULT"], "dependency");
        assert_eq!(resolved.environment()["PREVIOUS"], "previous");
    }
}

#[test]
fn input_conditions_directories_matrix_axes_and_partial_expressions_remain_refused() {
    let base = source("      value: {type: string}\n", "");
    for candidate in [
        base.replace(
            "      - run:",
            "      - if: inputs.value == 'yes'\n        run:",
        ),
        base.replace(
            "    runs-on:",
            "    if: inputs.value == 'yes'\n    runs-on:",
        ),
        format!("{base}        working-directory: '${{{{ inputs.value }}}}'\n"),
        format!("{base}        env:\n          VALUE: 'prefix-${{{{ inputs.value }}}}'\n"),
        base.replace(
            "    steps:",
            "    strategy:\n      matrix: {v: ['${{ inputs.value }}']}\n    steps:",
        ),
    ] {
        assert!(
            compile(&candidate, &Limits::default()).is_err(),
            "{candidate}"
        );
    }
}

#[test]
fn declaration_value_and_supplied_entry_limits_have_permitted_twins() {
    let declaration = (0..64)
        .map(|i| format!("      v{i}: {{type: string}}\n"))
        .collect::<String>();
    let graph = graph(&declaration, "");
    let supplied = (0..64)
        .map(|i| (format!("v{i}"), String::new()))
        .collect::<Vec<_>>();
    assert!(graph.bind_dispatch_inputs(&supplied).is_ok());
    let mut too_many = supplied;
    too_many.push(("extra".into(), String::new()));
    assert!(matches!(
        graph.bind_dispatch_inputs(&too_many),
        Err(WorkflowRefusal::LimitExceeded {
            limit: "supplied dispatch inputs",
            observed: 65,
            ..
        })
    ));
    assert!(matches!(
        compile(
            &source(&(declaration + "      extra: {type: string}\n"), ""),
            &Limits::default()
        ),
        Err(WorkflowRefusal::LimitExceeded {
            limit: "dispatch input declarations",
            observed: 65,
            ..
        })
    ));
    let graph = compile(
        &source("      value: {type: string}\n", ""),
        &Limits::default(),
    )
    .unwrap();
    assert!(
        graph
            .bind_dispatch_inputs(&[("value".into(), "é".repeat(4096))])
            .is_ok()
    );
    reason(
        graph.bind_dispatch_inputs(&[("value".into(), "é".repeat(4097))]),
        DispatchInputRefusal::Value,
    );
    reason(
        graph.bind_dispatch_inputs(&pairs(&[("value", "nul\0suffix")])),
        DispatchInputRefusal::Value,
    );
}

#[test]
fn aggregate_schema_and_resolved_values_are_bounded_before_cloning() {
    // Eight two-byte names plus 8190-byte strings exactly fill 64 KiB.
    let declarations = (0..8)
        .map(|i| format!("      v{i}: {{type: string}}\n"))
        .collect::<String>();
    let graph = graph(&declarations, "");
    let mut values = (0..8)
        .map(|i| (format!("v{i}"), "x".repeat(8190)))
        .collect::<Vec<_>>();
    assert!(graph.bind_dispatch_inputs(&values).is_ok());
    values[0].1.push('x');
    assert!(matches!(
        graph.bind_dispatch_inputs(&values),
        Err(WorkflowRefusal::LimitExceeded {
            limit: "dispatch input bytes",
            observed: 65537,
            ..
        })
    ));

    let defaults = (0..8)
        .map(|i| {
            format!(
                "      v{i}: {{type: string, default: '{}' }}\n",
                "x".repeat(8190)
            )
        })
        .collect::<String>();
    assert!(
        compile(&source(&defaults, ""), &Limits::default())
            .unwrap()
            .bind_dispatch_inputs(&[])
            .is_ok()
    );
    let oversized = defaults.replacen("v0:", "v00:", 1);
    assert!(matches!(
        compile(&source(&oversized, ""), &Limits::default()),
        Err(WorkflowRefusal::LimitExceeded {
            limit: "dispatch input bytes",
            observed: 65537,
            ..
        })
    ));
}

#[test]
fn effective_environment_and_full_workflow_expansion_are_preflighted() {
    let environment = format!(
        "        env:\n{}",
        (0..8)
            .map(|i| format!("          V{i}: '${{{{ inputs.value }}}}'\n"))
            .collect::<String>()
    );
    let graph = graph("      value: {type: string}\n", &environment);
    assert!(
        graph
            .bind_dispatch_inputs(&[("value".into(), "x".repeat(8190))])
            .is_ok()
    );
    assert!(matches!(
        graph.bind_dispatch_inputs(&[("value".into(), "x".repeat(8191))]),
        Err(WorkflowRefusal::Malformed {
            expected: "at most 65536 aggregate step environment bytes",
            ..
        })
    ));

    let steps = (0..256)
        .map(|_| format!("      - run: true\n{environment}"))
        .collect::<String>();
    let expanded = format!(
        "name: expanded\non: {{workflow_dispatch: {{inputs: {{value: {{type: string}}}}}}}}\njobs:\n  build:\n    runs-on: fgit-trusted-local\n    steps:\n{steps}"
    );
    let graph = compile(&expanded, &Limits::default()).unwrap();
    assert!(
        graph
            .bind_dispatch_inputs(&[("value".into(), "x".repeat(32))])
            .is_ok()
    );
    assert!(matches!(
        graph.bind_dispatch_inputs(&[("value".into(), "x".repeat(8190))]),
        Err(WorkflowRefusal::LimitExceeded {
            limit: "expanded workflow allocation bytes",
            ..
        })
    ));
}
