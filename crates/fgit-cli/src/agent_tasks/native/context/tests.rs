use super::*;

fn selection() -> Value {
    object([
        ("reference", text("refs/heads/main")),
        ("terms", Value::Array(vec![text("retry")])),
        ("path_prefixes", Value::Array(vec![text("src/")])),
    ])
}
fn parse(value: Value) -> Result<Spec, String> {
    Spec::parse(value.encode(MAX_SPEC_BYTES).unwrap().as_bytes())
}
fn field(mut value: Value, key: &str, replacement: Value) -> Value {
    let Value::Object(fields) = &mut value else {
        panic!("object")
    };
    fields.insert(key.to_owned(), replacement);
    value
}

#[test]
fn operator_selection_binds_run_identity_without_changing_resource_profile() {
    let base = parse(selection()).unwrap();
    let repeat = parse(selection()).unwrap();
    assert_eq!(base.identity(), repeat.identity());
    assert_eq!(base.selection, AgentContextSelection::RawPathPrefix);
    for changed in [
        field(selection(), "reference", text("refs/heads/next")),
        field(selection(), "terms", Value::Array(vec![text("cancel")])),
        field(
            selection(),
            "path_prefixes",
            Value::Array(vec![text("tests/")]),
        ),
        field(
            selection(),
            "selection",
            text("context-weighted-rrf-q16-v1"),
        ),
    ] {
        assert_ne!(base.identity(), parse(changed).unwrap().identity());
    }
    let normalized = json::parse(&base.canonical).unwrap();
    assert_eq!(normalized.object().unwrap()["limits"], limits());
    let byte_envelope = RETRIEVAL.max_payload_bytes
        + RETRIEVAL.max_result_bytes
        + HYDRATION.max_source_bytes
        + HYDRATION.max_excerpt_bytes
        + MAX_EVIDENCE_BYTES
        + MAX_SPEC_BYTES
        + 128 * 1024;
    assert!(byte_envelope as u64 <= RESERVED_BYTES);
}

#[test]
fn unicode_ranked_symbol_selection_preserves_explicit_policy() {
    let value = field(
        field(
            field(
                selection(),
                "token_profile",
                text("unicode-word-postings-v1"),
            ),
            "selection",
            text("context-weighted-rrf-q16-v1"),
        ),
        "symbol",
        object([
            ("name", text("Retry")),
            ("match", text("prefix")),
            ("policy", text("required")),
        ]),
    );
    let spec = parse(value).unwrap();
    assert_eq!(
        spec.query.token_profile(),
        LexicalTokenProfile::UnicodeWordV1
    );
    assert_eq!(spec.selection, AgentContextSelection::WeightedRrf);
    let (symbol, policy) = spec.query.symbols().unwrap();
    assert_eq!(symbol.name(), b"Retry");
    assert_eq!(symbol.mode(), SymbolMatchMode::Prefix);
    assert_eq!(policy, SymbolPolicy::Required);
    assert_eq!(
        spec.query.content().prefixes(),
        spec.query.path().prefixes()
    );
}

#[test]
fn context_spec_cannot_supply_capabilities_budgets_or_unbounded_query_work() {
    for (name, value) in [
        (
            "allowed_operations",
            Value::Array(vec![text("publish_ref_transaction")]),
        ),
        ("sponsor", text("replacement")),
        ("approval_root", text("replacement")),
        ("max_work", number(u64::MAX)),
        ("max_source_bytes", number(u64::MAX)),
        ("max_files", number(1000)),
        ("selection", text("semantic")),
        ("token_profile", Value::Null),
        ("reference", text("main")),
        ("terms", Value::Array(vec![text("x"); 33])),
        ("path_prefixes", Value::Array(vec![text("src"); 65])),
    ] {
        assert!(parse(field(selection(), name, value)).is_err(), "{name}");
    }
    for key in ["reference", "terms", "path_prefixes"] {
        let mut value = selection();
        let Value::Object(fields) = &mut value else {
            panic!("object")
        };
        fields.remove(key);
        assert!(parse(value).is_err(), "{key}");
    }
    assert!(Spec::parse(br#"{"reference":"refs/heads/main","reference":"refs/heads/other","terms":["retry"],"path_prefixes":[]}"#).is_err());
    assert!(Spec::parse(&vec![b' '; MAX_SPEC_BYTES + 1]).is_err());
}

#[test]
fn optional_symbol_is_explicit_and_invalid_symbol_controls_refuse() {
    let valid = object([
        ("name", text("Retry")),
        ("match", text("exact")),
        ("policy", text("optional")),
    ]);
    let spec = parse(field(selection(), "symbol", valid.clone())).unwrap();
    assert_eq!(spec.query.symbols().unwrap().1, SymbolPolicy::Optional);
    for symbol in [
        Value::Null,
        field(valid.clone(), "match", text("regex")),
        field(valid.clone(), "policy", text("ignore-errors")),
        field(valid, "execute", text("cargo test")),
    ] {
        assert!(parse(field(selection(), "symbol", symbol)).is_err());
    }
}

#[test]
fn retained_operator_selection_and_allowance_preserve_native_evidence_and_bounds() {
    let spec = parse(selection()).unwrap();
    let native = object([
        ("profile", text("agent-context-evidence-v1")),
        ("source", object([("commit", text("original-source"))])),
        ("complete", Value::Bool(false)),
        ("omitted_candidate_files", number(3)),
    ]);
    let bytes = native.encode(MAX_EVIDENCE_BYTES).unwrap();
    let enriched = spec.with_preparation_evidence(bytes.as_bytes()).unwrap();
    let value = parse_evidence(&enriched).unwrap();
    let fields = value.object().unwrap();
    for (name, original) in native.object().unwrap() {
        assert_eq!(fields.get(name), Some(original));
    }
    assert_eq!(
        fields["task_context_request"],
        parse_evidence(&spec.canonical).unwrap()
    );
    let allowance = fields["preparation_allowance"].object().unwrap();
    assert_eq!(allowance["bytes"].unsigned(), Some(RESERVED_BYTES));
    assert_eq!(allowance["effect_journaled"], Value::Bool(false));
    assert_eq!(allowance["measured_consumption"], Value::Bool(false));
    assert!(spec.with_preparation_evidence(b"null").is_err());
    let too_large = object([("native", text("x".repeat(MAX_EVIDENCE_BYTES - 20)))]);
    let bytes = too_large.encode(MAX_EVIDENCE_BYTES).unwrap();
    assert!(spec.with_preparation_evidence(bytes.as_bytes()).is_err());
}
