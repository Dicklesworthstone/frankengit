//! Byte-preserving selectors through the shared Initial/context implementation.
use super::*;
use fgit_node::source_retrieval::authorization::SourceReadContext;

#[test]
fn reference_encodings_preserve_bytes_and_refuse_ambiguity_invalid_names_and_bounds() {
    for context in [false, true] {
        let encoded = args([
            ("reference_hex", text(hex(b"refs/heads/raw-\xff"))),
            ("terms_hex", hexes(&[b"Thing"])),
        ]);
        assert_eq!(
            fields(&encoded, context).unwrap()[0],
            ("ref_hex".into(), hex(b"refs/heads/raw-\xff"))
        );
        let mut ambiguous = base();
        ambiguous.insert("reference_hex".into(), text(hex(b"refs/heads/main")));
        assert_eq!(
            fields(&ambiguous, context).unwrap_err().code,
            "exactly_one_reference_required"
        );
        let missing = args([("terms_hex", hexes(&[b"Thing"]))]);
        assert_eq!(
            fields(&missing, context).unwrap_err().code,
            "reference_required"
        );

        for value in ["", "HEAD", "refs/heads/../bad", "refs/heads/with space"] {
            for name in ["reference", "reference_hex"] {
                let value = if name == "reference_hex" {
                    hex(value.as_bytes())
                } else {
                    value.into()
                };
                let invalid = args([(name, text(value)), ("terms_hex", hexes(&[b"Thing"]))]);
                assert_eq!(fields(&invalid, context).unwrap_err().code, "invalid_ref");
            }
        }
        for value in ["a", "AA", "zz"] {
            let invalid = args([
                ("reference_hex", text(value)),
                ("terms_hex", hexes(&[b"Thing"])),
            ]);
            assert_eq!(
                fields(&invalid, context).unwrap_err().code,
                "invalid_hex_bytes"
            );
        }
        let wrong_type = args([
            ("reference_hex", json::number(1)),
            ("terms_hex", hexes(&[b"Thing"])),
        ]);
        assert_eq!(
            fields(&wrong_type, context).unwrap_err().code,
            "expected_string"
        );

        let mut longest = b"refs/heads/".to_vec();
        longest.resize(MAX_REF_NAME_LEN, b'x');
        for name in ["reference", "reference_hex"] {
            let value = if name == "reference_hex" {
                hex(&longest)
            } else {
                String::from_utf8(longest.clone()).unwrap()
            };
            let permitted = args([(name, text(value)), ("terms_hex", hexes(&[b"Thing"]))]);
            assert!(fields(&permitted, context).is_ok());
        }
        longest.push(b'x');
        for (name, value, code) in [
            (
                "reference",
                String::from_utf8(longest.clone()).unwrap(),
                "invalid_ref",
            ),
            ("reference_hex", hex(&longest), "invalid_hex_bytes"),
        ] {
            let invalid = args([(name, text(value)), ("terms_hex", hexes(&[b"Thing"]))]);
            assert_eq!(fields(&invalid, context).unwrap_err().code, code);
        }
    }
}

#[test]
fn initial_context_progressive_and_agent_schemas_require_exactly_one_reference_encoding() {
    let alternatives = Value::Array(vec![
        object([("required", Value::Array(vec![text("reference")]))]),
        object([("required", Value::Array(vec![text("reference_hex")]))]),
    ]);
    let check = |schema: &Value| {
        let schema = schema.object().unwrap();
        assert_eq!(schema["oneOf"], alternatives);
        let properties = schema["properties"].object().unwrap();
        assert_eq!(
            properties["reference"].object().unwrap()["maxLength"],
            json::number(MAX_REF_NAME_LEN as u64)
        );
        assert_eq!(
            properties["reference_hex"].object().unwrap()["maxLength"],
            json::number((MAX_REF_NAME_LEN * 2) as u64)
        );
        assert_eq!(
            properties["reference_hex"].object().unwrap()["pattern"],
            text("^(?:[0-9a-f]{2})+$")
        );
        assert_eq!(schema["additionalProperties"], Value::Bool(false));
    };
    check(&input_schema(false));
    check(&input_schema(true));
    let context = super::super::tools().remove(1);
    for variant in array(field(&context.schema, &["oneOf"])) {
        check(variant);
    }
    let agent = crate::mcp::backend::agent_context::tool();
    check(&agent.schema);
    assert!(
        !agent.schema.object().unwrap()["properties"]
            .object()
            .unwrap()
            .contains_key("operation")
    );
}

#[test]
fn non_utf8_refs_round_trip_from_inventory_through_initial_context_and_progressive_in_both_formats()
{
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let reference = b"refs/heads/raw-\xff";
        let (_scratch, mut backend) = seeded_with_reference(
            format,
            true,
            CORPUS,
            LexicalTokenProfile::AsciiWordV1,
            reference,
        );
        let before = backend
            .node
            .runtime()
            .block_on(backend.node.authenticate_authority_head())
            .unwrap();
        let inventory = backend.call("frankengit_ref_list", &Object::new()).unwrap();
        let rows = array(field(&inventory, &["references"]));
        let row = rows
            .iter()
            .find(|row| field(row, &["reference_hex"]) == &text(hex(reference)))
            .unwrap();
        assert_eq!(field(row, &["reference"]), &Value::Null);
        let mut query = args([
            ("reference_hex", field(row, &["reference_hex"]).clone()),
            ("terms_hex", hexes(&[b"Thing"])),
        ]);
        query.insert("symbol_name_hex".into(), text(hex(b"Thing")));
        query.insert("symbol_policy".into(), text("required"));

        for current in [false, true] {
            let mut selected = query.clone();
            if current {
                selected.insert("index_source".into(), text("current-native-v1"));
            }
            for (name, context, selection) in [
                (INITIAL, false, None),
                (CONTEXT, true, None),
                (CONTEXT, true, Some("context-weighted-rrf-q16-v1")),
            ] {
                let mut request = selected.clone();
                if let Some(selection) = selection {
                    request.insert("context_selection".into(), text(selection));
                }
                let actual = backend.call(name, &request).unwrap();
                let native = fgit_node::source_retrieval_json(
                    &backend.node,
                    &SourceReadContext::trusted_local_mcp(&backend.node),
                    fields(&request, context).unwrap(),
                    context,
                    MAX_RESULT_BYTES,
                )
                .unwrap();
                assert_eq!(
                    actual,
                    json::parse_with(native.as_bytes(), DOCUMENT_LIMITS).unwrap()
                );
                let initial = if context {
                    field(&actual, &["retrieval"])
                } else {
                    &actual
                };
                assert!(!array(field(initial, &["content", "hits"])).is_empty());
                if context {
                    assert!(!array(field(&actual, &["files"])).is_empty());
                }
            }

            let mut progressive = selected.clone();
            progressive.insert(
                "context_selection".into(),
                text("context-weighted-rrf-q16-v1"),
            );
            let mut bytes = Vec::new();
            let complete = backend.node.write_progressive_source_context(
                &SourceReadContext::trusted_local_mcp(&backend.node),
                fields(&progressive, true).unwrap(),
                MAX_RESULT_BYTES,
                &mut bytes,
            );
            assert_eq!(complete, Ok(true));
            let records: Vec<_> = bytes
                .split(|byte| *byte == b'\n')
                .filter(|line| !line.is_empty())
                .map(|line| json::parse_with(line, DOCUMENT_LIMITS).unwrap())
                .collect();
            progressive.insert("operation".into(), text("progressive"));
            let actual = backend.call(CONTEXT, &progressive).unwrap();
            assert_eq!(array(field(&actual, &["phases"])), records);
            assert_eq!(
                field(&actual, &["refinement_succeeded"]),
                &Value::Bool(true)
            );
        }
        let after = backend
            .node
            .runtime()
            .block_on(backend.node.authenticate_authority_head())
            .unwrap();
        assert_eq!(before.receipt(), after.receipt());

        let agent_name = crate::mcp::backend::agent_context::NAME;
        assert_eq!(
            backend.call(agent_name, &query).unwrap_err().code,
            "tool_not_granted"
        );
        let mut options = backend.options.clone();
        options.reads = options.reads.with_source(false).with_agent_context(true);
        options.principal = Some(PrincipalId::from_bytes([0xc8; 16]));
        backend.close().unwrap();
        let mut agent = NodeTools::open(options).unwrap();
        let packet = agent.call(agent_name, &query).unwrap();
        assert!(!array(field(&packet, &["untrusted_sources"])).is_empty());
        assert_eq!(
            field(&packet, &["publication_authorized"]),
            &Value::Bool(false)
        );
        assert_eq!(
            agent.call(INITIAL, &query).unwrap_err().code,
            "tool_not_granted"
        );
        query.insert("reference".into(), text("refs/heads/main"));
        assert_eq!(
            agent.call(agent_name, &query).unwrap_err().code,
            "exactly_one_reference_required"
        );
        agent.close().unwrap();
    }
}
