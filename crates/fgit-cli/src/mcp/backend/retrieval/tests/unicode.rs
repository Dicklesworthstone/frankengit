//! Unicode selection survives persisted indexes, cold reopen and MCP delivery.
use super::super::super::agent_context;
use super::*;

const PROFILE: &str = "unicode-word-postings-v1";
const CORPUS: &str = "diff --git a/src/İSTANBUL.rs b/src/İSTANBUL.rs
new file mode 100644
--- /dev/null
+++ b/src/İSTANBUL.rs
@@ -0,0 +1,2 @@
+// İSTANBUL \u{212a} café
+pub fn item() {}
";

fn query() -> Object {
    args([
        ("reference", text("refs/heads/main")),
        ("terms_hex", hexes(&["İSTANBUL".as_bytes()])),
        ("token_profile", text(PROFILE)),
    ])
}

fn object_at_mut<'a>(value: &'a mut Value, path: &[&str]) -> &'a mut Object {
    let mut at = value;
    for key in path {
        let Value::Object(fields) = at else {
            panic!("expected object before {key}");
        };
        at = fields.get_mut(*key).unwrap();
    }
    let Value::Object(fields) = at else {
        panic!("expected object at {path:?}");
    };
    fields
}

#[test]
fn unicode_selector_is_explicit_forwarded_and_shared_by_all_context_schemas() {
    for context in [false, true] {
        let selected = query();
        let mapped = fields(&selected, context).unwrap();
        assert!(mapped.contains(&("token_profile".into(), PROFILE.into())));
        // Forward original query bytes; normalized dotted I is longer and
        // must not replace the caller's bounded original input at the route.
        assert!(mapped.contains(&("term_hex".into(), hex("İSTANBUL".as_bytes()))));
        let mut invalid = selected.clone();
        invalid.insert("token_profile".into(), text("unicode"));
        assert_eq!(
            fields(&invalid, context).unwrap_err().code,
            "unsupported_token_profile"
        );
        invalid.insert("token_profile".into(), Value::Bool(true));
        assert_eq!(
            fields(&invalid, context).unwrap_err().code,
            "expected_string"
        );
        let mut explicit_ascii = base();
        explicit_ascii.insert("token_profile".into(), text("ascii-word-postings-v1"));
        assert_eq!(
            token_profile(&explicit_ascii).unwrap(),
            LexicalTokenProfile::AsciiWordV1
        );
        assert!(
            fields(&base(), context)
                .unwrap()
                .iter()
                .all(|(name, _)| name != "token_profile")
        );
        let schema = input_schema(context);
        let properties = schema.object().unwrap()["properties"].object().unwrap();
        assert_eq!(
            properties["token_profile"].object().unwrap()["enum"],
            Value::Array(vec![text("ascii-word-postings-v1"), text(PROFILE)])
        );
    }
    assert!(
        super::super::progressive::schema(input_schema(true))
            .object()
            .unwrap()["properties"]
            .object()
            .unwrap()
            .contains_key("token_profile")
    );
    assert!(
        agent_context::tool().schema.object().unwrap()["properties"]
            .object()
            .unwrap()
            .contains_key("token_profile")
    );
}

#[test]
fn unicode_initial_context_progressive_and_agent_packets_read_real_cold_indexes() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (_scratch, mut backend) = seeded_with_profile(
            format,
            true,
            CORPUS.as_bytes(),
            LexicalTokenProfile::UnicodeWordV1,
        );
        let before = backend
            .node
            .runtime()
            .block_on(backend.node.authenticate_authority_head())
            .unwrap();
        let mut missing = query();
        missing.remove("token_profile");
        assert!(backend.call(INITIAL, &missing).unwrap_err().invalid);

        for current in [false, true] {
            let mut selected = query();
            if current {
                selected.insert("index_source".into(), text("current-native-v1"));
            }
            let initial = backend.call(INITIAL, &selected).unwrap();
            assert_eq!(field(&initial, &["schema_version"]).unsigned(), Some(2));
            assert_eq!(field(&initial, &["token_profile"]).text(), Some(PROFILE));
            for channel in ["content", "path"] {
                assert_eq!(
                    field(&initial, &[channel, "schema_version"]).unsigned(),
                    Some(3)
                );
                assert_eq!(
                    field(&initial, &[channel, "token_profile"]).text(),
                    Some(PROFILE)
                );
                assert_eq!(
                    array(field(&initial, &[channel, "terms_hex"])),
                    &[text(hex("i\u{307}stanbul".as_bytes()))]
                );
                let hits = array(field(&initial, &[channel, "hits"]));
                assert_eq!(hits.len(), 1);
                let spans = array(field(&hits[0], &["spans"]));
                assert_eq!(field(&spans[0], &["byte_length"]).unsigned(), Some(9));
                assert_eq!(
                    field(&hits[0], &["authorization_label"])
                        .text()
                        .unwrap()
                        .len(),
                    64
                );
            }

            let context = backend.call(CONTEXT, &selected).unwrap();
            assert_eq!(field(&context, &["schema_version"]).unsigned(), Some(2));
            assert_eq!(field(&context, &["token_profile"]).text(), Some(PROFILE));
            assert_eq!(field(&context, &["retrieval"]), &initial);
            assert!(!array(field(&context, &["files"])).is_empty());
            assert_eq!(
                field(&context, &["source_material_untrusted"]),
                &Value::Bool(true)
            );

            // No layer may relabel an ASCII response as Unicode or mix token
            // semantics between the two channels of one context packet.
            for path in [
                &[][..],
                &["retrieval"][..],
                &["retrieval", "content"][..],
                &["retrieval", "path"][..],
            ] {
                for missing in [true, false] {
                    let mut changed = context.clone();
                    let layer = object_at_mut(&mut changed, path);
                    if missing {
                        layer.remove("token_profile");
                    } else {
                        layer.insert("schema_version".into(), json::number(1));
                        layer.insert("token_profile".into(), text("ascii-word-postings-v1"));
                    }
                    assert_eq!(
                        validate_report(&backend, &selected, true, &changed)
                            .unwrap_err()
                            .code,
                        "invalid_retrieval_report"
                    );
                }
            }
            let mut foreign = context.clone();
            object_at_mut(&mut foreign, &["retrieval"])
                .insert("repository_id".into(), text("ff".repeat(16)));
            assert!(validate_report(&backend, &selected, true, &foreign).is_err());

            let mut progressive = selected.clone();
            progressive.insert("operation".into(), text("progressive"));
            let phases = backend.call(CONTEXT, &progressive).unwrap();
            assert_eq!(field(&phases, &["delivery"]).text(), Some("buffered"));
            assert_eq!(
                field(&phases, &["refinement_succeeded"]),
                &Value::Bool(true)
            );
            let phases = array(field(&phases, &["phases"]));
            assert_eq!(field(&phases[0], &["answer"]), &initial);
            assert_eq!(field(&phases[1], &["answer", "retrieval"]), &initial);
            assert_eq!(
                field(&phases[1], &["answer", "token_profile"]).text(),
                Some(PROFILE)
            );
        }

        // Unicode selection does not supply the independent agent-context grant.
        assert_eq!(
            backend
                .call(agent_context::NAME, &query())
                .unwrap_err()
                .code,
            "tool_not_granted"
        );
        let mut options = backend.options.clone();
        options.reads = options.reads.with_agent_context(true);
        options.principal = Some(PrincipalId::from_bytes([0xc8; 16]));
        backend.close().unwrap();
        let mut backend = NodeTools::open(options).unwrap();
        let packet = backend.call(agent_context::NAME, &query()).unwrap();
        for path in [
            &[][..],
            &["request"][..],
            &["retrieval_evidence"][..],
            &["retrieval_evidence", "content_channel"][..],
            &["retrieval_evidence", "path_channel"][..],
        ] {
            assert_eq!(
                field(field(&packet, path), &["schema_version"]).unsigned(),
                Some(2)
            );
            assert_eq!(
                field(field(&packet, path), &["token_profile"]).text(),
                Some(PROFILE)
            );
        }
        assert!(
            array(field(&packet, &["untrusted_sources"]))
                .iter()
                .any(|source| {
                    field(source, &["untrusted_utf8"])
                        .text()
                        .is_some_and(|text| text.contains("İSTANBUL \u{212a} café"))
                })
        );
        assert_eq!(
            field(&packet, &["publication_authorized"]),
            &Value::Bool(false)
        );
        assert_eq!(
            field(&packet, &["sponsor", "principal_id"]).text(),
            Some(PrincipalId::from_bytes([0xc8; 16]).to_string().as_str())
        );
        let after = backend
            .node
            .runtime()
            .block_on(backend.node.authenticate_authority_head())
            .unwrap();
        assert_eq!(before.body().unwrap(), after.body().unwrap());
        backend.close().unwrap();
    }
}
