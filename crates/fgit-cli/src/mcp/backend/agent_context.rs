//! Authenticated read-only ContextPackets through the same native endpoint as HTTP.
//! Sponsorship comes from the launch profile or its verified agent credential;
//! client text supplies only selectors and finite bounds.
use super::{
    NodeTools, Object, Tool, ToolError, Value, hex, json, object, retrieval, string, text,
};
use fgit_node::source_retrieval::agent_context::document::{MCP_AGENT_PROFILE, PROFILE};
use fgit_node::source_retrieval::authorization::SourceReadContext;
use fgit_node::source_retrieval::context::ranked;
use fgit_node::source_retrieval::current_index::LexicalTokenProfile;
use fgit_types::PrincipalId;

pub(super) const NAME: &str = "frankengit_agent_context";
const MAX_OUTPUT_BYTES: usize = 1024 * 1024;
/// Arguments of the other context tools that this document cannot follow: it is not bound to one
/// commit by the caller, and it has no place for the outcome of a refinement.
const NOT_OFFERED: [&str; 4] = [
    "expected_commit",
    "refine_mode",
    "refine_budget_ms",
    "celf_token_budget",
];
const DOCUMENT_LIMITS: json::Limits = json::Limits {
    input: MAX_OUTPUT_BYTES,
    depth: 24,
    nodes: 1 << 18,
    items: 10_000,
    string: MAX_OUTPUT_BYTES,
};

pub(super) fn tool() -> Tool {
    Tool {
        name: NAME,
        description: "Read exact native source excerpts in an authenticated, invocation-only IntentRun and ContextPacket. Sponsorship comes from the trusted-local launch principal or the canonical agent credential; caller fields cannot replace it. Raw-path selection is the default; explicit weighted fusion ranks returned content/path/symbol hits and binds its selection receipt into the packet evidence. Returns authority receipt, run and packet commitments, index generations, deliberate omissions and exact untrusted source bytes. Same native implementation as HTTP /api/v1/source/agent-context and fg agent context. Requires existing indexes and the independent agent-context grant; agent credentials additionally require source-read. Grants no publication, process execution or durable run.",
        schema: input_schema(),
    }
}

fn fields(args: &Object) -> Result<Vec<(String, String)>, ToolError> {
    if NOT_OFFERED.iter().any(|name| args.contains_key(*name)) {
        return Err(ToolError::invalid("unknown_argument"));
    }
    if string(args, "context_selection")?
        .is_some_and(|selection| !matches!(selection, "raw-path-prefix" | ranked::PROFILE))
    {
        return Err(ToolError::invalid("unsupported_context_selection"));
    }
    let mut selectors = args.clone();
    selectors.remove("expires_after_secs");
    selectors.remove("max_output_bytes");
    let mut mapped = retrieval::fields(&selectors, true)?;
    for (name, ceiling) in [
        ("expires_after_secs", 300),
        ("max_output_bytes", MAX_OUTPUT_BYTES as u64),
    ] {
        if let Some(value) = args.get(name) {
            let number = value
                .unsigned()
                .filter(|number| (1..=ceiling).contains(number))
                .ok_or(ToolError::invalid("invalid_limit"))?;
            mapped.push((name.to_owned(), number.to_string()));
        }
    }
    Ok(mapped)
}

pub(super) fn call(backend: &NodeTools, args: &Object) -> Result<Value, ToolError> {
    if !backend.options.reads.agent_context() {
        return Err(ToolError::invalid("tool_not_granted"));
    }
    if backend.options.incarnation != Some(backend.node.repository_incarnation_id()) {
        return Err(ToolError::failed("agent_context_incarnation_mismatch"));
    }
    let fields = fields(args)?;
    let read = backend.source_read_context()?;
    let sponsor = read
        .sponsor()
        .or(backend.options.principal)
        .ok_or(ToolError::failed("agent_context_sponsor_required"))?;
    let document = fgit_node::source_agent_context_json(
        &backend.node,
        &read,
        sponsor,
        fields,
        MAX_OUTPUT_BYTES,
    )
    .map_err(refusal)?;
    let value = json::parse_with(document.as_bytes(), DOCUMENT_LIMITS)
        .map_err(|_| ToolError::failed("invalid_agent_context_report"))?;
    validate_report(
        backend,
        &read,
        sponsor,
        string(args, "index_source")?,
        retrieval::token_profile(args)?,
        string(args, "context_selection")? == Some(ranked::PROFILE),
        &value,
    )?;
    Ok(value)
}

fn validate_report(
    backend: &NodeTools,
    read: &SourceReadContext,
    sponsor_id: PrincipalId,
    index_source: Option<&str>,
    token_profile: LexicalTokenProfile,
    ranked_selection: bool,
    value: &Value,
) -> Result<(), ToolError> {
    let invalid = || ToolError::failed("invalid_agent_context_report");
    let report = value.object().ok_or_else(invalid)?;
    let sponsor = report
        .get("sponsor")
        .and_then(Value::object)
        .ok_or_else(invalid)?;
    let evidence = report
        .get("retrieval_evidence")
        .and_then(Value::object)
        .ok_or_else(invalid)?;
    let source = evidence
        .get("source")
        .and_then(Value::object)
        .ok_or_else(invalid)?;
    let run = report
        .get("run")
        .and_then(Value::object)
        .ok_or_else(invalid)?;
    let principal = sponsor_id.to_string();
    let (profile, authentication) = if read.agent_authentication().is_some() {
        (MCP_AGENT_PROFILE, "canonical-agent-credential")
    } else {
        (PROFILE, "operator-asserted")
    };
    let witness = authentication_witness(read);
    if report.get("type").and_then(Value::text) != Some("agent_context")
        || !token_profile_fields_match(report, token_profile)
        || report.get("profile").and_then(Value::text) != Some(profile)
        || report.get("read_only") != Some(&Value::Bool(true))
        || report.get("publication_authorized") != Some(&Value::Bool(false))
        || report.get("run_persistence").and_then(Value::text) != Some("invocation-only")
        || sponsor.get("principal_id").and_then(Value::text) != Some(principal.as_str())
        || sponsor.get("authentication").and_then(Value::text) != Some(authentication)
        || sponsor.get("authorization_host").and_then(Value::text) != Some(read.host())
        || !witness_fields_match(report, witness.as_ref())
        || report
            .get("request")
            .and_then(Value::object)
            .and_then(|request| request.get("index_source"))
            .and_then(Value::text)
            != index_source
        || evidence.get("index_source").and_then(Value::text) != index_source
        || report
            .get("request")
            .and_then(Value::object)
            .and_then(|request| request.get("context_selection"))
            .and_then(Value::text)
            != ranked_selection.then_some(ranked::PROFILE)
        || evidence.get("selection").and_then(Value::text)
            != Some(if ranked_selection {
                ranked::PROFILE
            } else {
                "raw-path-prefix"
            })
        || evidence.contains_key("ranking") != ranked_selection
        || (ranked_selection
            && evidence
                .get("ranking")
                .and_then(Value::object)
                .and_then(|ranking| ranking.get("profile"))
                .and_then(Value::text)
                != Some(ranked::PROFILE))
        || evidence.get("profile").and_then(Value::text)
            != Some(if index_source.is_some() {
                "agent-context-revalidated-evidence-v1"
            } else {
                "agent-context-evidence-v1"
            })
        || (index_source.is_some() && evidence.get("current_source") != evidence.get("source"))
        || source.get("tenant_id").and_then(Value::text)
            != Some(backend.options.tenant.to_string().as_str())
        || source.get("repository_id").and_then(Value::text)
            != Some(backend.options.repository.to_string().as_str())
        || source.get("incarnation_id").and_then(Value::text)
            != Some(
                backend
                    .node
                    .repository_incarnation_id()
                    .to_string()
                    .as_str(),
            )
        || source.get("object_format").and_then(Value::text)
            != Some(backend.options.format.as_str())
        || run.get("allowed_operations")
            != Some(&Value::Array(vec![
                text("read_canonical_object"),
                text("read_derived_generation"),
            ]))
    {
        return Err(invalid());
    }
    if let Some(authentication) = read.agent_authentication() {
        let expires_at = run
            .get("expires_at_logical_time")
            .and_then(Value::text)
            .and_then(|text| json::decimal(text).ok())
            .ok_or_else(invalid)?;
        let ceiling = authentication
            .expires_at()
            .checked_mul(1_000_000_000)
            .ok_or_else(invalid)?;
        if expires_at > ceiling {
            return Err(invalid());
        }
    }
    Ok(())
}

fn token_profile_fields_match(report: &Object, profile: LexicalTokenProfile) -> bool {
    if !retrieval::matches_token_profile(report, profile, Some(1), 2) {
        return false;
    }
    let Some(request) = report.get("request").and_then(Value::object) else {
        return false;
    };
    let Some(evidence) = report.get("retrieval_evidence").and_then(Value::object) else {
        return false;
    };
    retrieval::matches_token_profile(request, profile, None, 2)
        && retrieval::matches_token_profile(evidence, profile, None, 2)
        && ["content_channel", "path_channel"].iter().all(|channel| {
            evidence
                .get(*channel)
                .and_then(Value::object)
                .is_some_and(|channel| retrieval::matches_token_profile(channel, profile, None, 2))
        })
}

fn witness_fields_match(report: &Object, expected: Option<&Value>) -> bool {
    report.get("agent_authentication") == expected
        && report
            .get("request")
            .and_then(Value::object)
            .is_some_and(|request| request.get("agent_authentication") == expected)
}

fn authentication_witness(read: &SourceReadContext) -> Option<Value> {
    read.agent_authentication().map(|authentication| {
        let root = authentication.grant_root();
        object([
            ("principal_id", text(authentication.agent().to_string())),
            ("sponsor_id", text(authentication.sponsor().to_string())),
            ("sponsor_kind", text(authentication.sponsor_kind().name())),
            (
                "credential_id",
                text(authentication.credential_id().to_string()),
            ),
            (
                "grant_root",
                text(format!(
                    "alg:{}:{}",
                    root.algorithm().code_point(),
                    hex(root.bytes().as_bytes())
                )),
            ),
            (
                "request_run_commitment",
                text(hex(authentication.run_commitment())),
            ),
            (
                "authenticated_at_unix_seconds",
                json::number(authentication.authenticated_at()),
            ),
            (
                "expires_at_unix_seconds",
                json::number(authentication.expires_at()),
            ),
        ])
    })
}

fn refusal(code: &'static str) -> ToolError {
    if code.starts_with("invalid_")
        || code.starts_with("unknown_")
        || code.starts_with("unsupported_")
        || matches!(
            code,
            "missing_initial_field"
                | "duplicate_field"
                | "object_format_mismatch"
                | "symbol_options_without_name"
                | "too_many_symbol_kinds"
                | "unused_initial_field"
        )
    {
        ToolError::invalid(code)
    } else {
        ToolError::failed(code)
    }
}

fn input_schema() -> Value {
    let Value::Object(mut schema) = retrieval::input_schema(true) else {
        unreachable!()
    };
    let Some(Value::Object(properties)) = schema.get_mut("properties") else {
        unreachable!()
    };
    for name in NOT_OFFERED {
        properties.remove(name);
    }
    properties.insert(
        "context_selection".into(),
        object([
            ("type", text("string")),
            ("enum", Value::Array(vec![text("raw-path-prefix"), text(ranked::PROFILE)])),
            ("default", text("raw-path-prefix")),
            (
                "description",
                text("Raw path order by default, or bounded weighted fusion across returned channels with its full selection receipt bound into the ContextPacket evidence. Neither profile grants source access."),
            ),
        ]),
    );
    for (name, default, maximum) in [
        ("expires_after_secs", 30, 300),
        (
            "max_output_bytes",
            MAX_OUTPUT_BYTES as u64,
            MAX_OUTPUT_BYTES as u64,
        ),
    ] {
        properties.insert(
            name.into(),
            object([
                ("type", text("integer")),
                ("minimum", json::number(1)),
                ("maximum", json::number(maximum)),
                ("default", json::number(default)),
            ]),
        );
    }
    Value::Object(schema)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Object {
        let Value::Object(arguments) = object([
            ("reference", text("refs/heads/main")),
            ("terms_hex", Value::Array(vec![text("6167656e74")])),
        ]) else {
            unreachable!()
        };
        arguments
    }

    #[test]
    fn selectors_and_bounds_map_to_the_shared_route_without_identity_overrides() {
        let mut permitted = base();
        permitted.insert("expires_after_secs".into(), json::number(300));
        permitted.insert(
            "max_output_bytes".into(),
            json::number(MAX_OUTPUT_BYTES as u64),
        );
        let mapped = fields(&permitted).unwrap();
        assert!(mapped.contains(&("term_hex".into(), "6167656e74".into())));
        assert!(mapped.contains(&("expires_after_secs".into(), "300".into())));
        permitted.insert("token_profile".into(), text("unicode-word-postings-v1"));
        assert!(
            fields(&permitted)
                .unwrap()
                .contains(&("token_profile".into(), "unicode-word-postings-v1".into(),))
        );
        permitted.insert("token_profile".into(), text("unversioned-unicode"));
        assert_eq!(
            fields(&permitted).unwrap_err().code,
            "unsupported_token_profile"
        );
        permitted.remove("token_profile");
        for field in [
            "sponsor",
            "principal",
            "run_id",
            "capability",
            "storage_root",
            "expected_commit",
            "refine_mode",
            "refine_budget_ms",
            "celf_token_budget",
        ] {
            let mut forbidden = permitted.clone();
            forbidden.insert(field.into(), text("caller-selected"));
            assert_eq!(
                fields(&forbidden).unwrap_err().code,
                "unknown_argument",
                "{field}"
            );
        }
        for (field, value) in [
            ("expires_after_secs", 0),
            ("expires_after_secs", 301),
            ("max_output_bytes", 0),
            ("max_output_bytes", MAX_OUTPUT_BYTES as u64 + 1),
        ] {
            let mut forbidden = permitted.clone();
            forbidden.insert(field.into(), json::number(value));
            assert_eq!(fields(&forbidden).unwrap_err().code, "invalid_limit");
        }
        permitted.insert("context_selection".into(), text("raw-path-prefix"));
        assert!(fields(&permitted).is_ok());
        permitted.insert(
            "context_selection".into(),
            text("context-weighted-rrf-q16-v1"),
        );
        assert!(
            fields(&permitted)
                .unwrap()
                .contains(&("context_selection".into(), ranked::PROFILE.into()))
        );
        permitted.insert(
            "context_selection".into(),
            text("context-weighted-rrf-q16-v2"),
        );
        assert_eq!(
            fields(&permitted).unwrap_err().code,
            "unsupported_context_selection"
        );
    }

    #[test]
    fn schema_exposes_only_bounded_read_selectors() {
        let schema = input_schema();
        let properties = schema.object().unwrap()["properties"].object().unwrap();
        for field in ["sponsor", "principal", "run_id"]
            .into_iter()
            .chain(NOT_OFFERED)
        {
            assert!(!properties.contains_key(field), "{field}");
        }
        assert_eq!(
            properties["context_selection"].object().unwrap()["enum"],
            Value::Array(vec![text("raw-path-prefix"), text(ranked::PROFILE)])
        );
        assert_eq!(
            properties["token_profile"].object().unwrap()["enum"],
            Value::Array(vec![
                text("ascii-word-postings-v1"),
                text("unicode-word-postings-v1")
            ])
        );
        assert_eq!(
            properties["expires_after_secs"].object().unwrap()["maximum"].unsigned(),
            Some(300)
        );
        assert_eq!(
            properties["max_output_bytes"].object().unwrap()["maximum"].unsigned(),
            Some(MAX_OUTPUT_BYTES as u64)
        );
        assert_eq!(
            schema.object().unwrap()["additionalProperties"],
            Value::Bool(false)
        );
    }

    #[test]
    fn witness_fields_preserve_operator_omissions_and_exact_sponsored_provenance() {
        let mut report = Object::from([("request".into(), Value::Object(Object::new()))]);
        // The existing operator document omits both keys. Accepting only null
        // would reject every ordinary MCP context and change its intent bytes.
        assert!(witness_fields_match(&report, None));
        report.insert("agent_authentication".into(), Value::Null);
        assert!(!witness_fields_match(&report, None));
        report.remove("agent_authentication");
        report.insert(
            "request".into(),
            object([("agent_authentication", Value::Null)]),
        );
        assert!(!witness_fields_match(&report, None));

        let witness = object([
            ("principal_id", text("agent")),
            ("sponsor_id", text("sponsor")),
        ]);
        report.insert("agent_authentication".into(), witness.clone());
        report.insert(
            "request".into(),
            object([("agent_authentication", witness.clone())]),
        );
        assert!(witness_fields_match(&report, Some(&witness)));
        assert!(!witness_fields_match(&report, None));
        let substituted = object([
            ("principal_id", text("agent")),
            ("sponsor_id", text("other")),
        ]);
        for (field, value) in [
            ("agent_authentication", substituted.clone()),
            ("request", object([("agent_authentication", substituted)])),
        ] {
            let mut changed = report.clone();
            changed.insert(field.into(), value);
            assert!(!witness_fields_match(&changed, Some(&witness)));
        }
        report.remove("request");
        assert!(!witness_fields_match(&report, Some(&witness)));
    }

    #[test]
    fn unicode_semantics_bind_document_request_evidence_and_both_channels() {
        let legacy = json::parse_with(
            br#"{"schema_version":1,"request":{},"retrieval_evidence":{"content_channel":{},"path_channel":{}}}"#,
            DOCUMENT_LIMITS,
        ).unwrap();
        assert!(token_profile_fields_match(
            legacy.object().unwrap(),
            LexicalTokenProfile::AsciiWordV1
        ));
        assert!(!token_profile_fields_match(
            legacy.object().unwrap(),
            LexicalTokenProfile::UnicodeWordV1
        ));
        let unicode = json::parse_with(
            br#"{"schema_version":2,"token_profile":"unicode-word-postings-v1","request":{"schema_version":2,"token_profile":"unicode-word-postings-v1"},"retrieval_evidence":{"schema_version":2,"token_profile":"unicode-word-postings-v1","content_channel":{"schema_version":2,"token_profile":"unicode-word-postings-v1"},"path_channel":{"schema_version":2,"token_profile":"unicode-word-postings-v1"}}}"#,
            DOCUMENT_LIMITS,
        ).unwrap();
        assert!(token_profile_fields_match(
            unicode.object().unwrap(),
            LexicalTokenProfile::UnicodeWordV1
        ));
        assert!(!token_profile_fields_match(
            unicode.object().unwrap(),
            LexicalTokenProfile::AsciiWordV1
        ));
        for path in [
            &[][..],
            &["request"][..],
            &["retrieval_evidence"][..],
            &["retrieval_evidence", "content_channel"][..],
            &["retrieval_evidence", "path_channel"][..],
        ] {
            for field in ["schema_version", "token_profile"] {
                let mut changed = unicode.clone();
                let mut target = &mut changed;
                for part in path {
                    let Value::Object(fields) = target else {
                        unreachable!()
                    };
                    target = fields.get_mut(*part).unwrap();
                }
                let Value::Object(fields) = target else {
                    unreachable!()
                };
                fields.remove(field);
                assert!(
                    !token_profile_fields_match(
                        changed.object().unwrap(),
                        LexicalTokenProfile::UnicodeWordV1
                    ),
                    "{path:?} {field}"
                );
            }
        }
        let mut mislabeled = legacy.object().unwrap().clone();
        mislabeled.insert("token_profile".into(), text("ascii-word-postings-v1"));
        assert!(!token_profile_fields_match(
            &mislabeled,
            LexicalTokenProfile::AsciiWordV1
        ));
    }
}
