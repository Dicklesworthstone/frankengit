use super::*;
use crate::mcp::backend::{agent, tools_for_options};
use crate::mcp::parse_options;
use fgit_schema::mcp::{PrincipalRequirement, find_tool};
use std::collections::BTreeSet;

fn command(format: GitHashAlgorithm) -> Object {
    object([
        ("expected_default", text("refs/heads/main")),
        ("reference", text("refs/heads/topic")),
        ("expected_tip", text("ab".repeat(format.digest_len()))),
        ("idempotency_key", text("default-request")),
    ])
    .object()
    .unwrap()
    .clone()
}

#[test]
fn exact_old_target_absence_and_raw_byte_names_are_distinct_in_both_hash_domains() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut args = command(format);
        let ordinary = parse(&args, format).unwrap();
        assert_eq!(
            ordinary.expected_head.as_ref().unwrap().as_bytes(),
            b"refs/heads/main"
        );
        assert_eq!(ordinary.expected_target_tip.algorithm(), format);
        args.remove("expected_default");
        args.insert("expected_default_hex".into(), text(hex(b"refs/heads/main")));
        args.remove("reference");
        args.insert("reference_hex".into(), text(hex(b"refs/heads/topic")));
        assert_eq!(parse(&args, format).unwrap(), ordinary);

        args.insert(
            "expected_default_hex".into(),
            text(hex(b"refs/heads/unborn-\xfe")),
        );
        args.insert("reference_hex".into(), text(hex(b"refs/heads/topic-\xff")));
        let raw = parse(&args, format).unwrap();
        assert_eq!(
            raw.expected_head.as_ref().unwrap().as_bytes(),
            b"refs/heads/unborn-\xfe"
        );
        assert_eq!(raw.target.as_bytes(), b"refs/heads/topic-\xff");

        args.remove("expected_default_hex");
        assert!(parse(&args, format).is_err());
        args.insert("expect_no_default".into(), Value::Bool(true));
        assert!(parse(&args, format).unwrap().expected_head.is_none());
        for bad in [
            Value::Bool(false),
            Value::Null,
            text("true"),
            json::number(1),
        ] {
            args.insert("expect_no_default".into(), bad);
            assert_eq!(
                parse(&args, format).unwrap_err().code,
                "exact_default_expectation_required"
            );
        }
        args.insert("expect_no_default".into(), Value::Bool(true));
        args.insert("expected_default".into(), text("refs/heads/main"));
        assert!(parse(&args, format).is_err());
        args.remove("expect_no_default");
        args.insert("expected_default_hex".into(), text(hex(b"refs/heads/main")));
        assert!(parse(&args, format).is_err());
    }
}

#[test]
fn command_grammar_rejects_authority_overrides_wrong_domains_and_invalid_names() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for name in [
            "principal",
            "principal_id",
            "sponsor",
            "repository",
            "expected_incarnation",
            "force",
            "allow_write",
            "expected_head",
        ] {
            let mut args = command(format);
            args.insert(name.into(), text("untrusted"));
            assert_eq!(parse(&args, format).unwrap_err().code, "unknown_argument");
        }
        for value in [
            text("00".repeat(format.digest_len())),
            text("AB".repeat(format.digest_len())),
            text("ab".repeat(if format == GitHashAlgorithm::Sha1 {
                32
            } else {
                20
            })),
            text("latest"),
            Value::Null,
            json::number(1),
        ] {
            let mut args = command(format);
            args.insert("expected_tip".into(), value);
            assert!(parse(&args, format).is_err());
        }
        for field in ["reference", "expected_default"] {
            for value in [
                "main".to_owned(),
                "HEAD".into(),
                "refs/tags/release".into(),
                "refs/heads/../main".into(),
                format!("refs/heads/{}", "x".repeat(MAX_REF_NAME_LEN)),
            ] {
                let mut args = command(format);
                args.insert(field.into(), text(value));
                assert!(parse(&args, format).is_err());
            }
        }
        for value in ["", "1", "GG", "726566732f68656164732F746f706963"] {
            let mut args = command(format);
            args.remove("reference");
            args.insert("reference_hex".into(), text(value));
            assert!(parse(&args, format).is_err());
        }
        let mut same_target = command(format);
        same_target.insert("reference".into(), text("refs/heads/main"));
        assert!(
            parse(&same_target, format).is_ok(),
            "native admission owns same-target no-ops"
        );
    }
}

#[test]
fn tool_discovery_matches_registry_and_requires_exclusive_operand_encodings() {
    for tool in [read_tool(), write_tool()] {
        let contract = find_tool(tool.name).unwrap();
        let schema = tool.schema.object().unwrap();
        let properties = schema["properties"].object().unwrap();
        let served: BTreeSet<_> = properties.keys().map(String::as_str).collect();
        let declared: BTreeSet<_> = contract
            .input_fields
            .iter()
            .map(|field| field.name)
            .collect();
        assert_eq!(served, declared);
        assert_eq!(schema["additionalProperties"], Value::Bool(false));
        let Value::Array(required) = &schema["required"] else {
            panic!("required fields");
        };
        assert_eq!(
            required
                .iter()
                .map(|field| field.text().unwrap())
                .collect::<BTreeSet<_>>(),
            contract
                .input_fields
                .iter()
                .filter(|field| field.required)
                .map(|field| field.name)
                .collect::<BTreeSet<_>>()
        );
    }
    let tool = write_tool();
    let schema = tool.schema.object().unwrap();
    let Value::Array(groups) = &schema["allOf"] else {
        panic!("exclusive operand groups");
    };
    assert_eq!(groups.len(), 2);
    for (group, count) in groups.iter().zip([3, 2]) {
        let Value::Array(choices) = &group.object().unwrap()["oneOf"] else {
            panic!("oneOf encodings");
        };
        assert_eq!(choices.len(), count);
    }
    assert_eq!(
        schema["properties"].object().unwrap()["expect_no_default"]
            .object()
            .unwrap()["const"],
        Value::Bool(true)
    );
    assert_eq!(
        find_tool(WRITE).unwrap().principal,
        PrincipalRequirement::OperatorBound
    );
}

#[test]
fn read_source_writes_default_administration_and_recovery_are_independent() {
    for read in [false, true] {
        for write in [false, true] {
            let mut args = vec![
                "/unused".into(),
                "11".repeat(16),
                "22".repeat(16),
                "--trusted-local".into(),
                "--allow-source-writes".into(),
                "--principal".into(),
                "33".repeat(16),
                "--expected-incarnation".into(),
                "44".repeat(16),
            ];
            if read {
                args.push("--allow-source".into());
            }
            if write {
                args.push("--allow-default-branch-writes".into());
            }
            let mut options = parse_options(&args).unwrap();
            let names: BTreeSet<_> = tools_for_options(&options)
                .iter()
                .map(|tool| tool.name)
                .collect();
            assert_eq!(names.contains(READ), read);
            assert_eq!(names.contains(WRITE), write);
            assert!(!options.reads.outcomes());
            options.agent_token_file = Some("/private/agent.token".into());
            assert_eq!(agent::operation(&options, WRITE), None);
            let sponsored = tools_for_options(&options);
            assert!(!sponsored.iter().any(|tool| tool.name == WRITE));
            assert_eq!(sponsored.iter().any(|tool| tool.name == READ), read);
            if write {
                assert!(options.validate_access().is_err());
            }
        }
    }
}

#[test]
fn native_read_refusals_keep_hidden_state_opaque_and_cancellation_nonterminal() {
    let hidden = read_error(NodeWorkspaceRefusal::RefUnavailable);
    assert_eq!(hidden.code, "default_branch_unavailable");
    assert!(!hidden.invalid);
    let cancelled = read_error(NodeWorkspaceRefusal::Cancelled { exhaustion: None });
    assert_eq!(cancelled.code, "read_cancelled");
    assert!(!cancelled.invalid);
}
