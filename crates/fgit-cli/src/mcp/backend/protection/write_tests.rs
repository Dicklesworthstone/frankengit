mod candidate_checks;
mod path_reviews;

use super::*;
use fgit_forge::{ExpectedVersion, event::protection::MAX_POLICY_ADMINISTRATORS};

#[test]
fn queue_requirement_is_a_strict_optional_bool_and_false_retains_old_command() {
    let mut args = arguments();
    let historical = write::parse(&args).unwrap();
    assert!(!historical.protection.branches[0].require_merge_queue);
    fields(&mut args).insert("require_merge_queue".into(), Value::Bool(false));
    assert_eq!(write::parse(&args).unwrap(), historical);
    for value in [
        text("true"),
        text("false"),
        json::number(1),
        json::number(0),
        Value::Null,
        Value::Array(Vec::new()),
    ] {
        fields(&mut args).insert("require_merge_queue".into(), value);
        assert_eq!(
            write::parse(&args).unwrap_err().code,
            "invalid_merge_queue_requirement"
        );
    }
    fields(&mut args).insert("require_merge_queue".into(), Value::Bool(true));
    let command = write::parse(&args).unwrap();
    assert!(command.protection.branches[0].require_merge_queue);
    assert_eq!(
        command.protection.branches[0].reviewers,
        historical.protection.branches[0].reviewers
    );
    let rendered = policy_value(&command.protection).unwrap();
    let Value::Array(branches) = &rendered.object().unwrap()["branches"] else {
        panic!()
    };
    assert_eq!(
        branches[0].object().unwrap()["require_merge_queue"],
        Value::Bool(true)
    );
    assert_eq!(
        branches[1].object().unwrap()["require_merge_queue"],
        Value::Bool(false)
    );
}

#[test]
fn queue_only_policy_keeps_zero_approval_and_complete_check_guards() {
    let mut args = arguments();
    fields(&mut args).insert("required_reviewers".into(), people(&[]));
    assert!(write::parse(&args).is_err());
    fields(&mut args).insert("require_merge_queue".into(), Value::Bool(true));
    let command = write::parse(&args).unwrap();
    let branch = &command.protection.branches[0];
    assert!(branch.require_merge_queue && branch.required_checks.is_empty());
    assert_eq!(branch.required_approvals, 0);
    fields(&mut args).insert("required_approvals".into(), json::number(1));
    assert!(write::parse(&args).is_err());
    fields(&mut args).insert("required_approvals".into(), json::number(0));
    assert_eq!(write::parse(&args).unwrap(), command);
    fields(&mut args).remove("required_checks");
    assert!(write::parse(&args).is_err());
}

fn branch(reference: &[u8], reviewers: &[u8]) -> Value {
    object([
        ("reference_hex", text(hex(reference))),
        ("required_reviewers", people(reviewers)),
        ("required_checks", Value::Array(Vec::new())),
    ])
}
fn people(ids: &[u8]) -> Value {
    Value::Array(
        ids.iter()
            .map(|id| text(PrincipalId::from_bytes([*id; 16]).to_string()))
            .collect(),
    )
}
fn arguments() -> Object {
    let Value::Object(args) = object([
        ("idempotency_key", text("policy-request-1")),
        ("expected_version", text("0")),
        ("expected_epoch", text("1")),
        ("administrators", people(&[0x11, 0x22])),
        (
            "branches",
            Value::Array(vec![
                branch(b"refs/heads/main", &[0x33, 0x44]),
                branch(b"refs/heads/topic-\xff", &[0x55]),
            ]),
        ),
    ]) else {
        unreachable!()
    };
    args
}
fn fields(args: &mut Object) -> &mut Object {
    let Value::Array(branches) = args.get_mut("branches").unwrap() else {
        panic!("branches")
    };
    let Value::Object(fields) = &mut branches[0] else {
        panic!("branch")
    };
    fields
}

#[test]
fn complete_policy_preserves_non_utf8_branches_and_explicit_disabled_state() {
    let args = arguments();
    let command = write::parse(&args).unwrap();
    assert_eq!(command.expected_version, ExpectedVersion::NewStream);
    assert_eq!(command.expected_epoch.get(), 1);
    assert_eq!(
        command.protection.branches[1].name.as_bytes(),
        b"refs/heads/topic-\xff"
    );
    assert_eq!(command.protection.branches[0].reviewers.len(), 2);
    let mut disabled = args;
    disabled.insert("branches".into(), Value::Array(Vec::new()));
    let command = write::parse(&disabled).unwrap();
    assert!(command.protection.branches.is_empty());
    assert_eq!(command.protection.administrators.len(), 2);
    disabled.remove("branches");
    assert_eq!(
        write::parse(&disabled).unwrap_err().code,
        "policy_array_required"
    );
}

#[test]
fn expected_version_and_epoch_are_exact_nonexhausted_decimal_strings() {
    for name in ["expected_version", "expected_epoch"] {
        for value in [
            text("01"),
            text("-1"),
            text("+1"),
            text("1.0"),
            text("1e0"),
            text(""),
            json::number(1),
            Value::Null,
            text(u64::MAX.to_string()),
        ] {
            let mut args = arguments();
            args.insert(name.into(), value);
            assert!(write::parse(&args).is_err(), "{name}");
        }
        let mut args = arguments();
        args.remove(name);
        assert!(write::parse(&args).is_err(), "{name}");
        args.insert(name.into(), text((u64::MAX - 1).to_string()));
        assert!(write::parse(&args).is_ok(), "{name}");
    }
    let mut args = arguments();
    args.insert("expected_epoch".into(), text("0"));
    assert_eq!(
        write::parse(&args).unwrap_err().code,
        "invalid_policy_epoch"
    );
    args.insert("expected_epoch".into(), text("2"));
    args.insert("expected_version".into(), text("1"));
    assert_eq!(
        write::parse(&args).unwrap().expected_version,
        ExpectedVersion::Exactly(fgit_forge::AggregateVersion::FIRST),
    );
}

#[test]
fn authority_selectors_unknown_and_inapplicable_fields_refuse_before_admission() {
    for name in [
        "principal",
        "principal_id",
        "allow_write",
        "force",
        "expected_head",
        "storage",
        "repository",
        "policy_file",
        "request_id",
        "clear",
    ] {
        let mut args = arguments();
        args.insert(name.into(), text("injected"));
        assert_eq!(
            write::parse(&args).unwrap_err().code,
            "unknown_argument",
            "{name}"
        );
    }
    for name in ["reference_utf8", "principal", "checks", "quorum", "force"] {
        let mut args = arguments();
        fields(&mut args).insert(name.into(), text("injected"));
        assert_eq!(
            write::parse(&args).unwrap_err().code,
            "unknown_argument",
            "{name}"
        );
    }
}

#[test]
fn canonical_principal_sets_are_required_without_normalization_or_deduplication() {
    for ids in [&[][..], &[0x11, 0x11], &[0x22, 0x11]] {
        let mut args = arguments();
        args.insert("administrators".into(), people(ids));
        assert!(write::parse(&args).is_err());
        let mut args = arguments();
        fields(&mut args).insert("required_reviewers".into(), people(ids));
        assert!(write::parse(&args).is_err());
    }
    for value in [
        text("AA".repeat(16)),
        text("a".repeat(31)),
        json::number(1),
        Value::Null,
    ] {
        let mut args = arguments();
        args.insert("administrators".into(), Value::Array(vec![value.clone()]));
        assert_eq!(
            write::parse(&args).unwrap_err().code,
            "invalid_principal_id"
        );
        let mut args = arguments();
        fields(&mut args).insert("required_reviewers".into(), Value::Array(vec![value]));
        assert_eq!(
            write::parse(&args).unwrap_err().code,
            "invalid_principal_id"
        );
    }
    let mut args = arguments();
    args.insert("administrators".into(), text("[]"));
    assert_eq!(
        write::parse(&args).unwrap_err().code,
        "policy_array_required"
    );
}

#[test]
fn branch_set_is_exact_sorted_unique_and_limited_to_native_heads() {
    for branches in [
        vec![branch(b"refs/heads/a", &[1]), branch(b"refs/heads/a", &[2])],
        vec![branch(b"refs/heads/z", &[1]), branch(b"refs/heads/a", &[2])],
    ] {
        let mut args = arguments();
        args.insert("branches".into(), Value::Array(branches));
        assert_eq!(
            write::parse(&args).unwrap_err().code,
            "policy_branches_not_canonical"
        );
    }
    for reference in [
        b"refs/tags/tag".as_slice(),
        b"main",
        b"refs/heads/../main",
        b"refs/heads/a\n",
    ] {
        let mut args = arguments();
        args.insert(
            "branches".into(),
            Value::Array(vec![branch(reference, &[1])]),
        );
        assert!(write::parse(&args).is_err());
    }
    for raw in [text("0"), text("FF"), text("zz"), json::number(12)] {
        let mut args = arguments();
        fields(&mut args).insert("reference_hex".into(), raw);
        assert!(write::parse(&args).is_err());
    }
    let mut args = arguments();
    args.insert(
        "branches".into(),
        Value::Array(vec![text("refs/heads/main")]),
    );
    assert_eq!(
        write::parse(&args).unwrap_err().code,
        "policy_branch_object_required"
    );
}

#[test]
fn policy_cardinality_and_reference_byte_limits_have_permitted_twins() {
    let mut args = arguments();
    let ids: Vec<_> = (0..MAX_POLICY_ADMINISTRATORS as u8).collect();
    args.insert("administrators".into(), people(&ids));
    assert!(write::parse(&args).is_ok());
    let ids: Vec<_> = (0..=MAX_POLICY_ADMINISTRATORS as u8).collect();
    args.insert("administrators".into(), people(&ids));
    assert_eq!(write::parse(&args).unwrap_err().code, "policy_array_limit");

    let mut args = arguments();
    let reviewers: Vec<_> = (0..32).collect();
    fields(&mut args).insert("required_reviewers".into(), people(&reviewers));
    assert!(write::parse(&args).is_ok());
    let reviewers: Vec<_> = (0..33).collect();
    fields(&mut args).insert("required_reviewers".into(), people(&reviewers));
    assert_eq!(write::parse(&args).unwrap_err().code, "policy_array_limit");

    let mut args = arguments();
    for count in [64, 65] {
        args.insert(
            "branches".into(),
            Value::Array(
                (0..count)
                    .map(|n| branch(format!("refs/heads/b{n:02}").as_bytes(), &[1]))
                    .collect(),
            ),
        );
        assert_eq!(write::parse(&args).is_ok(), count == 64);
    }
    let mut args = arguments();
    for size in [1024, 1025] {
        let name = format!("refs/heads/{}", "a".repeat(size - 11));
        args.insert(
            "branches".into(),
            Value::Array(vec![branch(name.as_bytes(), &[1])]),
        );
        assert_eq!(write::parse(&args).is_ok(), size == 1024);
    }
}

#[test]
fn discovered_write_schema_requires_the_complete_canonical_command() {
    let tool = write::tool();
    assert_eq!(tool.name, "frankengit_protection_set");
    let schema = tool.schema.object().unwrap();
    assert_eq!(schema["additionalProperties"], Value::Bool(false));
    assert_eq!(
        schema["required"],
        Value::Array(
            [
                "idempotency_key",
                "expected_version",
                "expected_epoch",
                "administrators",
                "branches"
            ]
            .into_iter()
            .map(text)
            .collect()
        ),
    );
    let properties = schema["properties"].object().unwrap();
    assert_eq!(properties.len(), 7);
    assert!(properties.contains_key("ref_policy_source"));
    assert!(properties.contains_key("ref_policy_frame_hex"));
    assert!(
        properties["branches"].object().unwrap()["description"]
            .text()
            .unwrap()
            .contains("empty array")
    );
}

#[test]
fn mcp_ref_policy_source_and_displayed_frame_seal_the_same_snapshot() {
    for (source, profile) in [
        (
            "policy retained_tags { rule keep { when ref.name matches \"refs/tags/**\" and ref.update == delete then deny \"retained\" } default allow }",
            "reference_facts_v1",
        ),
        (
            "policy release_authors { rule release { when actor.id == \"33333333333333333333333333333333\" then allow } default deny \"release principal required\" }",
            "reference_actor_id_v1",
        ),
    ] {
        let mut args = arguments();
        args.insert("branches".into(), Value::Array(Vec::new()));
        args.insert("ref_policy_source".into(), text(source));
        let command = write::parse(&args).unwrap();
        let shown = policy_value(&command.protection).unwrap();
        let policy = shown.object().unwrap()["ref_policy"].object().unwrap();
        assert_eq!(policy["mode"].text(), Some("enforce"));
        assert_eq!(policy["profile"].text(), Some(profile));
        assert_eq!(
            policy["snapshot_id"].text(),
            Some(
                command
                    .protection
                    .ref_policy
                    .as_ref()
                    .unwrap()
                    .id()
                    .to_string()
                    .as_str()
            )
        );
        args.remove("ref_policy_source");
        args.insert("ref_policy_frame_hex".into(), policy["frame_hex"].clone());
        assert_eq!(write::parse(&args).unwrap(), command);
        args.remove("ref_policy_frame_hex");
        assert!(
            write::parse(&args).unwrap().protection.ref_policy.is_none(),
            "omission is complete replacement, not implicit retention"
        );
    }
}

#[test]
fn mcp_ref_policy_refuses_unavailable_facts_corrupt_frames_and_ambiguous_requests() {
    let mut args = arguments();
    for source in [
        "policy invalid { default maybe }",
        "policy unavailable { rule r { when principal.kind == human then allow } default deny \"no\" }",
        "policy unavailable { rule r { when ref.force_requested then allow } default deny \"no\" }",
        "policy unavailable { rule r { when ref.update == fast_forward then allow } default deny \"no\" }",
    ] {
        args.insert("ref_policy_source".into(), text(source));
        assert_eq!(write::parse(&args).unwrap_err().code, "invalid_ref_policy");
    }
    args.insert(
        "ref_policy_source".into(),
        text("policy valid { default allow }"),
    );
    assert!(write::parse(&args).is_ok());
    args.insert("ref_policy_frame_hex".into(), text("00"));
    assert_eq!(
        write::parse(&args).unwrap_err().code,
        "ambiguous_ref_policy"
    );
    args.remove("ref_policy_source");
    assert_eq!(
        write::parse(&args).unwrap_err().code,
        "invalid_ref_policy_frame"
    );
    args.remove("ref_policy_frame_hex");
    args.insert("ref_policy_source".into(), Value::Bool(true));
    assert_eq!(
        write::parse(&args).unwrap_err().code,
        "invalid_ref_policy_source"
    );
}

#[test]
fn mcp_required_checks_roundtrip_and_cannot_disappear_through_missing_fields() {
    let mut args = arguments();
    let check = object([
        ("source_ref_hex", text(hex(b"refs/heads/ci-candidate"))),
        (
            "publisher",
            text(PrincipalId::from_bytes([0x77; 16]).to_string()),
        ),
        ("graph_root", text("55".repeat(32))),
        ("job", text("build:linux λ")),
    ]);
    fields(&mut args).insert("required_reviewers".into(), Value::Array(Vec::new()));
    fields(&mut args).insert("required_checks".into(), Value::Array(vec![check.clone()]));
    let command = write::parse(&args).unwrap();
    assert_eq!(
        command.protection.branches[0].required_checks[0].job,
        "build:linux λ"
    );
    assert!(command.protection.branches[0].reviewers.is_empty());
    let Value::Object(policy) = policy_value(&command.protection).unwrap() else {
        panic!()
    };
    let Value::Array(branches) = policy.get("branches").unwrap() else {
        panic!()
    };
    assert_eq!(
        branches[0].object().unwrap().get("required_checks"),
        Some(&Value::Array(vec![check.clone()]))
    );
    fields(&mut args).insert(
        "required_checks".into(),
        Value::Array(vec![check.clone(), check]),
    );
    assert!(write::parse(&args).is_err());
    fields(&mut args).remove("required_checks");
    assert!(
        write::parse(&args).is_err(),
        "a complete replacement must acknowledge the check list"
    );
}

#[test]
fn mcp_approval_quorum_is_numeric_optional_and_preserves_default_command_identity() {
    let mut args = arguments();
    let legacy = write::parse(&args).unwrap();
    assert_eq!(legacy.protection.branches[0].required_approvals, 2);
    fields(&mut args).insert("required_approvals".into(), json::number(2));
    assert_eq!(write::parse(&args).unwrap(), legacy);
    fields(&mut args).insert("required_approvals".into(), json::number(1));
    let command = write::parse(&args).unwrap();
    assert_eq!(command.protection.branches[0].required_approvals, 1);
    assert_eq!(
        command.protection.branches[0].reviewers,
        legacy.protection.branches[0].reviewers
    );
    let Value::Object(policy) = policy_value(&command.protection).unwrap() else {
        panic!("policy")
    };
    let Value::Array(branches) = policy.get("branches").unwrap() else {
        panic!("branches")
    };
    assert_eq!(
        branches[0].object().unwrap().get("required_approvals"),
        Some(&json::number(1))
    );
}

#[test]
fn mcp_approval_quorum_refuses_ineligible_counts_and_ambiguous_json_types() {
    for value in [
        json::number(0),
        json::number(3),
        json::number(33),
        json::number(65536),
        text("1"),
        Value::Null,
        Value::Bool(true),
        Value::Number("-0".into()),
        Value::Number("1.0".into()),
        Value::Number("1e0".into()),
        Value::Array(Vec::new()),
    ] {
        let mut args = arguments();
        fields(&mut args).insert("required_approvals".into(), value.clone());
        assert!(write::parse(&args).is_err(), "{value:?}");
    }
    let mut args = arguments();
    fields(&mut args).insert("required_reviewers".into(), Value::Array(Vec::new()));
    fields(&mut args).insert(
        "required_checks".into(),
        Value::Array(vec![object([
            ("source_ref_hex", text(hex(b"refs/heads/ci"))),
            (
                "publisher",
                text(PrincipalId::from_bytes([0x77; 16]).to_string()),
            ),
            ("graph_root", text("55".repeat(32))),
            ("job", text("test")),
        ])]),
    );
    fields(&mut args).insert("required_approvals".into(), json::number(0));
    assert_eq!(
        write::parse(&args).unwrap().protection.branches[0].required_approvals,
        0
    );
    fields(&mut args).insert("required_approvals".into(), json::number(1));
    assert!(write::parse(&args).is_err());
}

#[test]
fn mcp_merge_methods_and_approval_survival_enforce_canonical_order_and_round_trip() {
    use fgit_forge::event::protection::{AllowedMergeMethods, ApprovalSurvivalRule};

    let args = arguments();
    let default_cmd = write::parse(&args).unwrap();
    assert_eq!(
        default_cmd.protection.branches[0].allowed_merge_methods,
        AllowedMergeMethods::ALL
    );
    assert_eq!(
        default_cmd.protection.branches[0].approval_survival,
        ApprovalSurvivalRule::ExactCandidate
    );
    let rendered_default = policy_value(&default_cmd.protection).unwrap();
    let Value::Array(default_branches) = &rendered_default.object().unwrap()["branches"] else {
        panic!("branches")
    };
    assert!(
        !default_branches[0]
            .object()
            .unwrap()
            .contains_key("allowed_merge_methods")
    );
    assert!(
        !default_branches[0]
            .object()
            .unwrap()
            .contains_key("approval_survival")
    );

    // Out-of-order, duplicate, empty, or unknown merge methods refuse.
    for bad in [
        Value::Array(Vec::new()),
        Value::Array(vec![text("squash"), text("merge")]),
        Value::Array(vec![text("squash"), text("squash")]),
        Value::Array(vec![text("fast-forward")]),
        text("squash"),
    ] {
        let mut args = arguments();
        fields(&mut args).insert("allowed_merge_methods".into(), bad);
        assert!(write::parse(&args).is_err());
    }
    for bad in [text("unchanged-diff"), text("unknown"), Value::Bool(true)] {
        let mut args = arguments();
        fields(&mut args).insert("approval_survival".into(), bad);
        assert_eq!(
            write::parse(&args).unwrap_err().code,
            "invalid_approval_survival"
        );
    }

    // Valid non-default merge methods + unchanged_diff survival parse and render cleanly.
    let mut args = arguments();
    fields(&mut args).insert(
        "allowed_merge_methods".into(),
        Value::Array(vec![text("squash"), text("fast_forward")]),
    );
    fields(&mut args).insert("approval_survival".into(), text("unchanged_diff"));
    let parsed = write::parse(&args).unwrap();
    assert_eq!(
        parsed.protection.branches[0].allowed_merge_methods,
        AllowedMergeMethods::try_from_bits(
            AllowedMergeMethods::SQUASH | AllowedMergeMethods::FAST_FORWARD_ONLY
        )
        .unwrap()
    );
    assert_eq!(
        parsed.protection.branches[0].approval_survival,
        ApprovalSurvivalRule::UnchangedDiff
    );
    let rendered = policy_value(&parsed.protection).unwrap();
    let Value::Array(branches) = &rendered.object().unwrap()["branches"] else {
        panic!("branches")
    };
    let first = branches[0].object().unwrap();
    assert_eq!(
        first.get("allowed_merge_methods"),
        Some(&Value::Array(vec![text("squash"), text("fast_forward")]))
    );
    assert_eq!(
        first.get("approval_survival"),
        Some(&text("unchanged_diff"))
    );

    // Strategy-only branch without reviewers is allowed; adding unchanged_diff without reviewers refuses.
    let mut strategy_only = arguments();
    fields(&mut strategy_only).insert("required_reviewers".into(), Value::Array(Vec::new()));
    fields(&mut strategy_only).insert("required_approvals".into(), json::number(0));
    fields(&mut strategy_only).insert(
        "allowed_merge_methods".into(),
        Value::Array(vec![text("squash")]),
    );
    assert!(write::parse(&strategy_only).is_ok());
    fields(&mut strategy_only).insert("approval_survival".into(), text("unchanged_diff"));
    assert_eq!(
        write::parse(&strategy_only).unwrap_err().code,
        "invalid_review_protection"
    );
}
