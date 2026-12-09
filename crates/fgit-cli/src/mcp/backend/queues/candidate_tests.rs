//! Landing is an exact native candidate command, never an execution claim.
use super::super::super::json::{self, text};
use super::tests::{args, incarnation};
use super::*;

#[test]
fn candidate_guards_are_complete_and_cannot_smuggle_authority_or_refresh() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let original = args(LAND_CANDIDATE, format);
        let command = parse_candidate_landing(&original, format, incarnation()).unwrap();
        assert_eq!(command.number.get(), 1);
        assert_eq!(command.expected_version.get(), 2);
        assert_eq!(command.pull_request.get(), 7);
        assert_eq!(command.expected_pull_request_version.get(), 3);
        assert_eq!(command.expected_policy_epoch.get(), 4);
        assert_eq!(
            command.merge.base_tip.to_string(),
            "cc".repeat(format.digest_len())
        );
        assert_eq!(
            command.merge.merge_commit.to_string(),
            "dd".repeat(format.digest_len())
        );
        for field in [
            "number",
            "expected_version",
            "expected_incarnation",
            "object_format",
            "idempotency_key",
            "target_reference",
            "source_reference",
            "pull_request",
            "expected_pull_request_version",
            "expected_source",
            "expected_target",
            "expected_policy_epoch",
            "merge_base",
            "candidate_commit",
        ] {
            let mut missing = original.clone();
            missing.remove(field);
            assert!(
                parse_candidate_landing(&missing, format, incarnation()).is_err(),
                "{field}"
            );
        }
        for field in [
            "actor",
            "principal",
            "required_reviewers",
            "checks",
            "successful_checks",
            "method",
            "force",
            "policy_epoch",
            "queue_number",
            "refresh",
            "bundle",
        ] {
            let mut invalid = original.clone();
            invalid.insert(field.into(), text("untrusted"));
            assert_eq!(
                parse_candidate_landing(&invalid, format, incarnation())
                    .unwrap_err()
                    .code,
                "unknown_argument",
                "{field}"
            );
        }
        for (field, value) in [
            ("number", text("0")),
            ("pull_request", text("0")),
            ("expected_version", text("0")),
            ("expected_version", text((u64::MAX - 1).to_string())),
            ("expected_pull_request_version", text("0")),
            ("expected_pull_request_version", text(u64::MAX.to_string())),
            ("expected_policy_epoch", text("0")),
            ("expected_policy_epoch", text("04")),
            ("expected_policy_epoch", json::number(4)),
            ("expected_incarnation", text("ef".repeat(16))),
            ("object_format", text("invalid")),
            ("idempotency_key", text("")),
            ("source_reference", text("refs/heads/main")),
        ] {
            let mut invalid = original.clone();
            invalid.insert(field.into(), value);
            assert!(
                parse_candidate_landing(&invalid, format, incarnation()).is_err(),
                "{field}"
            );
        }
        for field in [
            "expected_source",
            "expected_target",
            "merge_base",
            "candidate_commit",
        ] {
            for value in [
                "00".repeat(format.digest_len()),
                "AA".repeat(format.digest_len()),
                "ee".repeat(if format == GitHashAlgorithm::Sha1 {
                    32
                } else {
                    20
                }),
            ] {
                let mut invalid = original.clone();
                invalid.insert(field.into(), text(value));
                assert!(
                    parse_candidate_landing(&invalid, format, incarnation()).is_err(),
                    "{field}"
                );
            }
        }
        for value in ["aa", "bb", "cc"] {
            let mut invalid = original.clone();
            invalid.insert(
                "candidate_commit".into(),
                text(value.repeat(format.digest_len())),
            );
            assert_eq!(
                parse_candidate_landing(&invalid, format, incarnation())
                    .unwrap_err()
                    .code,
                "invalid_queue_command"
            );
        }
        // A target that is the merge base is allowed; native proof decides
        // whether the selected two-parent commit has exactly these parents.
        let mut possible = original;
        possible.insert("merge_base".into(), text("bb".repeat(format.digest_len())));
        possible.insert("expected_version".into(), text((u64::MAX - 2).to_string()));
        possible.insert(
            "expected_pull_request_version".into(),
            text((u64::MAX - 1).to_string()),
        );
        assert!(parse_candidate_landing(&possible, format, incarnation()).is_ok());
    }
}

#[test]
fn native_bundle_envelope_is_bounded_and_optional_only_for_terminal_resolution() {
    let format = GitHashAlgorithm::Sha256;
    let original = args(LAND_CANDIDATE, format);
    let expected = parse_candidate_landing(&original, format, incarnation()).unwrap();
    for chunks in [None, Some(Value::Array(vec![]))] {
        let mut recovery = original.clone();
        recovery.remove("bundle_hex_chunks");
        if let Some(value) = chunks {
            recovery.insert("bundle_hex_chunks".into(), value);
        }
        let (_, Command::CandidateLanding { command, bundle }) =
            input::parse(LAND_CANDIDATE, &recovery, format, incarnation()).unwrap()
        else {
            panic!()
        };
        assert_eq!(command, expected);
        assert!(bundle.is_empty());
    }
    let mut maximum = original.clone();
    maximum.insert(
        "bundle_hex_chunks".into(),
        Value::Array(vec![text("ab".repeat(8192)); 3]),
    );
    let (_, Command::CandidateLanding { bundle, .. }) =
        input::parse(LAND_CANDIDATE, &maximum, format, incarnation()).unwrap()
    else {
        panic!()
    };
    assert_eq!(bundle, vec![0xab; 24 * 1024]);
    for value in [
        Value::Null,
        text("abcd"),
        Value::Array(vec![text("")]),
        Value::Array(vec![text("a")]),
        Value::Array(vec![text("aB")]),
        Value::Array(vec![text("gg")]),
        Value::Array(vec![json::number(10)]),
        Value::Array(vec![text("ab"); 4]),
        Value::Array(vec![text("ab".repeat(8193))]),
    ] {
        let mut invalid = original.clone();
        invalid.insert("bundle_hex_chunks".into(), value);
        assert!(
            parse_candidate_landing(&invalid, format, incarnation())
                .unwrap_err()
                .invalid
        );
    }
    // Valid framing is not a forged object proof: native intake, not this
    // adapter, decides whether the bytes are a valid committed Git closure.
    let mut arbitrary = original;
    arbitrary.insert(
        "bundle_hex_chunks".into(),
        Value::Array(vec![text("00"), text("ff")]),
    );
    let (_, Command::CandidateLanding { bundle, .. }) =
        input::parse(LAND_CANDIDATE, &arbitrary, format, incarnation()).unwrap()
    else {
        panic!()
    };
    assert_eq!(bundle, [0, 255]);
}

#[test]
fn candidate_landing_shares_only_the_independent_landing_ceiling() {
    for read in [false, true] {
        for write in [false, true] {
            for land in [false, true] {
                let grants = QueueGrants { read, write, land };
                assert_eq!(permitted(grants, false, LAND_CANDIDATE), land);
                assert_eq!(is_mutation(grants, false, LAND_CANDIDATE), land);
                let discovered = tools(grants, false);
                assert_eq!(
                    discovered.iter().any(|tool| tool.name == LAND_CANDIDATE),
                    land
                );
                assert_eq!(discovered.iter().any(|tool| tool.name == LAND), land);
                assert_eq!(permitted(grants, false, LAND_SQUASH), land);
                assert_eq!(is_mutation(grants, false, LAND_SQUASH), land);
                assert_eq!(discovered.iter().any(|tool| tool.name == LAND_SQUASH), land);
                assert_eq!(permitted(grants, false, LAND_REBASE), land);
                assert_eq!(is_mutation(grants, false, LAND_REBASE), land);
                assert_eq!(discovered.iter().any(|tool| tool.name == LAND_REBASE), land);
            }
        }
    }
    let schema = schema::for_tool(LAND_CANDIDATE);
    let schema = schema.object().unwrap();
    let properties = schema["properties"].object().unwrap();
    let Value::Array(required) = &schema["required"] else {
        panic!()
    };
    assert!(!required.contains(&text("bundle_hex_chunks")));
    assert!(required.contains(&text("candidate_commit")));
    assert!(required.contains(&text("merge_base")));
    let chunks = properties["bundle_hex_chunks"].object().unwrap();
    assert_eq!(chunks["maxItems"].unsigned(), Some(3));
    assert_eq!(
        chunks["items"].object().unwrap()["maxLength"].unsigned(),
        Some(16_384)
    );
    assert_eq!(schema["additionalProperties"], Value::Bool(false));
    assert_eq!(
        schema::for_tool(LAND_SQUASH),
        schema::for_tool(LAND_CANDIDATE)
    );
    assert_eq!(
        schema::for_tool(LAND_REBASE),
        schema::for_tool(LAND_CANDIDATE)
    );
}

#[test]
fn rebase_requires_exact_coordinates_and_a_closed_bounded_upload() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let original = args(LAND_REBASE, format);
        let (
            _,
            Command::RebaseLanding {
                command: expected, ..
            },
        ) = input::parse(LAND_REBASE, &original, format, incarnation()).unwrap()
        else {
            panic!("rebase must select its own typed native command")
        };
        assert_eq!(expected.number.get(), 1);
        assert_eq!(expected.pull_request.get(), 7);
        assert_eq!(expected.expected_version.get(), 2);
        assert_eq!(expected.expected_pull_request_version.get(), 3);
        assert_eq!(expected.expected_policy_epoch.get(), 4);
        for field in original
            .keys()
            .filter(|field| field.as_str() != "bundle_hex_chunks")
        {
            let mut missing = original.clone();
            missing.remove(field);
            assert!(
                input::parse(LAND_REBASE, &missing, format, incarnation()).is_err(),
                "missing {field}"
            );
        }
        for forbidden in [
            "actor",
            "principal",
            "method",
            "force",
            "checks",
            "successful_checks",
            "required_reviewers",
            "refresh",
            "upstream",
        ] {
            let mut invalid = original.clone();
            invalid.insert(forbidden.into(), text("untrusted"));
            assert_eq!(
                input::parse(LAND_REBASE, &invalid, format, incarnation())
                    .unwrap_err()
                    .code,
                "unknown_argument"
            );
        }
        for chunks in [None, Some(Value::Array(Vec::new()))] {
            let mut recovery = original.clone();
            recovery.remove("bundle_hex_chunks");
            if let Some(chunks) = chunks {
                recovery.insert("bundle_hex_chunks".into(), chunks);
            }
            let (_, Command::RebaseLanding { command, bundle }) =
                input::parse(LAND_REBASE, &recovery, format, incarnation()).unwrap()
            else {
                panic!("recovery must keep the original rebase command")
            };
            assert_eq!(command, expected);
            assert!(bundle.is_empty());
        }
        let mut maximum = original.clone();
        maximum.insert(
            "bundle_hex_chunks".into(),
            Value::Array(vec![text("ab".repeat(8192)); 3]),
        );
        let (_, Command::RebaseLanding { bundle, .. }) =
            input::parse(LAND_REBASE, &maximum, format, incarnation()).unwrap()
        else {
            panic!()
        };
        assert_eq!(bundle, vec![0xab; 24 * 1024]);
        for chunks in [
            Value::Array(vec![text("ab"); 4]),
            Value::Array(vec![text("ab".repeat(8193))]),
            Value::Array(vec![text("aB")]),
            Value::Array(vec![text("")]),
            Value::Array(vec![text("a")]),
            Value::Null,
        ] {
            let mut invalid = original.clone();
            invalid.insert("bundle_hex_chunks".into(), chunks);
            assert!(
                input::parse(LAND_REBASE, &invalid, format, incarnation())
                    .unwrap_err()
                    .invalid
            );
        }
        for field in ["expected_source", "expected_target", "merge_base"] {
            let mut invalid = original.clone();
            invalid.insert("candidate_commit".into(), original[field].clone());
            assert!(
                input::parse(LAND_REBASE, &invalid, format, incarnation()).is_err(),
                "{field}"
            );
        }
        let mut raw = original;
        raw.remove("source_reference");
        raw.insert(
            "source_reference_hex".into(),
            text("726566732f68656164732fff"),
        );
        let (_, Command::RebaseLanding { command, .. }) =
            input::parse(LAND_REBASE, &raw, format, incarnation()).unwrap()
        else {
            panic!()
        };
        assert_eq!(command.merge.source_ref.as_bytes(), b"refs/heads/\xff");
        raw.insert("source_reference".into(), text("refs/heads/topic"));
        assert!(input::parse(LAND_REBASE, &raw, format, incarnation()).is_err());
    }
}

#[test]
fn squash_uses_its_own_typed_command_and_rejects_unbound_guards_or_method_overrides() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let original = args(LAND_SQUASH, format);
        let parsed = parse_squash_landing(&original, format, incarnation()).unwrap();
        assert_eq!(parsed.number.get(), 1);
        assert_eq!(parsed.expected_version.get(), 2);
        assert_eq!(parsed.pull_request.get(), 7);
        assert_eq!(parsed.expected_pull_request_version.get(), 3);
        assert_eq!(parsed.expected_policy_epoch.get(), 4);
        assert_eq!(parsed.merge.merge_commit.algorithm(), format);
        let two_parent = parse_candidate_landing(&original, format, incarnation()).unwrap();
        assert_eq!(parsed.merge, two_parent.merge);
        for field in original
            .keys()
            .filter(|field| field.as_str() != "bundle_hex_chunks")
        {
            let mut missing = original.clone();
            missing.remove(field);
            assert!(
                parse_squash_landing(&missing, format, incarnation()).is_err(),
                "missing {field}"
            );
        }
        for field in [
            "method",
            "principal",
            "force",
            "checks",
            "required_reviewers",
            "refresh",
        ] {
            let mut extra = original.clone();
            extra.insert(field.into(), text("squash"));
            assert_eq!(
                parse_squash_landing(&extra, format, incarnation())
                    .unwrap_err()
                    .code,
                "unknown_argument"
            );
        }
        for (field, value) in [
            ("expected_version", text((u64::MAX - 1).to_string())),
            ("expected_pull_request_version", text(u64::MAX.to_string())),
            ("expected_policy_epoch", text("0")),
            ("object_format", text("invalid")),
            ("expected_incarnation", text("ef".repeat(16))),
            ("candidate_commit", original["expected_source"].clone()),
            ("candidate_commit", original["merge_base"].clone()),
            ("source_reference", original["target_reference"].clone()),
            (
                "bundle_hex_chunks",
                Value::Array(vec![text("ab".repeat(8193))]),
            ),
            ("bundle_hex_chunks", Value::Array(vec![text("ab"); 4])),
            ("bundle_hex_chunks", Value::Array(vec![text("aB")])),
        ] {
            let mut invalid = original.clone();
            invalid.insert(field.into(), value);
            assert!(
                parse_squash_landing(&invalid, format, incarnation()).is_err(),
                "{field}"
            );
        }
        for chunks in [None, Some(Value::Array(vec![]))] {
            let mut recovery = original.clone();
            recovery.remove("bundle_hex_chunks");
            if let Some(chunks) = chunks {
                recovery.insert("bundle_hex_chunks".into(), chunks);
            }
            let (_, Command::SquashLanding { command, bundle }) =
                input::parse(LAND_SQUASH, &recovery, format, incarnation()).unwrap()
            else {
                panic!("squash must preserve its typed method")
            };
            assert_eq!(command, parsed);
            assert!(bundle.is_empty());
        }
    }
}
