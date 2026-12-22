//! Parser and response bounds do not grant source reads or publication.
use super::*;

fn args(format: GitHashAlgorithm) -> Object {
    let Value::Object(fields) = object([
        ("operation", text(REBASE_PREPARE)),
        ("profile", text("path-v1")),
        ("number", text("1")),
        ("expected_version", text("1")),
        ("source_reference", text("refs/heads/topic")),
        ("target_reference", text("refs/heads/main")),
        ("expected_source", text("11".repeat(format.digest_len()))),
        ("expected_target", text("22".repeat(format.digest_len()))),
        ("upstream", text("33".repeat(format.digest_len()))),
        ("policy_epoch", text("1")),
        ("empty", text("stop")),
        ("committer", text("Committer <committer@example.invalid>")),
        ("timestamp", text("2")),
    ]) else {
        unreachable!()
    };
    fields
}

#[test]
fn exact_pr_rebase_parser_requires_explicit_policy_and_never_accepts_publication_authority() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let valid = args(format);
        let parsed = parse(&valid, format).unwrap();
        assert_eq!(parsed.limits.max_commits, MAX_COMMITS);
        assert_eq!(parsed.merge_profile, ReplayProfile::BuiltinAttributesV1);
        for field in valid.keys() {
            let mut bad = valid.clone();
            bad.remove(field);
            assert!(parse(&bad, format).is_err(), "{field}");
        }
        for field in [
            "principal",
            "idempotency_key",
            "bundle_path",
            "force",
            "author",
            "message_hex",
            "resolutions",
        ] {
            let mut bad = valid.clone();
            bad.insert(field.into(), text("injected"));
            assert!(parse(&bad, format).is_err(), "{field}");
        }
        for (field, value) in [
            ("max_commits", json::number(257)),
            ("max_edges", json::number(0)),
            ("max_preparation_bytes", json::number(1_048_577)),
            ("profile", text("linear-v1")),
            ("empty", text("guess")),
            ("committer", text("bad\nidentity")),
            ("upstream", valid["expected_source"].clone()),
            ("target_reference", valid["source_reference"].clone()),
        ] {
            let mut bad = valid.clone();
            bad.insert(field.into(), value);
            assert!(parse(&bad, format).is_err(), "{field}");
        }
        for empty in ["stop", "drop", "keep"] {
            let mut permitted = valid.clone();
            permitted.insert("empty".into(), text(empty));
            assert!(parse(&permitted, format).is_ok());
        }
    }
}

#[test]
fn explicit_replay_algorithm_is_closed_optional_and_absent_from_inspection() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for mut input in [args(format), resolution_args(format)] {
            for (name, expected) in [
                ("builtin-attributes-v1", ReplayProfile::BuiltinAttributesV1),
                ("path-merge-v1", ReplayProfile::PathMergeV1),
                ("exact-renames-v1", ReplayProfile::ExactRenamesV1),
            ] {
                input.insert("merge_profile".into(), text(name));
                assert_eq!(parse(&input, format).unwrap().merge_profile, expected);
            }
            for invalid in [
                text(""),
                text("builtin-attributes-v2"),
                text("recursive-path-merge-v1"),
                Value::Bool(true),
                Value::Null,
            ] {
                input.insert("merge_profile".into(), invalid);
                assert!(parse(&input, format).is_err());
            }
        }
    }
    for operation in [REBASE_PREPARE, REBASE_RESOLVE] {
        let descriptor = schema(operation);
        let fields = descriptor.object().unwrap();
        let properties = fields["properties"].object().unwrap();
        let profile = properties["merge_profile"].object().unwrap();
        assert_eq!(
            profile["enum"],
            Value::Array(vec![
                text("builtin-attributes-v1"),
                text("path-merge-v1"),
                text("exact-renames-v1")
            ])
        );
        let Value::Array(required) = &fields["required"] else {
            panic!()
        };
        assert!(!required.contains(&text("merge_profile")));
    }
    assert!(
        !schema(REBASE_INSPECT).object().unwrap()["properties"]
            .object()
            .unwrap()
            .contains_key("merge_profile")
    );
}

fn resolution_args(format: GitHashAlgorithm) -> Object {
    let mut input = args(format);
    input.insert("operation".into(), text(REBASE_RESOLVE));
    input.insert(
        "expected_head".into(),
        text(format!("alg:2:{}", "07".repeat(32))),
    );
    input.insert(
        "resolutions".into(),
        Value::Array(vec![object([
            ("original", input["expected_source"].clone()),
            (
                "paths",
                Value::Array(vec![object([
                    ("path_hex", text(hex(b"README"))),
                    ("choice", text("theirs")),
                ])]),
            ),
        ])]),
    );
    input
}

#[test]
fn resolution_reuses_the_bounded_original_commit_grammar_and_requires_an_exact_head() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let valid = resolution_args(format);
        let parsed = parse(&valid, format).unwrap();
        assert_eq!(parsed.operation(), REBASE_RESOLVE);
        assert!(parsed.selection.expected_head.is_some());
        let recipes = parsed.resolutions.unwrap();
        assert_eq!(recipes.len(), 1);
        assert_eq!(recipes[0].paths[0].path, b"README");
        for field in ["expected_head", "resolutions"] {
            let mut bad = valid.clone();
            bad.remove(field);
            assert!(parse(&bad, format).is_err());
        }
        let mut bad = valid.clone();
        bad.insert("resolutions".into(), Value::Array(Vec::new()));
        assert!(parse(&bad, format).is_err());
        let mut bad = valid.clone();
        bad.insert("operation".into(), text(REBASE_PREPARE));
        assert!(parse(&bad, format).is_err());
        let Value::Array(recipes) = &valid["resolutions"] else {
            panic!()
        };
        let mut bad = valid.clone();
        bad.insert(
            "resolutions".into(),
            Value::Array(vec![recipes[0].clone(), recipes[0].clone()]),
        );
        assert!(parse(&bad, format).is_err());
        let mut file = recipes[0].object().unwrap().clone();
        file.insert(
            "paths".into(),
            Value::Array(vec![object([
                ("path_hex", text(hex(b"README"))),
                ("choice", text("file")),
                ("mode", text("100644")),
                (
                    "bytes_hex_chunks",
                    Value::Array(vec![text("61".repeat(8 * 1024)); 3]),
                ),
            ])]),
        );
        let mut bad = valid.clone();
        bad.insert(
            "resolutions".into(),
            Value::Array(vec![Value::Object(file)]),
        );
        assert_eq!(
            parse(&bad, format).unwrap_err().code,
            "resolution_byte_limit"
        );
        let schema = schema(REBASE_RESOLVE);
        let fields = schema.object().unwrap();
        let Value::Array(required) = &fields["required"] else {
            panic!()
        };
        assert!(required.contains(&text("expected_head")));
        assert!(required.contains(&text("resolutions")));
    }
}

#[test]
fn rebase_discovery_is_closed_and_output_requires_live_bounded_work() {
    for operation in [REBASE_PREPARE, REBASE_RESOLVE, REBASE_INSPECT] {
        let descriptor = schema(operation);
        let fields = descriptor.object().unwrap();
        assert_eq!(fields["additionalProperties"], Value::Bool(false));
        let properties = fields["properties"].object().unwrap();
        for forbidden in [
            "principal",
            "bundle_path",
            "paths_hex",
            "comparison",
            "force",
        ] {
            assert!(!properties.contains_key(forbidden));
        }
    }
    assert_eq!(
        bounded(Value::Null, &mut || false).unwrap_err().code,
        "rebase_cancelled"
    );
    assert_eq!(
        bounded(text("x".repeat(MAX_RESULT_BYTES)), &mut || true)
            .unwrap_err()
            .code,
        "rebase_result_limit"
    );
    assert_eq!(bounded(Value::Null, &mut || true).unwrap(), Value::Null);
}

#[test]
fn pr_rebase_preserves_direct_and_wrapped_work_refusals() {
    use fgit_admission::ProjectionFailure;
    use fgit_node::RebasePreparationRefusal;
    use fgit_pack::{PackError, PackWriteError};
    use fgit_types::RefusalCode;

    for wrapped in [false, true] {
        for (error, expected) in [
            (
                PackWriteError::OutputLimit {
                    attempted: 2,
                    limit: 1,
                },
                "resource_limit",
            ),
            (
                PackWriteError::Pack(PackError::DeadlineExceeded),
                "rebase_cancelled",
            ),
            (
                PackWriteError::Pack(PackError::TrailerChecksumMismatch),
                "pull_preparation_failed",
            ),
            (
                PackWriteError::TemporaryReadRefused,
                "pull_preparation_failed",
            ),
        ] {
            let error = if wrapped {
                NodeWorkspaceRefusal::RebasePreparation(Box::new(RebasePreparationRefusal::Pack(
                    Box::new(error),
                )))
            } else {
                NodeWorkspaceRefusal::MergePack(Box::new(error))
            };
            let public = preparation_error(error, true);
            assert_eq!(public.code, expected);
            assert!(!public.invalid);
        }
    }
    for (error, expected) in [
        (
            NodeWorkspaceRefusal::Cancelled { exhaustion: None },
            "rebase_cancelled",
        ),
        (
            NodeWorkspaceRefusal::MergeValidation(ProjectionFailure::Unavailable(
                RefusalCode::CancellationInProgress,
            )),
            "rebase_cancelled",
        ),
        (
            NodeWorkspaceRefusal::RebasePreparation(Box::new(
                RebasePreparationRefusal::SnapshotMoved,
            )),
            "pull_subject_moved",
        ),
        (
            NodeWorkspaceRefusal::RebasePreparation(Box::new(RebasePreparationRefusal::TipMoved)),
            "pull_subject_moved",
        ),
    ] {
        assert_eq!(preparation_error(error, true).code, expected);
    }
    assert_eq!(
        preparation_error(NodeWorkspaceRefusal::StaleWorkspaceBase, false).code,
        "rebase_cancelled",
    );
}
