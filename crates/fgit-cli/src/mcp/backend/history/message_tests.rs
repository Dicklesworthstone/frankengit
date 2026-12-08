use super::*;
use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_forge::history::{HistoryCommit, HistoryPage};

#[path = "message_integration_tests.rs"]
mod integration;

fn args() -> Object {
    object([
        ("reference", text("refs/heads/main")),
        ("message_contains", text("fix")),
    ])
    .object()
    .unwrap()
    .clone()
}

#[test]
fn message_queries_are_literal_bounded_and_incompatible_modes_refuse() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let query = parse(&args(), false, format).unwrap();
        assert_eq!(query.message.as_deref(), Some(b"fix".as_slice()));
        assert!(parse(&args(), true, format).is_err());
        for (field, values) in [
            (
                "message_contains",
                vec![
                    text(""),
                    text("a".repeat(4097)),
                    text("é".repeat(2049)),
                    json::number(1),
                    Value::Null,
                ],
            ),
            ("message_contains_hex", vec![text("66"), text("")]),
            ("path_hex", vec![text("61"), Value::Null]),
            ("first_parent", vec![Value::Bool(false)]),
            ("cursor", vec![text("fgfp1/invalid")]),
            ("after", vec![text("1")]),
        ] {
            for value in values {
                let mut bad = args();
                bad.insert(field.into(), value);
                assert!(parse(&bad, false, format).is_err(), "{bad:?}");
            }
        }
        let mut raw = args();
        raw.remove("message_contains");
        for value in ["ff00", &"61".repeat(4096)] {
            raw.insert("message_contains_hex".into(), text(value));
            assert_eq!(
                parse(&raw, false, format).unwrap().message.unwrap(),
                unhex(value, 4096).unwrap()
            );
        }
        for value in ["", "FF", "f", "gg", &"61".repeat(4097)] {
            raw.insert("message_contains_hex".into(), text(value));
            assert!(parse(&raw, false, format).is_err());
        }
        let mut boundary = args();
        boundary.insert("message_contains".into(), text("a".repeat(4096)));
        assert!(parse(&boundary, false, format).is_ok());
        let mut pinned = args();
        pinned.insert("after".into(), text("1"));
        pinned.insert(
            "expected_head".into(),
            text(format!("alg:1:{}", "ab".repeat(32))),
        );
        assert_eq!(parse(&pinned, false, format).unwrap().after, 1);
    }
}

#[test]
fn message_output_requires_the_exact_predicate_and_echoes_lossless_selection() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let query = parse(&args(), false, format).unwrap();
        let tree = git_object_id(format, GitObjectKind::Tree, b"");
        let body = format!("tree {tree}\nauthor A <a@invalid> 1 +0000\ncommitter C <c@invalid> 1 +0000\n\nfix a bug\n").into_bytes();
        let id = git_object_id(format, GitObjectKind::Commit, &body);
        let mut page = HistoryPage {
            tip: git_object_id(format, GitObjectKind::Commit, b"later"),
            total_commits: 1,
            after: 0,
            next_after: None,
            commits: vec![HistoryCommit {
                id,
                tree,
                parents: vec![],
                body,
            }],
        };
        let output = output::log(format, &query, &page).unwrap();
        assert_eq!(output["message_contains_hex"], text("666978"));
        assert_eq!(output["message_selection"], text("byte-exact-contains-v1"));
        assert_eq!(output["total_commits_scope"], text("matching-message"));
        assert_eq!(output["path_hex"], Value::Null);
        assert_eq!(output["total_commits"], text("1"));
        // Native identity remains valid, but the requested predicate does not.
        page.commits[0].body = format!("tree {tree}\nauthor fix <fix@invalid> 1 +0000\ncommitter C <c@invalid> 1 +0000\n\nno match\n").into_bytes();
        page.commits[0].id = git_object_id(format, GitObjectKind::Commit, &page.commits[0].body);
        assert!(output::log(format, &query, &page).is_err());
        page.total_commits = 0;
        page.commits.clear();
        assert_eq!(
            output::log(format, &query, &page).unwrap()["complete"],
            Value::Bool(true)
        );
        page.next_after = Some(0);
        assert!(output::log(format, &query, &page).is_err());
        let schema = input_schema(false);
        let properties = schema.object().unwrap()["properties"].object().unwrap();
        assert!(properties.contains_key("message_contains"));
        assert!(properties.contains_key("message_contains_hex"));
        assert!(
            !input_schema(true).object().unwrap()["properties"]
                .object()
                .unwrap()
                .contains_key("message_contains")
        );
    }
}

#[test]
fn first_parent_message_windows_require_a_bounded_integer_and_a_matching_cursor() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut arguments = args();
        arguments.insert("first_parent".into(), Value::Bool(true));
        let query = parse(&arguments, false, format).unwrap();
        let options = query.first_parent_message.unwrap();
        assert_eq!(options.scan_limit, DEFAULT_MESSAGE_SCAN_LIMIT);
        assert_eq!(options.message_contains, b"fix");
        assert!(query.first_parent.is_none() && query.message.is_none());
        for invalid in [json::number(0), json::number(4097), text("1"), Value::Null] {
            arguments.insert("scan_limit".into(), invalid);
            assert!(parse(&arguments, false, format).is_err());
        }
        arguments.insert("scan_limit".into(), json::number(4096));
        assert!(parse(&arguments, false, format).is_ok());
        let mut full_dag = arguments.clone();
        full_dag.remove("first_parent");
        assert_eq!(
            parse(&full_dag, false, format).err().unwrap().code,
            "scan_limit_requires_first_parent_message"
        );
        let mut unfiltered = arguments.clone();
        unfiltered.remove("message_contains");
        assert_eq!(
            parse(&unfiltered, false, format).err().unwrap().code,
            "scan_limit_requires_first_parent_message"
        );
        assert!(parse(&arguments, true, format).is_err());
        arguments.insert("after".into(), text("0"));
        assert_eq!(
            parse(&arguments, false, format).err().unwrap().code,
            "conflicting_history_modes"
        );
        arguments.remove("after");
        arguments.insert("cursor".into(), text("fgfp1/invalid"));
        assert_eq!(
            parse(&arguments, false, format).err().unwrap().code,
            "invalid_first_parent_message_cursor"
        );
    }
}
