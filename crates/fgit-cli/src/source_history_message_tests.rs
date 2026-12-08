use super::*;
use fgit_crypto::{GitObjectKind, git_object_id};

fn args(extra: &[&str]) -> Vec<String> {
    let mut values = vec![
        "node".into(),
        "11".repeat(16),
        "22".repeat(16),
        "refs/heads/main".into(),
        "--trusted-local".into(),
    ];
    values.extend(extra.iter().map(|value| (*value).to_owned()));
    values
}

#[test]
fn message_arguments_preserve_literal_and_raw_bytes_and_refuse_unsupported_combinations() {
    for (flag, value, bytes) in [
        (
            "--message-contains",
            "--literal.*",
            b"--literal.*".as_slice(),
        ),
        ("--message-contains-hex", "0aff00", b"\n\xff\0"),
    ] {
        let options = parse(&args(&[flag, value]), false).unwrap();
        let Query::MessageLog(query) = options.query else {
            panic!("message query")
        };
        assert_eq!(query.message_contains, bytes);
        assert!(parse(&args(&[flag, value]), true).is_err());
    }
    for extra in [
        vec!["--message-contains", ""],
        vec!["--message-contains-hex", ""],
        vec!["--message-contains-hex", "FF"],
        vec!["--message-contains-hex", "f"],
        vec!["--message-contains", "fix", "--message-contains-hex", "66"],
        vec!["--message-contains", "fix", "--message-contains", "fix"],
        vec!["--message-contains", "fix", "--path", "src"],
        vec!["--message-contains", "fix", "--path-hex", "61"],
        vec![
            "--message-contains",
            "fix",
            "--first-parent",
            "--after",
            "0",
        ],
        vec!["--message-contains", "fix", "--scan-limit", "2"],
        vec!["--first-parent", "--scan-limit", "2"],
        vec![
            "--first-parent",
            "--message-contains",
            "fix",
            "--scan-limit",
            "4097",
        ],
        vec!["--message-contains", "fix", "--cursor", "bad"],
        vec!["--message-contains", "fix", "--after", "1"],
        vec![
            "--message-contains",
            "fix",
            "--max-metadata-bytes",
            "4194305",
        ],
    ] {
        assert!(parse(&args(&extra), false).is_err(), "{extra:?}");
    }
    assert!(parse(&args(&["--message-contains", &"a".repeat(4097)]), false).is_err());
    assert!(parse(&args(&["--message-contains", &"é".repeat(2049)]), false).is_err());
    let input = args(&[
        "--message-contains",
        "fix",
        "--after",
        "1",
        "--expected-head",
        &format!("alg:1:{}", "ab".repeat(32)),
        "--max-metadata-bytes",
        "1024",
    ]);
    let Query::MessageLog(query) = parse(&input, false).unwrap().query else {
        panic!("message query")
    };
    assert_eq!(query.log.after, 1);
    assert_eq!(query.log.limits.max_metadata_bytes, 1024);
}

#[test]
fn message_reports_identify_query_and_match_scope_and_refuse_nonmatching_rows() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let options = parse(
            &args(&[
                "--object-format",
                format.as_str(),
                "--message-contains-hex",
                "6669780aff",
            ]),
            false,
        )
        .unwrap();
        let tree = git_object_id(format, GitObjectKind::Tree, b"");
        let body = [
            format!(
                "tree {tree}\nauthor A <a@invalid> 1 +0000\ncommitter C <c@invalid> 1 +0000\n\n"
            )
            .into_bytes(),
            b"fix\n\xff".to_vec(),
        ]
        .concat();
        let id = git_object_id(format, GitObjectKind::Commit, &body);
        let head = parse_head(&format!("alg:1:{}", "ab".repeat(32))).unwrap();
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
        let output = render_log(&options, head, &page).unwrap();
        assert!(output.contains("\"scope\":\"matching_message\""));
        assert!(output.contains("\"message_contains_hex\":\"6669780aff\""));
        assert!(output.contains("\"message_selection\":\"byte-exact-contains-v1\""));
        assert!(output.contains("\"body_text\":null"));
        page.commits[0].body = b"author fix\n\xff\n\nno match".to_vec();
        assert!(render_log(&options, head, &page).is_err());
        page.total_commits = 0;
        page.commits.clear();
        assert!(render_log(&options, head, &page).is_ok());
        page.next_after = Some(1);
        assert!(render_log(&options, head, &page).is_err());
    }
}

#[test]
fn recent_message_cli_renders_sparse_pages_and_accepts_only_same_literal_continuations() {
    use fgit_crypto::sha256_digest;
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let select = |flag: &str, literal: &str, cursor: Option<&str>| {
            let mut args = args(&[
                "--object-format",
                format.as_str(),
                "--first-parent",
                flag,
                literal,
                "--limit",
                "1",
                "--scan-limit",
                "2",
            ]);
            if let Some(cursor) = cursor {
                args.extend(["--cursor".to_owned(), cursor.to_owned()]);
            }
            parse(&args, false)
        };
        let options = select("--message-contains-hex", "ff00", None).unwrap();
        let head = parse_head(&format!("alg:1:{}", "ab".repeat(32))).unwrap();
        let tip = git_object_id(format, GitObjectKind::Commit, b"source tip");
        let mut page = FirstParentMessagePage {
            tip,
            message_sha256: sha256_digest(b"\xff\0"),
            after: 0,
            next_after: Some(2),
            root_reached: false,
            commits: vec![],
            visited_commits: 2,
            visited_parent_edges: 2,
            metadata_bytes: 300,
        };
        let report = first_parent_message::render(&options, head, &page).unwrap();
        for field in [
            r#""profile":"first-parent-message-prefix-v1""#,
            r#""stop_reason":"scan_limit""#,
            r#""message_contains_hex":"ff00""#,
            r#""scanned_commits":2"#,
            r#""commits":[]"#,
        ] {
            assert!(report.contains(field), "{report}");
        }
        assert!(!report.contains("total_commits"));
        let cursor = page.continuation(head, &options.reference).unwrap();
        assert!(select("--message-contains-hex", "ff00", Some(&cursor.encode())).is_ok());
        assert!(select("--message-contains", "different", Some(&cursor.encode())).is_err());
        assert!(
            select(
                "--message-contains-hex",
                "ff00",
                Some(&cursor.position.encode())
            )
            .is_err()
        );
        assert!(select("--message-contains", "--case-sensitive LITERAL", None).is_ok());
        page.next_after = None;
        assert!(first_parent_message::render(&options, head, &page).is_err());
    }
}
