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
        vec!["--message-contains", "fix", "--first-parent"],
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
