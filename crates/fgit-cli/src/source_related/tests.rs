use super::*;
use fgit_forge::history::related::RelatedFile;
use fgit_schema::json::{self, Value};

fn args(extra: &[&str]) -> Vec<String> {
    [
        "unused-node",
        &"11".repeat(16),
        &"22".repeat(16),
        "--trusted-local",
        "--ref",
        "refs/heads/main",
    ]
    .into_iter()
    .chain(extra.iter().copied())
    .map(str::to_owned)
    .collect()
}
fn head() -> RepositoryAuthorityHeadId {
    parse_head(&format!("alg:1:{}", "ab".repeat(32))).unwrap()
}
fn oid(format: GitHashAlgorithm, value: u8) -> GitOid {
    GitOid::from_hex(format, &format!("{value:02x}").repeat(format.digest_len())).unwrap()
}
fn report(format: GitHashAlgorithm) -> RelatedReport {
    RelatedReport {
        tip: oid(format, 1),
        tree: oid(format, 2),
        seed_paths: vec![b"seed".to_vec()],
        files: vec![RelatedFile {
            path: b"src/\xff.rs".to_vec(),
            blob: oid(format, 3),
            mode: 0o100755,
            shared_commits: 2,
            witness_commits: vec![oid(format, 1), oid(format, 4)],
        }],
        analyzed_commits: 2,
        visited_commits: 3,
        visited_trees: 3,
        visited_tree_entries: 6,
        work_units: 12,
        history_complete: false,
        total_related_files: 3,
    }
}

#[test]
fn related_arguments_preserve_repeated_raw_seeds_and_pin_aliases() {
    let raw = hex(b"src/\xff.rs");
    let options = parse(&args(&[
        "--path",
        "seed",
        "--path-hex",
        &raw,
        "--path",
        "seed",
    ]))
    .unwrap();
    assert_eq!(
        options.query.seed_paths,
        vec![b"seed".to_vec(), b"src/\xff.rs".to_vec(), b"seed".to_vec()]
    );
    assert_eq!(options.query.max_commits, 64);
    assert_eq!(options.query.max_results, 10);
    for selector in ["--head", "--expected-head"] {
        let options = parse(&args(&[
            "--path",
            "seed",
            selector,
            &head_token(head()),
            "--max-commits",
            "100",
            "--limit",
            "32",
        ]))
        .unwrap();
        assert_eq!(options.head, Some(head()));
        assert_eq!(options.query.max_commits, 100);
        assert_eq!(options.query.max_results, 32);
    }
    let mut raw_ref = args(&["--path", "seed"]);
    raw_ref[4] = "--ref-hex".into();
    raw_ref[5] = hex(b"refs/heads/\xff");
    assert_eq!(
        parse(&raw_ref).unwrap().reference.as_bytes(),
        b"refs/heads/\xff"
    );
}

#[test]
fn related_refuses_ambiguous_unbounded_or_unauthorized_inputs_before_open() {
    for extra in [
        vec![],
        vec!["--path", ""],
        vec!["--path", "../outside"],
        vec!["--path", "a//b"],
        vec!["--path-hex", "FF"],
        vec!["--path-hex", "0"],
        vec!["--path", "seed", "--max-commits", "101"],
        vec!["--path", "seed", "--max-commits", "0"],
        vec!["--path", "seed", "--limit", "33"],
        vec!["--path", "seed", "--limit", "01"],
        vec!["--path", "seed", "--limit"],
        vec![
            "--path",
            "seed",
            "--ref-hex",
            "726566732f68656164732f6d61696e",
        ],
        vec!["--path", "seed", "--first-parent"],
        vec!["--path", "seed", "--trusted-local"],
    ] {
        assert!(parse(&args(&extra)).is_err(), "{extra:?}");
    }
    let mut bad = args(&["--path", "seed"]);
    bad.remove(3);
    assert!(parse(&bad).is_err());
    let mut excessive = args(&[]);
    for _ in 0..17 {
        excessive.extend(["--path".into(), "seed".into()]);
    }
    assert!(parse(&excessive).is_err());
    assert!(
        parse(&args(&[
            "--path",
            "seed",
            "--head",
            &head_token(head()),
            "--expected-head",
            &head_token(head())
        ]))
        .is_err()
    );
}

#[test]
fn related_output_preserves_native_witnesses_and_distinguishes_two_truncation_kinds() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let options = parse(&args(&[
            "--path",
            "seed",
            "--object-format",
            format.as_str(),
            "--limit",
            "1",
            "--max-commits",
            "2",
        ]))
        .unwrap();
        let report = report(format);
        let encoded = render(&options, head(), &report).unwrap();
        let value = json::parse(encoded.as_bytes()).unwrap();
        let fields = value.object().unwrap();
        assert_eq!(fields["profile"].text(), Some(PROFILE));
        assert_eq!(fields["history_complete"], Value::Bool(false));
        assert_eq!(fields["results_truncated"], Value::Bool(true));
        assert_eq!(fields["advisory"], Value::Bool(true));
        assert_eq!(fields["node_closed"], Value::Bool(true));
        assert_eq!(fields["analyzed_commits"].unsigned(), Some(2));
        assert_eq!(fields["visited_commits"].unsigned(), Some(3));
        let Value::Array(files) = &fields["files"] else {
            panic!("files");
        };
        let file = files[0].object().unwrap();
        assert_eq!(file["path_hex"].text(), Some(hex(b"src/\xff.rs").as_str()));
        assert_eq!(file["mode"].text(), Some("100755"));
        assert_eq!(
            file["witness_commits"],
            Value::Array(
                report.files[0]
                    .witness_commits
                    .iter()
                    .map(|id| json::text(id.to_string()))
                    .collect()
            )
        );

        let changes: [fn(&mut RelatedReport); 8] = [
            |r| r.seed_paths = vec![b"different".to_vec()],
            |r| r.files[0].shared_commits += 1,
            |r| r.history_complete = true,
            |r| r.visited_commits -= 1,
            |r| r.files[0].mode = 0o120000,
            |r| r.files[0].path = b"seed".to_vec(),
            |r| r.files[0].path = b"../outside".to_vec(),
            |r| r.files[0].witness_commits[1] = r.files[0].witness_commits[0],
        ];
        for change in changes {
            let mut invalid = report.clone();
            change(&mut invalid);
            assert!(render(&options, head(), &invalid).is_err());
        }
        let mut complete = report.clone();
        complete.history_complete = true;
        complete.visited_commits = complete.analyzed_commits;
        assert!(render(&options, head(), &complete).is_ok());
        let mut larger_window = options;
        larger_window.query.max_commits = 3;
        assert!(render(&larger_window, head(), &report).is_err());
        assert!(render(&larger_window, head(), &complete).is_ok());
    }
}

#[test]
fn related_output_propagates_write_failure() {
    struct Broken;
    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("closed output"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    assert!(
        emit(&mut Broken, "result")
            .unwrap_err()
            .contains("output incomplete")
    );
}
