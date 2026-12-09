use super::*;
use fgit_forge::history::related::RelatedFile;

fn args() -> Object {
    object([
        ("reference", text("refs/heads/main")),
        ("paths_hex", Value::Array(vec![text(hex(b"seed"))])),
    ])
    .object()
    .unwrap()
    .clone()
}
fn head_id() -> RepositoryAuthorityHeadId {
    parse_head(&format!("alg:1:{}", "ab".repeat(32))).unwrap()
}
fn oid(format: GitHashAlgorithm, value: u8) -> GitOid {
    GitOid::from_hex(format, &format!("{value:02x}").repeat(format.digest_len())).unwrap()
}
fn report_query(format: GitHashAlgorithm) -> Query {
    let mut selected = args();
    selected.insert("max_commits".into(), json::number(2));
    parse(&selected, format).unwrap()
}
fn report(format: GitHashAlgorithm) -> RelatedReport {
    RelatedReport {
        tip: oid(format, 1),
        tree: oid(format, 2),
        seed_paths: vec![b"seed".to_vec()],
        files: vec![RelatedFile {
            path: b"src/\xff.rs".to_vec(),
            blob: oid(format, 3),
            mode: 0o100644,
            shared_commits: 2,
            witness_commits: vec![oid(format, 1), oid(format, 4)],
        }],
        analyzed_commits: 2,
        visited_commits: 3,
        visited_trees: 3,
        visited_tree_entries: 6,
        work_units: 12,
        history_complete: false,
        total_related_files: 1,
    }
}

#[test]
fn related_parses_raw_paths_and_refuses_ambiguous_or_unbounded_selectors() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut valid = args();
        let query = parse(&valid, format).unwrap();
        assert_eq!(query.options.max_commits, 64);
        assert_eq!(query.options.max_results, 10);
        valid.remove("reference");
        valid.insert("reference_hex".into(), text(hex(b"refs/heads/\xff")));
        valid.insert(
            "paths_hex".into(),
            Value::Array(vec![text(hex(b"src/\xff.rs")), text(hex(b"seed"))]),
        );
        let query = parse(&valid, format).unwrap();
        assert_eq!(query.reference.as_bytes(), b"refs/heads/\xff");
        assert_eq!(query.options.seed_paths[0], b"src/\xff.rs");
        let mut ambiguous = valid.clone();
        ambiguous.insert("reference".into(), text("refs/heads/main"));
        assert!(parse(&ambiguous, format).is_err());
        for key in [
            "storage",
            "principal",
            "tenant",
            "repository",
            "path_hex",
            "offset",
            "first_parent",
            "shell",
        ] {
            let mut bad = args();
            bad.insert(key.into(), text("ignored"));
            assert_eq!(parse(&bad, format).err().unwrap().code, "unknown_argument");
        }
        for (field, values) in [
            (
                "limit",
                vec![json::number(0), json::number(33), text("1"), Value::Null],
            ),
            (
                "max_commits",
                vec![
                    json::number(0),
                    json::number(101),
                    text("1"),
                    Value::Bool(true),
                ],
            ),
        ] {
            for value in values {
                let mut bad = args();
                bad.insert(field.into(), value);
                assert_eq!(
                    parse(&bad, format).err().unwrap().code,
                    "invalid_related_limit"
                );
            }
        }
        for value in [
            Value::Null,
            text(hex(b"seed")),
            Value::Array(vec![]),
            Value::Array(vec![text(hex(b"seed")); 17]),
            Value::Array(vec![json::number(1)]),
            Value::Array(vec![text("FF")]),
            Value::Array(vec![text(hex(b"../secret"))]),
            Value::Array(vec![text("")]),
        ] {
            let mut bad = args();
            bad.insert("paths_hex".into(), value);
            assert!(parse(&bad, format).is_err());
        }
        let mut pinned = args();
        pinned.insert("expected_head".into(), text(head_token(head_id())));
        pinned.insert("expected_commit".into(), text(oid(format, 1).to_string()));
        assert_eq!(
            parse(&pinned, format).unwrap().expected_head,
            Some(head_id())
        );
        pinned.insert("expected_commit".into(), text(oid(format, 0).to_string()));
        assert!(parse(&pinned, format).is_err());
    }
}

#[test]
fn related_schema_matches_the_authoritative_closed_tool_contract() {
    let schema = input_schema();
    let fields = schema.object().unwrap()["properties"].object().unwrap();
    let declared: BTreeSet<_> = fgit_schema::mcp::find_tool(NAME)
        .unwrap()
        .input_fields
        .iter()
        .map(|field| field.name)
        .collect();
    assert_eq!(
        fields.keys().map(String::as_str).collect::<BTreeSet<_>>(),
        declared
    );
    let paths = fields["paths_hex"].object().unwrap();
    assert_eq!(paths["maxItems"].unsigned(), Some(16));
    assert_eq!(
        schema.object().unwrap()["additionalProperties"],
        Value::Bool(false)
    );
}

#[test]
fn related_output_keeps_raw_paths_exact_witnesses_and_advisory_window_semantics() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut query = report_query(format);
        let report = report(format);
        let fields = output(format, &query, head_id(), &report).unwrap();
        assert_eq!(fields["profile"], text(PROFILE));
        assert_eq!(fields["advisory"], Value::Bool(true));
        assert_eq!(fields["complete"], Value::Bool(true));
        assert_eq!(fields["history_complete"], Value::Bool(false));
        assert_eq!(fields["results_truncated"], Value::Bool(false));
        assert_eq!(fields["analyzed_commits"], text("2"));
        assert_eq!(fields["visited_commits"], text("3"));
        let Value::Array(files) = &fields["files"] else {
            panic!("files");
        };
        let file = files[0].object().unwrap();
        assert_eq!(file["path_hex"], text(hex(b"src/\xff.rs")));
        assert_eq!(file["shared_commits"], text("2"));
        assert_eq!(
            file["witness_commits"],
            Value::Array(
                report.files[0]
                    .witness_commits
                    .iter()
                    .map(|id| text(id.to_string()))
                    .collect()
            )
        );
        query.options.max_results = 1;
        let mut truncated = report.clone();
        truncated.total_related_files = 3;
        assert_eq!(
            output(format, &query, head_id(), &truncated).unwrap()["results_truncated"],
            Value::Bool(true)
        );
        query.expected_commit = Some(oid(format, 5));
        assert_eq!(
            output(format, &query, head_id(), &report).unwrap_err().code,
            "source_commit_moved"
        );
        query.expected_commit = Some(report.tip);
        query.expected_head = Some(parse_head(&format!("alg:1:{}", "cd".repeat(32))).unwrap());
        assert_eq!(
            output(format, &query, head_id(), &report).unwrap_err().code,
            "snapshot_moved"
        );
    }
}

#[test]
fn malformed_related_reports_cannot_be_disclosed_as_valid_recommendations() {
    let format = GitHashAlgorithm::Sha256;
    let mut query = report_query(format);
    let valid = report(format);
    assert!(output(format, &query, head_id(), &valid).is_ok());
    let mutations: [fn(&mut RelatedReport); 12] = [
        |r| r.seed_paths[0] = b"other".to_vec(),
        |r| r.files[0].shared_commits += 1,
        |r| r.files[0].mode = 0o120000,
        |r| r.files[0].path = b"seed".to_vec(),
        |r| r.files[0].path = b"../secret".to_vec(),
        |r| r.files[0].witness_commits[1] = r.files[0].witness_commits[0],
        |r| r.visited_commits = 4,
        |r| r.analyzed_commits = 0,
        |r| r.total_related_files = 0,
        |r| r.history_complete = true,
        |r| r.visited_commits -= 1,
        |r| r.work_units = 0,
    ];
    for mutate in mutations {
        let mut bad = valid.clone();
        mutate(&mut bad);
        assert_eq!(
            output(format, &query, head_id(), &bad).unwrap_err().code,
            "invalid_related_report"
        );
    }
    let mut complete = valid.clone();
    complete.history_complete = true;
    complete.visited_commits = complete.analyzed_commits;
    assert!(output(format, &query, head_id(), &complete).is_ok());
    query.options.max_commits = 3;
    assert!(output(format, &query, head_id(), &valid).is_err());
    assert!(output(format, &query, head_id(), &complete).is_ok());
}
