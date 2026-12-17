use super::*;
use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_forge::history::HistoryCommit;
use fgit_forge::history::first_parent::path::FirstParentPathPage;

fn args() -> Object {
    object([
        ("reference", text("refs/heads/main")),
        ("first_parent", Value::Bool(true)),
        ("path_hex", text(hex(b"file"))),
        ("limit", json::number(2)),
    ])
    .object()
    .unwrap()
    .clone()
}

fn head() -> RepositoryAuthorityHeadId {
    parse_head(&format!("alg:1:{}", "ab".repeat(32))).unwrap()
}

fn cursor(format: GitHashAlgorithm) -> FirstParentPathCursor {
    FirstParentPathCursor {
        source_head: head(),
        reference: RefName::try_new(b"refs/heads/main").unwrap(),
        tip: GitOid::from_hex(format, &"12".repeat(format.digest_len())).unwrap(),
        path: b"file".to_vec(),
        after: 2,
    }
}

#[test]
fn parsing_selects_path_prefix_without_changing_default_path_or_first_parent_modes() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let valid = args();
        let parsed = parse(&valid, false, format).unwrap();
        let options = parsed.first_parent_path.unwrap();
        assert_eq!(options.path, b"file");
        assert_eq!(options.limit, 2);
        assert_eq!(options.limits.max_metadata_bytes, MAX_METADATA_BYTES);
        assert!(
            parsed.first_parent.is_none() && parsed.log_path.is_none() && parsed.path.is_none()
        );
        let mut unfiltered = valid.clone();
        unfiltered.remove("path_hex");
        let parsed = parse(&unfiltered, false, format).unwrap();
        assert!(parsed.first_parent.is_some() && parsed.first_parent_path.is_none());
        let mut whole = valid.clone();
        whole.remove("first_parent");
        let parsed = parse(&whole, false, format).unwrap();
        assert_eq!(parsed.log_path, Some(b"file".to_vec()));
        assert!(parsed.first_parent.is_none() && parsed.first_parent_path.is_none());
        for (name, value) in [
            ("after", text("0")),
            ("message_contains", text("literal")),
            ("message_contains_hex", text("61")),
        ] {
            let mut bad = valid.clone();
            bad.insert(name.into(), value);
            assert_eq!(
                parse(&bad, false, format).err().unwrap().code,
                "conflicting_history_modes"
            );
        }
        for value in [
            Value::Null,
            Value::Bool(true),
            text(""),
            text("2e2e2f66696c65"),
            text("6F"),
            text("61".repeat(4097)),
        ] {
            let mut bad = valid.clone();
            bad.insert("path_hex".into(), value);
            assert!(parse(&bad, false, format).is_err());
        }
        assert!(
            parse(&valid, true, format).is_err(),
            "blame retains its own profile"
        );
        let mut reduced = valid;
        reduced.insert("max_commits".into(), json::number(3));
        assert_eq!(
            parse(&reduced, false, format)
                .unwrap()
                .first_parent_path
                .unwrap()
                .limits
                .max_commits,
            3
        );
    }
}

#[test]
fn cursor_rebinding_or_dialect_mixing_refuses_before_native_source_access() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let cursor = cursor(format);
        let mut valid = args();
        valid.insert("cursor".into(), text(cursor.encode()));
        let parsed = parse(&valid, false, format).unwrap();
        assert_eq!(parsed.after, 2);
        assert_eq!(
            parsed.first_parent_path.unwrap().cursor,
            Some(cursor.clone())
        );
        assert!(parsed.expected_head.is_none());
        valid.insert("expected_head".into(), text(head_token(head())));
        valid.insert("expected_commit".into(), text(cursor.tip.to_string()));
        assert!(parse(&valid, false, format).is_ok());
        for (name, value, code) in [
            (
                "path_hex",
                text(hex(b"other")),
                "invalid_first_parent_path_cursor",
            ),
            (
                "reference",
                text("refs/heads/other"),
                "invalid_first_parent_path_cursor",
            ),
            (
                "expected_head",
                text(format!("alg:1:{}", "cd".repeat(32))),
                "cursor_head_mismatch",
            ),
            (
                "expected_commit",
                text("34".repeat(format.digest_len())),
                "cursor_commit_mismatch",
            ),
            ("max_commits", json::number(1), "invalid_history_options"),
        ] {
            let mut bad = valid.clone();
            bad.insert(name.into(), value);
            assert_eq!(
                parse(&bad, false, format).err().unwrap().code,
                code,
                "{name}"
            );
        }
        let old = FirstParentCursor {
            source_head: cursor.source_head,
            reference: cursor.reference.clone(),
            tip: cursor.tip,
            after: cursor.after,
        };
        let mut bad = valid.clone();
        bad.insert("cursor".into(), text(old.encode()));
        assert_eq!(
            parse(&bad, false, format).err().unwrap().code,
            "invalid_first_parent_path_cursor"
        );
        bad = valid.clone();
        bad.remove("path_hex");
        assert_eq!(
            parse(&bad, false, format).err().unwrap().code,
            "invalid_first_parent_cursor"
        );
        for token in [
            format!("{}/extra", cursor.encode()),
            cursor.encode().replacen("fgfpp1/", "fgfpp2/", 1),
            cursor
                .encode()
                .rsplit_once('/')
                .map(|(prefix, _)| format!("{prefix}/02"))
                .unwrap(),
            "x".repeat(MAX_FIRST_PARENT_PATH_CURSOR_BYTES + 1),
        ] {
            let mut bad = valid.clone();
            bad.insert("cursor".into(), text(token));
            assert_eq!(
                parse(&bad, false, format).err().unwrap().code,
                "invalid_first_parent_path_cursor"
            );
        }
    }
}

#[test]
fn schema_and_parser_accept_raw_maximum_paths_with_a_bounded_cursor() {
    let mut selected = cursor(GitHashAlgorithm::Sha256);
    selected.path = vec![0xff; 4096];
    selected.reference = RefName::try_new(b"refs/heads/\xff").unwrap();
    let token = selected.encode();
    assert!(token.len() > 8192 && token.len() <= MAX_FIRST_PARENT_PATH_CURSOR_BYTES);
    let mut valid = args();
    valid.remove("reference");
    valid.insert(
        "reference_hex".into(),
        text(hex(selected.reference.as_bytes())),
    );
    valid.insert("path_hex".into(), text(hex(&selected.path)));
    valid.insert("cursor".into(), text(token));
    let parsed = parse(&valid, false, GitHashAlgorithm::Sha256).unwrap();
    assert_eq!(parsed.first_parent_path.unwrap().cursor, Some(selected));
    let schema = input_schema(false);
    let properties = schema.object().unwrap()["properties"].object().unwrap();
    let cursor_schema = properties["cursor"].object().unwrap();
    assert_eq!(
        cursor_schema["maxLength"].unsigned(),
        Some(MAX_FIRST_PARENT_PATH_CURSOR_BYTES as u64)
    );
    assert_eq!(
        cursor_schema["pattern"].text(),
        Some("^(?:fgfp1|fgfpp1|fgfpm1)/")
    );
    assert_eq!(
        schema.object().unwrap()["additionalProperties"],
        Value::Bool(false)
    );
}

fn chain(format: GitHashAlgorithm) -> Vec<HistoryCommit> {
    let mut rows = Vec::<HistoryCommit>::new();
    for n in 0..4 {
        let tree = git_object_id(
            format,
            GitObjectKind::Tree,
            if n < 2 { b"old" } else { b"new" },
        );
        let parents: Vec<_> = rows.last().map(|row| vec![row.id]).unwrap_or_default();
        let mut body = format!("tree {tree}\n");
        for parent in &parents {
            let _ = std::fmt::Write::write_fmt(&mut body, format_args!("parent {parent}\n"));
        }
        let _ = std::fmt::Write::write_fmt(
            &mut body,
            format_args!(
                "author A <a@invalid> 1 +0000\ncommitter C <c@invalid> 1 +0000\n\ncommit {n}\n"
            ),
        );
        let body = body.into_bytes();
        rows.push(HistoryCommit {
            id: git_object_id(format, GitObjectKind::Commit, &body),
            tree,
            parents,
            body,
        });
    }
    rows
}

fn page(format: GitHashAlgorithm, partial: bool) -> FirstParentPathPage {
    let rows = chain(format);
    FirstParentPathPage {
        tip: rows[3].id,
        path: b"file".to_vec(),
        after: 0,
        next_after: partial.then_some(2),
        root_reached: !partial,
        commits: if partial {
            vec![rows[2].clone()]
        } else {
            vec![rows[2].clone(), rows[0].clone()]
        },
        visited_commits: if partial { 3 } else { 4 },
        visited_parent_edges: 3,
        metadata_bytes: rows
            .iter()
            .skip(usize::from(partial))
            .map(|row| row.body.len())
            .sum(),
        scanned_commits: if partial { 2 } else { 4 },
        tree_entries: 2,
        cached_bytes: 256,
    }
}

#[test]
fn output_keeps_sparse_rows_separate_from_chain_progress_and_allows_empty_root_result() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut input = args();
        input.insert("limit".into(), json::number(1));
        let query = parse(&input, false, format).unwrap();
        let report = page(format, true);
        let result = output::first_parent_path(format, &query, head(), &report).unwrap();
        assert_eq!(
            result["profile"].text(),
            Some("first-parent-path-prefix-v1")
        );
        assert_eq!(
            result["path_selection"].text(),
            Some("changed-against-first-parent-v1")
        );
        assert_eq!(result["path_hex"].text(), Some("66696c65"));
        assert_eq!(result["scanned_commits"].text(), Some("2"));
        assert_eq!(result["visited_commits"].text(), Some("3"));
        assert_eq!(result["complete"], Value::Bool(true));
        assert!(!result.contains_key("total_commits") && !result.contains_key("next_after"));
        let next = FirstParentPathCursor::decode(result["next_cursor"].text().unwrap()).unwrap();
        assert_eq!(next.after, 2);
        assert_eq!(next.path, b"file");
        input.insert("cursor".into(), text(next.encode()));
        let continued = parse(&input, false, format).unwrap();
        let mut last = page(format, false);
        last.after = 2;
        last.scanned_commits = 2;
        last.commits.remove(0);
        let result = output::first_parent_path(format, &continued, head(), &last).unwrap();
        assert_eq!(result["root_reached"], Value::Bool(true));
        assert_eq!(result["next_cursor"], Value::Null);
        let whole = parse(&args(), false, format).unwrap();
        let mut all = page(format, false);
        assert!(output::first_parent_path(format, &whole, head(), &all).is_ok());
        all.commits.clear();
        let result = output::first_parent_path(format, &whole, head(), &all).unwrap();
        assert_eq!(result["commits"], Value::Array(Vec::new()));
    }
}

#[test]
fn forged_path_progress_metadata_or_selection_cannot_be_rendered_as_success() {
    let format = GitHashAlgorithm::Sha1;
    let mut input = args();
    input.insert("limit".into(), json::number(1));
    let query = parse(&input, false, format).unwrap();
    let report = page(format, true);
    assert!(output::first_parent_path(format, &query, head(), &report).is_ok());
    for changed in 0..10 {
        let mut bad = report.clone();
        match changed {
            0 => bad.path = b"other".to_vec(),
            1 => bad.next_after = Some(1),
            2 => bad.scanned_commits = 1,
            3 => bad.visited_commits = 2,
            4 => bad.tree_entries = query.limits.max_tree_entries + 1,
            5 => bad.cached_bytes = query.limits.max_cached_bytes + 1,
            6 => bad.metadata_bytes = 0,
            7 => bad.commits[0].body.push(b'!'),
            8 => bad.root_reached = true,
            _ => bad.after = 1,
        }
        assert_eq!(
            output::first_parent_path(format, &query, head(), &bad)
                .err()
                .unwrap()
                .code,
            "invalid_history_report",
            "mutation {changed}"
        );
    }
    let next = report.continuation(head(), &query.reference).unwrap();
    input.insert("cursor".into(), text(next.encode()));
    let continued = parse(&input, false, format).unwrap();
    let mut last = page(format, false);
    last.after = 2;
    last.scanned_commits = 2;
    last.commits.remove(0);
    let other_head = parse_head(&format!("alg:1:{}", "cd".repeat(32))).unwrap();
    assert!(output::first_parent_path(format, &continued, other_head, &last).is_err());
    last.tip = chain(format)[1].id;
    assert!(output::first_parent_path(format, &continued, head(), &last).is_err());
    let ordinary = fgit_forge::history::HistoryPage {
        tip: report.tip,
        total_commits: 1,
        after: 0,
        next_after: None,
        commits: report.commits,
    };
    assert!(output::log(format, &query, &ordinary).is_err());
}
