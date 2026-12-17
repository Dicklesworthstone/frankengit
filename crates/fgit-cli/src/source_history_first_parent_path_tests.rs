use super::*;
use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_forge::history::first_parent::{
    FirstParentCursor, path::MAX_FIRST_PARENT_PATH_CURSOR_BYTES,
};

fn args(extra: &[&str]) -> Vec<String> {
    [
        "node",
        &"11".repeat(16),
        &"22".repeat(16),
        "refs/heads/main",
        "--trusted-local",
    ]
    .into_iter()
    .chain(extra.iter().copied())
    .map(str::to_owned)
    .collect()
}

fn head() -> RepositoryAuthorityHeadId {
    parse_head(&format!("alg:1:{}", "ab".repeat(32))).unwrap()
}

fn sample_cursor(format: GitHashAlgorithm, path: Vec<u8>) -> FirstParentPathCursor {
    FirstParentPathCursor {
        source_head: head(),
        reference: RefName::try_new(b"refs/heads/main").unwrap(),
        tip: GitOid::from_hex(format, &"12".repeat(format.digest_len())).unwrap(),
        path,
        after: 2,
    }
}

#[test]
fn first_parent_path_mode_accepts_both_encodings_and_preserves_existing_modes() {
    for extra in [
        vec!["--first-parent", "--path", "dir/file"],
        vec!["--first-parent", "--path-hex", "6469722fff"],
    ] {
        let options = super::super::parse(&args(&extra), false).unwrap();
        let Query::FirstParentPath(query) = options.query else {
            panic!("path query");
        };
        assert!(query.cursor.is_none());
        assert_eq!(query.limit, 50);
        assert_eq!(query.limits, HistoryLimits::default());
        assert!(query.path == b"dir/file" || query.path == b"dir/\xff");
    }
    assert!(matches!(
        super::super::parse(&args(&["--first-parent"]), false)
            .unwrap()
            .query,
        Query::FirstParent(_)
    ));
    assert!(matches!(
        super::super::parse(&args(&["--path", "file"]), false)
            .unwrap()
            .query,
        Query::PathLog(_)
    ));
    assert!(matches!(
        super::super::parse(&args(&[]), false).unwrap().query,
        Query::Log(_)
    ));
    for extra in [
        vec!["--first-parent", "--path", "file", "--after", "0"],
        vec!["--first-parent", "--path", "file", "--path-hex", "66696c65"],
        vec![
            "--first-parent",
            "--path",
            "file",
            "--message-contains",
            "message",
        ],
        vec![
            "--first-parent",
            "--path",
            "file",
            "--message-contains-hex",
            "61",
        ],
        vec!["--first-parent", "--path", "../file"],
        vec!["--first-parent", "--path", "a//b"],
        vec!["--first-parent", "--path-hex", "6F"],
        vec!["--first-parent", "--path", "file", "--max-commits", "4097"],
    ] {
        assert!(
            super::super::parse(&args(&extra), false).is_err(),
            "{extra:?}"
        );
    }
    assert!(super::super::parse(&args(&["--first-parent", "--path", "file"]), true).is_err());
}

#[test]
fn path_cursor_pins_raw_path_ref_domain_head_and_uses_a_distinct_dialect() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let cursor = sample_cursor(format, b"dir/\xff".to_vec());
        let token = cursor.encode();
        let extra = [
            "--first-parent",
            "--path-hex",
            "6469722fff",
            "--cursor",
            &token,
            "--object-format",
            format.as_str(),
        ];
        let parsed = super::super::parse(&args(&extra), false).unwrap();
        let Query::FirstParentPath(query) = parsed.query else {
            panic!("path query");
        };
        assert_eq!(query.cursor, Some(cursor.clone()));
        assert_eq!(query.log_options().after, 2);
        for changed in 0..5 {
            let mut bad = cursor.clone();
            match changed {
                0 => bad.path = b"other".to_vec(),
                1 => bad.reference = RefName::try_new(b"refs/heads/other").unwrap(),
                2 => {
                    bad.tip = GitOid::from_hex(
                        if format == GitHashAlgorithm::Sha1 {
                            GitHashAlgorithm::Sha256
                        } else {
                            GitHashAlgorithm::Sha1
                        },
                        &"34".repeat(if format == GitHashAlgorithm::Sha1 {
                            32
                        } else {
                            20
                        }),
                    )
                    .unwrap();
                }
                3 => bad.after = 0,
                _ => bad.after = 4097,
            }
            let wrong = bad.encode();
            let mut bad_args = args(&extra);
            let index = bad_args.iter().position(|arg| arg == "--cursor").unwrap() + 1;
            bad_args[index] = wrong;
            assert!(
                super::super::parse(&bad_args, false).is_err(),
                "mutation {changed}"
            );
        }
        let old = FirstParentCursor {
            source_head: cursor.source_head,
            reference: cursor.reference.clone(),
            tip: cursor.tip,
            after: cursor.after,
        }
        .encode();
        assert!(
            super::super::parse(
                &args(&[
                    "--first-parent",
                    "--path-hex",
                    "6469722fff",
                    "--cursor",
                    &old,
                    "--object-format",
                    format.as_str()
                ]),
                false
            )
            .is_err()
        );
        assert!(
            super::super::parse(
                &args(&[
                    "--first-parent",
                    "--cursor",
                    &token,
                    "--object-format",
                    format.as_str()
                ]),
                false
            )
            .is_err()
        );
        let matching = head_token(head());
        let mut pinned = args(&extra);
        pinned.extend(["--expected-head".into(), matching]);
        assert!(super::super::parse(&pinned, false).is_ok());
        *pinned.last_mut().unwrap() = format!("alg:1:{}", "cd".repeat(32));
        assert!(super::super::parse(&pinned, false).is_err());
        let mut constrained = args(&extra);
        constrained.extend(["--max-commits".into(), "1".into()]);
        assert!(super::super::parse(&constrained, false).is_err());
    }
}

#[test]
fn maximum_raw_path_continuation_fits_without_widening_other_arguments() {
    let cursor = sample_cursor(GitHashAlgorithm::Sha256, vec![b'x'; 4096]);
    let token = cursor.encode();
    assert!(token.len() > 8192 && token.len() <= MAX_FIRST_PARENT_PATH_CURSOR_BYTES);
    let path = hex(&cursor.path);
    let parsed = super::super::parse(
        &args(&[
            "--first-parent",
            "--path-hex",
            &path,
            "--cursor",
            &token,
            "--object-format",
            "sha256",
        ]),
        false,
    )
    .unwrap();
    assert!(matches!(parsed.query, Query::FirstParentPath(_)));
    let oversized = "x".repeat(MAX_FIRST_PARENT_PATH_CURSOR_BYTES + 1);
    assert!(
        super::super::parse(
            &args(&[
                "--first-parent",
                "--path-hex",
                &path,
                "--cursor",
                &oversized
            ]),
            false
        )
        .is_err()
    );
    assert!(super::super::parse(&args(&["--path", &"x".repeat(8193)]), false).is_err());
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
fn renderer_preserves_sparse_matches_chain_offsets_and_empty_root_results() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let options = super::super::parse(
            &args(&[
                "--first-parent",
                "--path",
                "file",
                "--limit",
                "1",
                "--object-format",
                format.as_str(),
            ]),
            false,
        )
        .unwrap();
        let first = page(format, true);
        let json = render(&options, head(), &first).unwrap();
        assert!(json.contains("\"profile\":\"first-parent-path-prefix-v1\""));
        assert!(json.contains("\"scanned_commits\":2"));
        assert!(json.contains("\"visited_commits\":3"));
        assert!(!json.contains("total_commits"));
        let cursor = first.continuation(head(), &options.reference).unwrap();
        assert_eq!(cursor.after, 2);
        assert_eq!(cursor.path, b"file");
        assert!(json.contains(&cursor.encode()));
        let all_options = super::super::parse(
            &args(&[
                "--first-parent",
                "--path",
                "file",
                "--object-format",
                format.as_str(),
            ]),
            false,
        )
        .unwrap();
        let all = page(format, false);
        assert!(
            render(&all_options, head(), &all).is_ok(),
            "matching rows need not be adjacent or begin at tip"
        );
        let mut empty = all;
        empty.commits.clear();
        let json = render(&all_options, head(), &empty).unwrap();
        assert!(json.contains("\"commits\":[]"));
        assert!(json.contains("\"next_cursor\":null"));
    }
}

#[test]
fn renderer_refuses_forged_path_counters_bodies_and_source_binding() {
    let options = super::super::parse(
        &args(&["--first-parent", "--path", "file", "--limit", "1"]),
        false,
    )
    .unwrap();
    let first = page(GitHashAlgorithm::Sha1, true);
    assert!(render(&options, head(), &first).is_ok());
    for changed in 0..9 {
        let mut bad = first.clone();
        match changed {
            0 => bad.path = b"other".to_vec(),
            1 => bad.next_after = Some(1),
            2 => bad.scanned_commits = 1,
            3 => bad.visited_commits = 2,
            4 => bad.tree_entries = HistoryLimits::default().max_tree_entries + 1,
            5 => bad.cached_bytes = HistoryLimits::default().max_cached_bytes + 1,
            6 => bad.metadata_bytes = 0,
            7 => bad.commits[0].body.push(b'!'),
            _ => bad.root_reached = true,
        }
        assert!(
            render(&options, head(), &bad).is_err(),
            "mutation {changed}"
        );
    }
    let cursor = first.continuation(head(), &options.reference).unwrap();
    let token = cursor.encode();
    let continued = super::super::parse(
        &args(&[
            "--first-parent",
            "--path",
            "file",
            "--limit",
            "1",
            "--cursor",
            &token,
        ]),
        false,
    )
    .unwrap();
    let mut last = page(GitHashAlgorithm::Sha1, false);
    last.after = 2;
    last.scanned_commits = 2;
    last.commits.remove(0);
    assert!(render(&continued, head(), &last).is_ok());
    let wrong_head = parse_head(&format!("alg:1:{}", "cd".repeat(32))).unwrap();
    assert!(render(&continued, wrong_head, &last).is_err());
    let mut changed_tip = last;
    changed_tip.tip = chain(GitHashAlgorithm::Sha1)[1].id;
    assert!(render(&continued, head(), &changed_tip).is_err());
}
