use super::*;
use crate::history::path::{PathLogOptions, path_history};
use crate::preparation::{MergeEntry, MergeSourceError};

mod support;
use support::{Source, cursor, ids, options};

#[test]
fn recent_path_pages_work_above_the_unchanged_dag_ceiling_in_both_formats() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut source = Source::new(format);
        let a = source.add_tree(vec![source.entry(b"file", 0o100644, b"a")]);
        let b = source.add_tree(vec![source.entry(b"file", 0o100644, b"b")]);
        let mut chain = vec![source.add_commit(a, &[], "root")];
        for n in 1..4098 {
            chain.push(source.add_commit(
                if n % 2 == 0 { a } else { b },
                &[*chain.last().unwrap()],
                &n.to_string(),
            ));
        }
        let tip = *chain.last().unwrap();
        let query = FirstParentPathOptions {
            limit: 3,
            ..options(b"file")
        };
        assert_eq!(
            path_history(
                &source,
                format,
                tip,
                &PathLogOptions {
                    path: query.path.clone(),
                    log: query.log_options()
                }
            ),
            Err(HistoryError::Budget("commits"))
        );
        let page = first_parent_path_history(&source, format, tip, &query).unwrap();
        assert_eq!(
            ids(&page),
            chain.iter().rev().take(3).copied().collect::<Vec<_>>()
        );
        assert_eq!(
            *source.body_reads.borrow(),
            chain.iter().rev().take(4).copied().collect::<Vec<_>>()
        );
        assert_eq!(page.scanned_commits, 3);
        assert_eq!(page.visited_commits, 4);
        assert_eq!(page.visited_parent_edges, 4);
        assert_eq!(page.next_after, Some(3));
        assert!(!page.root_reached);
        assert_eq!(page.tree_entries, 2);
        assert_eq!(
            first_parent_path_history(&source, format, tip, &query).unwrap(),
            page
        );
    }
}

#[test]
fn sparse_pages_count_evaluated_positions_and_preserve_mode_deletion_recreation() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut source = Source::new(format);
        let original = source.add_tree(vec![source.entry(b"file", 0o100644, b"binary\0\xff")]);
        let executable = source.add_tree(vec![source.entry(b"file", 0o100755, b"binary\0\xff")]);
        let empty = source.add_tree(vec![]);
        let root = source.add_commit(original, &[], "root");
        let noop = source.add_commit(original, &[root], "metadata only");
        let mode = source.add_commit(executable, &[noop], "mode only");
        let deletion = source.add_commit(empty, &[mode], "delete");
        let recreate = source.add_commit(original, &[deletion], "recreate");
        let tip = source.add_commit(original, &[recreate], "another noop");
        let mut query = FirstParentPathOptions {
            limit: 2,
            ..options(b"file")
        };
        let first = first_parent_path_history(&source, format, tip, &query).unwrap();
        assert_eq!(ids(&first), [recreate, deletion]);
        assert_eq!(
            (
                first.scanned_commits,
                first.visited_commits,
                first.next_after
            ),
            (3, 4, Some(3))
        );
        let selected = cursor(tip, b"file", 3);
        assert_eq!(
            first.continuation(selected.source_head, &selected.reference),
            Some(selected.clone())
        );
        query.cursor = Some(selected);
        source.body_reads.borrow_mut().clear();
        let last = first_parent_path_history(&source, format, tip, &query).unwrap();
        assert_eq!(ids(&last), [mode, root]);
        assert_eq!(
            (last.after, last.scanned_commits, last.visited_commits),
            (3, 3, 6)
        );
        assert!(last.root_reached);
        assert_eq!(last.next_after, None);
        assert_eq!(
            *source.body_reads.borrow(),
            [tip, recreate, deletion, mode, noop, root]
        );
        assert_eq!(
            last.metadata_bytes,
            source
                .body_reads
                .borrow()
                .iter()
                .map(|id| source.commits[id].1.len())
                .sum::<usize>()
        );
        // Skipped commits still consume the same per-call budget.
        query.limits.max_commits = 5;
        assert_eq!(
            first_parent_path_history(&source, format, tip, &query),
            Err(HistoryError::Budget("commits"))
        );
    }
}

#[test]
fn first_parent_semantics_differ_from_any_parent_without_reading_side_history() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut source = Source::new(format);
        let a = source.add_tree(vec![source.entry(b"file", 0o100644, b"a")]);
        let b = source.add_tree(vec![source.entry(b"file", 0o100644, b"b")]);
        let first = source.add_commit(a, &[], "first");
        let side = source.add_commit(b, &[], "side");
        let tip = source.add_commit(a, &[first, side, first], "merge");
        let any = path_history(
            &source,
            format,
            tip,
            &PathLogOptions {
                path: b"file".to_vec(),
                log: LogOptions::default(),
            },
        )
        .unwrap();
        assert_eq!(any.commits[0].id, tip);
        source.commits.remove(&side);
        source.body_reads.borrow_mut().clear();
        let page = first_parent_path_history(&source, format, tip, &options(b"file")).unwrap();
        assert_eq!(ids(&page), [first]);
        assert_eq!(*source.body_reads.borrow(), [tip, first]);
        assert_eq!(page.visited_parent_edges, 3);
        // A changed merge retains ALL original parent headers in its record.
        let changed = source.add_commit(b, &[first, side, first], "changed merge");
        let page = first_parent_path_history(
            &source,
            format,
            changed,
            &FirstParentPathOptions {
                limit: 1,
                ..options(b"file")
            },
        )
        .unwrap();
        assert_eq!(page.commits[0].parents, [first, side, first]);
        assert!(!page.root_reached);
    }
}

#[test]
fn directory_subtree_identity_raw_paths_and_link_entries_need_no_blob_reads() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut source = Source::new(format);
        let child_a = source.add_tree(vec![source.entry(b"raw\xff", 0o100644, b"old")]);
        let child_b = source.add_tree(vec![source.entry(b"raw\xff", 0o100644, b"new")]);
        let gitlink_a = git_object_id(format, GitObjectKind::Commit, b"external old");
        let gitlink_b = git_object_id(format, GitObjectKind::Commit, b"external new");
        let old = source.add_tree(vec![
            MergeEntry {
                name: b"dir".to_vec(),
                mode: 0o040000,
                oid: child_a,
            },
            source.entry(b"link", 0o120000, b"../../outside"),
            MergeEntry {
                name: b"module".to_vec(),
                mode: 0o160000,
                oid: gitlink_a,
            },
        ]);
        let new = source.add_tree(vec![
            MergeEntry {
                name: b"dir".to_vec(),
                mode: 0o040000,
                oid: child_b,
            },
            source.entry(b"link", 0o120000, b"another target"),
            MergeEntry {
                name: b"module".to_vec(),
                mode: 0o160000,
                oid: gitlink_b,
            },
        ]);
        let root = source.add_commit(old, &[], "root");
        let tip = source.add_commit(new, &[root], "change opaque entries");
        for path in [b"dir".as_slice(), b"dir/raw\xff", b"link", b"module"] {
            let page = first_parent_path_history(&source, format, tip, &options(path)).unwrap();
            assert_eq!(ids(&page), [tip, root]);
        }
        for path in [b"link/child".as_slice(), b"module/child", b"never"] {
            let page = first_parent_path_history(&source, format, tip, &options(path)).unwrap();
            assert!(page.commits.is_empty());
            assert_eq!(page.scanned_commits, 2);
            assert!(page.root_reached);
        }
    }
}

#[test]
fn a_root_lookahead_is_not_an_evaluated_root_and_empty_final_pages_are_valid() {
    let format = GitHashAlgorithm::Sha1;
    let mut source = Source::new(format);
    let empty = source.add_tree(vec![]);
    let file = source.add_tree(vec![source.entry(b"file", 0o100644, b"data")]);
    let root = source.add_commit(empty, &[], "empty root");
    let tip = source.add_commit(file, &[root], "add");
    let mut query = FirstParentPathOptions {
        limit: 1,
        ..options(b"file")
    };
    let first = first_parent_path_history(&source, format, tip, &query).unwrap();
    assert_eq!(ids(&first), [tip]);
    assert!(!first.root_reached);
    assert_eq!(
        (
            first.scanned_commits,
            first.visited_commits,
            first.next_after
        ),
        (1, 2, Some(1))
    );
    query.cursor = Some(cursor(tip, b"file", 1));
    let last = first_parent_path_history(&source, format, tip, &query).unwrap();
    assert!(last.root_reached && last.commits.is_empty());
    assert_eq!((last.scanned_commits, last.visited_commits), (1, 2));
    query.cursor = Some(cursor(tip, b"file", 2));
    let end = first_parent_path_history(&source, format, tip, &query).unwrap();
    assert!(end.root_reached && end.commits.is_empty());
    assert_eq!(
        (
            end.scanned_commits,
            end.visited_commits,
            end.tree_entries,
            end.cached_bytes
        ),
        (0, 2, 0, 0)
    );
    query.cursor = Some(cursor(tip, b"file", 3));
    assert_eq!(
        first_parent_path_history(&source, format, tip, &query),
        Err(HistoryError::LineRange)
    );
}

#[test]
fn every_parent_lookahead_resource_is_charged_before_a_page_can_succeed() {
    let format = GitHashAlgorithm::Sha1;
    let mut source = Source::new(format);
    let a = source.add_tree(vec![source.entry(b"file", 0o100644, b"a")]);
    let b = source.add_tree(vec![source.entry(b"file", 0o100644, b"b")]);
    let root = source.add_commit(a, &[], "root");
    let parent = source.add_commit(b, &[root, root], "parent");
    let tip = source.add_commit(a, &[parent], "tip");
    let query = FirstParentPathOptions {
        limit: 1,
        ..options(b"file")
    };
    let good = first_parent_path_history(&source, format, tip, &query).unwrap();
    assert_eq!((good.visited_commits, good.visited_parent_edges), (2, 3));
    for (field, limits) in [
        (
            "commits",
            HistoryLimits {
                max_commits: 1,
                ..query.limits
            },
        ),
        (
            "commit edges",
            HistoryLimits {
                max_edges: 2,
                ..query.limits
            },
        ),
        (
            "metadata bytes",
            HistoryLimits {
                max_metadata_bytes: good.metadata_bytes - 1,
                ..query.limits
            },
        ),
        (
            "tree entries",
            HistoryLimits {
                max_tree_entries: 1,
                ..query.limits
            },
        ),
        (
            "path cache",
            HistoryLimits {
                max_cached_bytes: good.cached_bytes - 1,
                ..query.limits
            },
        ),
    ] {
        let bounded = FirstParentPathOptions {
            limits,
            ..query.clone()
        };
        assert_eq!(
            first_parent_path_history(&source, format, tip, &bounded),
            Err(HistoryError::Budget(field)),
            "{field}"
        );
    }
    let exact = FirstParentPathOptions {
        limits: HistoryLimits {
            max_commits: good.visited_commits,
            max_edges: good.visited_parent_edges,
            max_metadata_bytes: good.metadata_bytes,
            max_tree_entries: good.tree_entries,
            max_cached_bytes: good.cached_bytes,
            ..query.limits
        },
        ..query
    };
    assert_eq!(
        first_parent_path_history(&source, format, tip, &exact).unwrap(),
        good
    );
}

#[test]
fn sparse_exhaustion_missing_and_corrupt_lookahead_never_return_partial_pages() {
    let format = GitHashAlgorithm::Sha1;
    let mut source = Source::new(format);
    let tree = source.add_tree(vec![source.entry(b"file", 0o100644, b"a")]);
    let root = source.add_commit(tree, &[], "root");
    let parent = source.add_commit(tree, &[root], "unchanged");
    let tip = source.add_commit(tree, &[parent], "unchanged again");
    let query = FirstParentPathOptions {
        limit: 1,
        limits: HistoryLimits {
            max_commits: 2,
            ..HistoryLimits::default()
        },
        ..options(b"never")
    };
    assert_eq!(
        first_parent_path_history(&source, format, tip, &query),
        Err(HistoryError::Budget("commits"))
    );
    let complete = first_parent_path_history(&source, format, tip, &options(b"never")).unwrap();
    assert!(complete.root_reached && complete.commits.is_empty());
    let query = FirstParentPathOptions {
        limit: 1,
        ..options(b"file")
    };
    let saved = source.commits.remove(&parent).unwrap();
    assert_eq!(
        first_parent_path_history(&source, format, tip, &query),
        Err(HistoryError::Source(MergeSourceError::Unavailable(parent)))
    );
    source.commits.insert(parent, saved);
    source.commits.get_mut(&parent).unwrap().1.push(b'x');
    assert_eq!(
        first_parent_path_history(&source, format, tip, &query),
        Err(HistoryError::InvalidObject(parent))
    );
}

#[test]
fn missing_or_invalid_comparison_trees_never_become_path_absence() {
    let format = GitHashAlgorithm::Sha1;
    let mut source = Source::new(format);
    let a = source.add_tree(vec![source.entry(b"file", 0o100644, b"a")]);
    let b = source.add_tree(vec![source.entry(b"file", 0o100644, b"b")]);
    let root = source.add_commit(a, &[], "root");
    let tip = source.add_commit(b, &[root], "tip");
    let query = FirstParentPathOptions {
        limit: 1,
        ..options(b"file")
    };
    let original = source.trees.remove(&a).unwrap();
    assert_eq!(
        first_parent_path_history(&source, format, tip, &query),
        Err(HistoryError::Source(MergeSourceError::Unavailable(a)))
    );
    let duplicate = original[0].clone();
    source.trees.insert(a, original);
    source.trees.get_mut(&a).unwrap().push(duplicate);
    assert_eq!(
        first_parent_path_history(&source, format, tip, &query),
        Err(HistoryError::InvalidTree)
    );
}

#[test]
fn commit_body_cap_and_all_parent_hash_domains_are_enforced() {
    let format = GitHashAlgorithm::Sha1;
    let mut source = Source::new(format);
    let tree = source.add_tree(vec![source.entry(b"file", 0o100644, b"data")]);
    let large = source.add_commit(tree, &[], &"x".repeat(64 * 1024));
    assert_eq!(
        first_parent_path_history(&source, format, large, &options(b"file")),
        Err(HistoryError::Budget("commit metadata"))
    );
    let root = source.add_commit(tree, &[], "root");
    let other_domain = git_object_id(GitHashAlgorithm::Sha256, GitObjectKind::Commit, b"side");
    let tip = source.add_commit(tree, &[root, other_domain], "invalid side parent");
    assert_eq!(
        first_parent_path_history(&source, format, tip, &options(b"file")),
        Err(HistoryError::InvalidObject(other_domain))
    );
    // A lying decoded source cannot introduce a first-parent cycle either.
    let cycle = source.add_commit(tree, &[root], "cycle");
    source.commits.get_mut(&cycle).unwrap().0.parents[0] = cycle;
    assert_eq!(
        first_parent_path_history(&source, format, cycle, &options(b"file")),
        Err(HistoryError::CyclicHistory)
    );
}

#[test]
fn cancellation_at_every_observed_checkpoint_prevents_a_successful_page() {
    let format = GitHashAlgorithm::Sha256;
    let mut source = Source::new(format);
    let a = source.add_tree(vec![source.entry(b"file", 0o100644, b"a")]);
    let b = source.add_tree(vec![source.entry(b"file", 0o100644, b"b")]);
    let root = source.add_commit(a, &[], "root");
    let tip = source.add_commit(b, &[root], "tip");
    let query = options(b"file");
    let expected = first_parent_path_history(&source, format, tip, &query).unwrap();
    let checkpoints = source.checkpoints.get();
    for stop in 1..=checkpoints {
        source.checkpoints.set(0);
        source.stop_at.set(stop);
        assert_eq!(
            first_parent_path_history(&source, format, tip, &query),
            Err(HistoryError::Source(MergeSourceError::Cancelled)),
            "checkpoint {stop}"
        );
    }
    source.checkpoints.set(0);
    source.stop_at.set(usize::MAX);
    assert_eq!(
        first_parent_path_history(&source, format, tip, &query).unwrap(),
        expected
    );
}

#[test]
fn invalid_path_or_cursor_bindings_refuse_before_source_access() {
    let format = GitHashAlgorithm::Sha1;
    let mut source = Source::new(format);
    let tree = source.add_tree(vec![]);
    let tip = source.add_commit(tree, &[], "root");
    let mut queries = vec![FirstParentPathOptions::default()];
    for path in [
        b"/file".as_slice(),
        b"file/",
        b"file//part",
        b"../file",
        b"file/./part",
        b"x\0y",
    ] {
        queries.push(options(path));
    }
    queries.push(options(&[b'x'; 4097]));
    queries.push(options(&vec![b"x".as_slice(); 65].join(&b'/')));
    queries.push(FirstParentPathOptions {
        cursor: Some(cursor(tip, b"other", 1)),
        ..options(b"file")
    });
    queries.push(FirstParentPathOptions {
        cursor: Some(cursor(tip, b"file", 0)),
        ..options(b"file")
    });
    queries.push(FirstParentPathOptions {
        cursor: Some(cursor(
            git_object_id(format, GitObjectKind::Commit, b"other"),
            b"file",
            1,
        )),
        ..options(b"file")
    });
    for query in queries {
        assert_eq!(
            first_parent_path_history(&source, format, tip, &query),
            Err(HistoryError::InvalidOptions)
        );
    }
    assert_eq!(source.checkpoints.get(), 0);
    assert!(source.body_reads.borrow().is_empty());
}

#[test]
fn page_validation_rejects_forged_counts_domains_duplicates_and_body_identity() {
    let format = GitHashAlgorithm::Sha1;
    let mut source = Source::new(format);
    let a = source.add_tree(vec![source.entry(b"file", 0o100644, b"a")]);
    let b = source.add_tree(vec![source.entry(b"file", 0o100644, b"b")]);
    let root = source.add_commit(a, &[], "root");
    let tip = source.add_commit(b, &[root], "tip");
    let query = options(b"file");
    let good = first_parent_path_history(&source, format, tip, &query).unwrap();
    let mut cases = Vec::new();
    let mut page = good.clone();
    page.scanned_commits += 1;
    cases.push(page);
    let mut page = good.clone();
    page.visited_commits -= 1;
    cases.push(page);
    let mut page = good.clone();
    page.visited_parent_edges = 0;
    cases.push(page);
    let mut page = good.clone();
    page.path = b"other".to_vec();
    cases.push(page);
    let mut page = good.clone();
    page.next_after = Some(2);
    cases.push(page);
    let mut page = good.clone();
    page.metadata_bytes -= 1;
    cases.push(page);
    let mut page = good.clone();
    page.cached_bytes = 0;
    cases.push(page);
    let mut page = good.clone();
    page.commits[0].body.push(b'x');
    cases.push(page);
    let mut page = good.clone();
    page.commits[1] = page.commits[0].clone();
    cases.push(page);
    let mut page = good.clone();
    page.commits[0].tree = git_object_id(GitHashAlgorithm::Sha256, GitObjectKind::Tree, b"");
    cases.push(page);
    for page in cases {
        assert!(page.validate(&query).is_err());
    }
    assert_eq!(good.validate(&query), Ok(()));
}

#[test]
fn sparse_rows_need_not_be_adjacent_but_cannot_point_backwards_or_to_themselves() {
    let format = GitHashAlgorithm::Sha1;
    let mut source = Source::new(format);
    let a = source.add_tree(vec![source.entry(b"file", 0o100644, b"a")]);
    let b = source.add_tree(vec![source.entry(b"file", 0o100644, b"b")]);
    let root = source.add_commit(a, &[], "root");
    let older = source.add_commit(b, &[root], "older change");
    let newer = source.add_commit(a, &[older], "newer change");
    let tip = source.add_commit(a, &[newer], "unchanged tip");
    let query = FirstParentPathOptions {
        limit: 2,
        ..options(b"file")
    };
    let good = first_parent_path_history(&source, format, tip, &query).unwrap();
    assert_eq!(ids(&good), [newer, older]);
    assert_eq!(good.scanned_commits, 3);
    assert_eq!(good.validate(&query), Ok(()));
    let mut reversed = good.clone();
    reversed.commits.swap(0, 1);
    assert_eq!(reversed.validate(&query), Err(HistoryError::CyclicHistory));
    let mut self_parent = good;
    self_parent.commits[0].parents[0] = newer;
    assert_eq!(
        self_parent.validate(&query),
        Err(HistoryError::CyclicHistory)
    );
}
