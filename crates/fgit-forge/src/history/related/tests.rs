use super::*;
use crate::preparation::{MergeEntry, MergeObjectSource, MergeSourceError};
mod support;
use support::{Source, fixture, options};

#[test]
fn exact_shared_changes_rank_current_files_with_complete_witnesses_in_both_formats() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (source, commits, alpha, beta) = fixture(format);
        let query = options(&[b"seed"], 3);
        let report = related_source(&source, format, commits[3], &query).unwrap();
        assert_eq!(
            report.files,
            vec![
                RelatedFile {
                    path: b"alpha".to_vec(),
                    blob: alpha,
                    mode: 0o100644,
                    shared_commits: 2,
                    witness_commits: vec![commits[3], commits[1]],
                },
                RelatedFile {
                    path: b"beta".to_vec(),
                    blob: beta,
                    mode: 0o100755,
                    shared_commits: 1,
                    witness_commits: vec![commits[2]],
                },
            ]
        );
        assert_eq!(report.analyzed_commits, 3);
        assert_eq!(report.visited_commits, 4);
        assert_eq!(report.visited_trees, 4);
        assert_eq!(report.visited_tree_entries, 12);
        assert!(!report.history_complete);
        assert_eq!(report.total_related_files, 2);
        source.reset();
        assert_eq!(
            related_source(&source, format, commits[3], &query).unwrap(),
            report
        );
        let full = related_source(&source, format, commits[3], &options(&[b"seed"], 4)).unwrap();
        assert!(full.history_complete);
        assert_eq!(full.visited_commits, 4);
        assert_eq!(full.analyzed_commits, 4);
        assert_eq!(
            full.files[0].witness_commits,
            [commits[3], commits[1], commits[0]]
        );
        assert_eq!(full.files[1].witness_commits, [commits[2], commits[0]]);
    }
}

#[test]
fn canonical_seeds_count_each_commit_once_and_report_result_truncation_separately() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (source, commits, _, _) = fixture(format);
        let query = options(&[b"seed", b"seed"], 1);
        let mut report = related_source(&source, format, commits[0], &query).unwrap();
        assert_eq!(report.seed_paths, [b"seed".to_vec()]);
        assert_eq!(
            report
                .files
                .iter()
                .map(|row| row.path.as_slice())
                .collect::<Vec<_>>(),
            [b"alpha".as_slice(), b"beta".as_slice()]
        );
        assert!(report.files.iter().all(|row| row.shared_commits == 1));
        report = related_source(
            &source,
            format,
            commits[0],
            &RelatedOptions {
                max_results: 1,
                ..query
            },
        )
        .unwrap();
        assert!(report.history_complete);
        assert_eq!(report.total_related_files, 2);
        assert_eq!(report.files.len(), 1);
        let multi = related_source(
            &source,
            format,
            commits[0],
            &options(&[b"seed", b"alpha"], 1),
        )
        .unwrap();
        assert_eq!(multi.files.len(), 1);
        assert_eq!(multi.files[0].path, b"beta");
        assert_eq!(multi.files[0].shared_commits, 1);
        assert_eq!(multi.seed_paths, [b"alpha".to_vec(), b"seed".to_vec()]);
    }
}

#[test]
fn raw_non_utf8_paths_have_exact_byte_tie_breaks() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut source = Source::new(format);
        let blob = source.blob_id(b"body");
        let tree = source.add_tree(&[
            (b"seed\xff", 0o100644, blob),
            (b"\xff", 0o100644, blob),
            (b"a\xff", 0o100644, blob),
            (b"a\xfe", 0o100644, blob),
        ]);
        let tip = source.add_commit(tree, &[], "raw paths");
        let query = RelatedOptions {
            max_results: 2,
            ..options(&[b"seed\xff"], 1)
        };
        let report = related_source(&source, format, tip, &query).unwrap();
        assert_eq!(report.seed_paths, [b"seed\xff".to_vec()]);
        assert_eq!(report.total_related_files, 3);
        assert_eq!(report.files[0].path, b"a\xfe");
        assert_eq!(report.files[1].path, b"a\xff");
        assert!(report.history_complete);
    }
}

#[test]
fn deleted_seeds_work_but_deleted_candidates_symlinks_and_gitlinks_are_not_results() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut source = Source::new(format);
        let old = source.blob_id(b"old");
        let new = source.blob_id(b"new");
        let t0 = source.add_tree(&[
            (b"seed", 0o100644, old),
            (b"deleted", 0o100644, old),
            (b"file", 0o100644, old),
            (b"link", 0o100644, old),
            (b"module", 0o100644, old),
        ]);
        let c0 = source.add_commit(t0, &[], "root");
        let t1 = source.add_tree(&[
            (b"file", 0o100755, new),
            (b"link", 0o120000, new),
            (b"module", 0o160000, c0),
        ]);
        let tip = source.add_commit(t1, &[c0], "remove seed");
        let report = related_source(&source, format, tip, &options(&[b"seed"], 1)).unwrap();
        assert_eq!(report.files.len(), 1);
        assert_eq!(report.files[0].path, b"file");
        assert_eq!(report.files[0].mode, 0o100755);
        assert_eq!(report.files[0].witness_commits, [tip]);
        assert!(
            related_source(&source, format, tip, &options(&[b"never-existed"], 2))
                .unwrap()
                .files
                .is_empty()
        );
    }
}

#[test]
fn changed_subtrees_recurse_and_unchanged_subtrees_are_not_loaded() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut source = Source::new(format);
        let old = source.blob_id(b"old");
        let new = source.blob_id(b"new");
        let untouched = source.add_tree(&[(b"opaque", 0o100644, old)]);
        let before = source.add_tree(&[(b"seed", 0o100644, old), (b"neighbor", 0o100644, old)]);
        let t0 = source.add_tree(&[
            (b"src", 0o040000, before),
            (b"untouched", 0o040000, untouched),
        ]);
        let c0 = source.add_commit(t0, &[], "root");
        let after = source.add_tree(&[(b"seed", 0o100644, new), (b"neighbor", 0o100644, new)]);
        let t1 = source.add_tree(&[
            (b"src", 0o040000, after),
            (b"untouched", 0o040000, untouched),
        ]);
        let tip = source.add_commit(t1, &[c0], "change");
        source.trees.remove(&untouched);
        let report = related_source(&source, format, tip, &options(&[b"src/seed"], 1)).unwrap();
        assert_eq!(report.files[0].path, b"src/neighbor");
        assert!(!source.tree_reads.borrow().contains(&untouched));
        let directory = related_source(&source, format, tip, &options(&[b"src"], 1)).unwrap();
        assert!(directory.files.is_empty());
    }
}

#[test]
fn file_directory_transitions_keep_only_current_regular_leaves() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut source = Source::new(format);
        let old = source.blob_id(b"old");
        let new = source.blob_id(b"new");
        let old_children = source.add_tree(&[(b"child", 0o100644, old)]);
        let t0 = source.add_tree(&[
            (b"seed", 0o100644, old),
            (b"swap", 0o100644, old),
            (b"lost", 0o040000, old_children),
        ]);
        let c0 = source.add_commit(t0, &[], "root");
        let new_children = source.add_tree(&[(b"child", 0o100755, new)]);
        let t1 = source.add_tree(&[
            (b"seed", 0o100644, new),
            (b"swap", 0o040000, new_children),
            (b"lost", 0o100644, new),
        ]);
        let tip = source.add_commit(t1, &[c0], "swap kinds");
        let report = related_source(&source, format, tip, &options(&[b"seed"], 1)).unwrap();
        assert_eq!(
            report.files,
            vec![
                RelatedFile {
                    path: b"lost".to_vec(),
                    blob: new,
                    mode: 0o100644,
                    shared_commits: 1,
                    witness_commits: vec![tip],
                },
                RelatedFile {
                    path: b"swap/child".to_vec(),
                    blob: new,
                    mode: 0o100755,
                    shared_commits: 1,
                    witness_commits: vec![tip],
                },
            ]
        );
        // An old leaf becoming a directory still changes that exact seed.
        let transition = related_source(&source, format, tip, &options(&[b"swap"], 1)).unwrap();
        assert_eq!(transition.total_related_files, 3);
        assert!(transition.files.iter().any(|row| row.path == b"swap/child"));
        assert!(!transition.files.iter().any(|row| row.path == b"swap"));
    }
}

#[test]
fn first_parent_window_never_loads_side_history_or_unneeded_older_commits() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut source = Source::new(format);
        let blob = source.blob_id(b"x");
        let tree = source.add_tree(&[(b"seed", 0o100644, blob)]);
        let mut chain = vec![source.add_commit(tree, &[], "root")];
        for n in 1..4098 {
            chain.push(source.add_commit(tree, &[*chain.last().unwrap()], &n.to_string()));
        }
        let side = source.add_commit(tree, &[], "side");
        let tip = source.add_commit(tree, &[*chain.last().unwrap(), side], "merge");
        for old in chain.iter().take(chain.len() - 2) {
            source.commits.remove(old);
        }
        source.commits.remove(&side);
        let report = related_source(&source, format, tip, &options(&[b"seed"], 2)).unwrap();
        assert_eq!(report.analyzed_commits, 2);
        assert_eq!(report.visited_commits, 3);
        assert_eq!(report.visited_trees, 0);
        assert_eq!(report.visited_tree_entries, 0);
        assert!(!report.history_complete);
        assert!(report.files.is_empty());
        assert!(!source.commit_reads.borrow().contains(&side));
    }
}

#[test]
fn the_extra_predecessor_is_charged_without_becoming_an_analyzed_witness() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (source, commits, _, _) = fixture(format);
        let mut query = options(&[b"seed"], 1);
        query.limits.max_commits = 1;
        query.limits.max_comparisons = 1;
        let root = related_source(&source, format, commits[0], &query).unwrap();
        assert!(root.history_complete);
        assert_eq!(root.visited_commits, 1);
        assert_eq!(root.analyzed_commits, 1);
        assert_eq!(
            related_source(&source, format, commits[3], &query),
            Err(HistoryError::Budget("commits"))
        );
        query.limits.max_commits = 2;
        let recent = related_source(&source, format, commits[3], &query).unwrap();
        assert!(!recent.history_complete);
        assert_eq!(recent.visited_commits, 2);
        assert_eq!(recent.analyzed_commits, 1);
        assert_eq!(recent.files.len(), 1);
        assert_eq!(recent.files[0].witness_commits, [commits[3]]);
    }
}

#[test]
fn each_resource_envelope_refuses_without_returning_a_partial_graph() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (source, commits, _, _) = fixture(format);
        let query = options(&[b"seed"], 3);
        for (field, expected) in [
            ("max_commits", "commits"),
            ("max_edges", "commit edges"),
            ("max_comparisons", "comparisons"),
            ("max_tree_entries", "tree entries"),
            ("max_cached_bytes", "related metadata"),
            ("max_metadata_bytes", "metadata bytes"),
            ("max_diff_work", "related work"),
        ] {
            let mut limited = query.clone();
            match field {
                "max_commits" => limited.limits.max_commits = 1,
                "max_edges" => limited.limits.max_edges = 1,
                "max_comparisons" => limited.limits.max_comparisons = 1,
                "max_tree_entries" => limited.limits.max_tree_entries = 1,
                "max_cached_bytes" => limited.limits.max_cached_bytes = 1,
                "max_metadata_bytes" => limited.limits.max_metadata_bytes = 1,
                "max_diff_work" => limited.limits.max_diff_work = 1,
                _ => unreachable!(),
            }
            assert_eq!(
                related_source(&source, format, commits[3], &limited),
                Err(HistoryError::Budget(expected)),
                "{field}"
            );
            assert!(related_source(&source, format, commits[3], &query).is_ok());
        }
    }
}

#[test]
fn cancellation_at_every_observed_checkpoint_returns_no_partial_result() {
    let format = GitHashAlgorithm::Sha256;
    let (source, commits, _, _) = fixture(format);
    let query = options(&[b"seed"], 3);
    let expected = related_source(&source, format, commits[3], &query).unwrap();
    let checkpoints = source.checkpoints.get();
    for at in 1..=checkpoints {
        source.reset();
        source.stop_at.set(at);
        assert_eq!(
            related_source(&source, format, commits[3], &query),
            Err(HistoryError::Source(MergeSourceError::Cancelled)),
            "checkpoint {at}"
        );
    }
    source.reset();
    assert_eq!(
        related_source(&source, format, commits[3], &query).unwrap(),
        expected
    );
}

#[test]
fn invalid_options_are_rejected_before_source_reads() {
    let format = GitHashAlgorithm::Sha1;
    let (source, commits, _, _) = fixture(format);
    let mut cases = vec![
        RelatedOptions::default(),
        options(&[b"../secret"], 1),
        options(&[b"seed"], 0),
        options(&[b"seed"], 101),
    ];
    for max_results in [0, 33] {
        cases.push(RelatedOptions {
            max_results,
            ..options(&[b"seed"], 1)
        });
    }
    cases.push(RelatedOptions {
        seed_paths: vec![vec![b'a'; 4097]],
        ..options(&[b"seed"], 1)
    });
    cases.push(RelatedOptions {
        seed_paths: vec![b"seed".to_vec(); 17],
        ..options(&[b"seed"], 1)
    });
    for query in cases {
        assert_eq!(
            related_source(&source, format, commits[3], &query),
            Err(HistoryError::InvalidOptions)
        );
    }
    assert!(source.commit_reads.borrow().is_empty());
    assert!(source.tree_reads.borrow().is_empty());
}

#[test]
fn mismatched_commit_metadata_corrupt_bodies_and_cross_hash_ids_refuse() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (mut source, commits, _, _) = fixture(format);
        let tip = commits[3];
        let query = options(&[b"seed"], 1);
        let saved = source.commits[&tip].clone();
        let old_tree = source.commits[&commits[0]].0.tree;
        source.commits.get_mut(&tip).unwrap().0.tree = old_tree;
        assert_eq!(
            related_source(&source, format, tip, &query),
            Err(HistoryError::InvalidObject(tip))
        );
        source.commits.insert(tip, saved.clone());
        source.commits.get_mut(&tip).unwrap().0.parents = vec![tip];
        assert_eq!(
            related_source(&source, format, tip, &query),
            Err(HistoryError::InvalidObject(tip))
        );
        source.commits.insert(tip, saved.clone());
        source.commits.get_mut(&tip).unwrap().1.push(b'x');
        assert_eq!(
            related_source(&source, format, tip, &query),
            Err(HistoryError::InvalidObject(tip))
        );
        source.commits.insert(tip, saved);
        let other = if format == GitHashAlgorithm::Sha1 {
            GitHashAlgorithm::Sha256
        } else {
            GitHashAlgorithm::Sha1
        };
        assert_eq!(
            related_source(&source, other, tip, &query),
            Err(HistoryError::InvalidObject(tip))
        );
        assert!(related_source(&source, format, tip, &query).is_ok());
    }
}

#[test]
fn malformed_tree_metadata_and_recursive_tree_cycles_refuse() {
    let format = GitHashAlgorithm::Sha1;
    let (mut source, commits, _, _) = fixture(format);
    let tip = commits[3];
    let tree = source.commits[&tip].0.tree;
    let saved = source.trees[&tree].clone();
    let query = options(&[b"seed"], 1);
    for name in [b"..".as_slice(), b"a/b", b"", b"bad\0name"] {
        source.trees.get_mut(&tree).unwrap()[0].name = name.to_vec();
        assert_eq!(
            related_source(&source, format, tip, &query),
            Err(HistoryError::InvalidTree)
        );
        source.trees.insert(tree, saved.clone());
    }
    source.trees.get_mut(&tree).unwrap().push(saved[0].clone());
    assert_eq!(
        related_source(&source, format, tip, &query),
        Err(HistoryError::InvalidTree)
    );
    source.trees.insert(tree, saved.clone());
    source.trees.get_mut(&tree).unwrap()[0].mode = 0o100600;
    assert_eq!(
        related_source(&source, format, tip, &query),
        Err(HistoryError::InvalidTree)
    );
    source.trees.insert(tree, saved.clone());
    source.trees.get_mut(&tree).unwrap().push(MergeEntry {
        name: b"cycle".to_vec(),
        mode: 0o040000,
        oid: tree,
    });
    assert_eq!(
        related_source(&source, format, tip, &query),
        Err(HistoryError::InvalidTree)
    );
    // A repeated tree reached by an exact lookup refuses even if its final
    // leaf is absent and therefore would never start a full change traversal.
    assert_eq!(
        related_source(&source, format, tip, &options(&[b"cycle/missing"], 1)),
        Err(HistoryError::InvalidTree)
    );
    source.trees.insert(tree, saved);
    assert!(related_source(&source, format, tip, &query).is_ok());
}
