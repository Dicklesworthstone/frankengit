#![forbid(unsafe_code)]
//! Public-API integration tests for the L2 Forge Source API domain engines
//! (`frankengit-sbmj`): `compare_commit_first_parent`, `whole_tree_page`,
//! `last_changes_window`, and `first_parent_commit_range` across SHA-1 and
//! SHA-256 native object formats.

use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_forge::history::commit_range::{CommitRangeOptions, first_parent_commit_range};
use fgit_forge::history::last_changes::{LastChangesOptions, last_changes_window};
use fgit_forge::history::{HistoryError, HistorySource};
use fgit_forge::preparation::{CommitInput, MergeEntry, MergeObjectSource, MergeSourceError};
use fgit_forge::review::{
    CommitDiffOptions, ReviewContent, ReviewError, compare_commit_first_parent,
};
use fgit_forge::source_browse::{
    SourceEntryKind, WholeTreeError, WholeTreeOptions, WholeTreeSource, whole_tree_page,
};
use fgit_types::{GitHashAlgorithm, GitOid};
use std::cell::Cell;
use std::collections::BTreeMap;

#[derive(Default)]
struct MemoryRepo {
    commits: BTreeMap<GitOid, (CommitInput, Vec<u8>)>,
    trees: BTreeMap<GitOid, Vec<MergeEntry>>,
    blobs: BTreeMap<GitOid, Vec<u8>>,
    tree_reads: Cell<usize>,
}

impl MergeObjectSource for MemoryRepo {
    fn commit(&self, id: GitOid) -> Result<CommitInput, MergeSourceError> {
        self.commits
            .get(&id)
            .map(|(input, _)| input.clone())
            .ok_or(MergeSourceError::Unavailable(id))
    }
    fn tree(&self, id: GitOid) -> Result<Vec<MergeEntry>, MergeSourceError> {
        self.tree_reads.set(self.tree_reads.get() + 1);
        self.trees
            .get(&id)
            .cloned()
            .ok_or(MergeSourceError::Unavailable(id))
    }
    fn blob(&self, id: GitOid) -> Result<Vec<u8>, MergeSourceError> {
        self.blobs
            .get(&id)
            .cloned()
            .ok_or(MergeSourceError::Unavailable(id))
    }
    fn checkpoint(&self) -> Result<(), MergeSourceError> {
        Ok(())
    }
}

impl HistorySource for MemoryRepo {
    fn commit_body(&self, id: GitOid) -> Result<Vec<u8>, MergeSourceError> {
        self.commits
            .get(&id)
            .map(|(_, body)| body.clone())
            .ok_or(MergeSourceError::Unavailable(id))
    }
}

impl WholeTreeSource for MemoryRepo {
    fn tree(&self, id: GitOid) -> Result<Vec<MergeEntry>, MergeSourceError> {
        <Self as MergeObjectSource>::tree(self, id)
    }
    fn blob_size(&self, id: GitOid) -> Result<u64, MergeSourceError> {
        self.blobs
            .get(&id)
            .map(|b| b.len() as u64)
            .ok_or(MergeSourceError::Unavailable(id))
    }
    fn checkpoint(&self) -> Result<(), MergeSourceError> {
        Ok(())
    }
}

fn add_blob(repo: &mut MemoryRepo, format: GitHashAlgorithm, data: &[u8]) -> GitOid {
    let id = git_object_id(format, GitObjectKind::Blob, data);
    repo.blobs.insert(id, data.to_vec());
    id
}

fn git_tree_cmp(a: &MergeEntry, b: &MergeEntry) -> std::cmp::Ordering {
    let mut ka = a.name.clone();
    if a.mode == 0o040000 {
        ka.push(b'/');
    }
    let mut kb = b.name.clone();
    if b.mode == 0o040000 {
        kb.push(b'/');
    }
    ka.cmp(&kb)
}

fn add_tree(
    repo: &mut MemoryRepo,
    format: GitHashAlgorithm,
    mut entries: Vec<MergeEntry>,
) -> GitOid {
    entries.sort_by(git_tree_cmp);
    let mut raw = Vec::new();
    for e in &entries {
        raw.extend_from_slice(format!("{:o} ", e.mode).as_bytes());
        raw.extend_from_slice(&e.name);
        raw.push(0);
        raw.extend_from_slice(e.oid.as_bytes());
    }
    let id = git_object_id(format, GitObjectKind::Tree, &raw);
    repo.trees.insert(id, entries);
    id
}

fn add_commit(
    repo: &mut MemoryRepo,
    format: GitHashAlgorithm,
    tree: GitOid,
    parents: Vec<GitOid>,
    msg: &str,
) -> GitOid {
    let mut body = format!("tree {tree}\n");
    {
        use std::fmt::Write as _;
        for p in &parents {
            let _ = writeln!(body, "parent {p}");
        }
        let _ = writeln!(
            body,
            "author Ada <ada@example.com> 1700000000 +0000\ncommitter Ada <ada@example.com> 1700000000 +0000\n\n{msg}"
        );
    }
    let bytes = body.into_bytes();
    let id = git_object_id(format, GitObjectKind::Commit, &bytes);
    repo.commits
        .insert(id, (CommitInput { tree, parents }, bytes));
    id
}

#[test]
fn all_four_l2_source_browse_engines_work_in_sha1_and_sha256() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut repo = MemoryRepo::default();
        let readme1 = add_blob(&mut repo, format, b"line1\nline2\nline3\n");
        let a1 = add_blob(&mut repo, format, b"fn a() {}\n");
        let a2 = add_blob(&mut repo, format, b"fn a() {\n    println!(\"hi\");\n}\n");
        let b1 = add_blob(&mut repo, format, b"pub const B: usize = 7;\n");
        let dash = add_blob(&mut repo, format, b"dash\n");

        let sub1 = add_tree(
            &mut repo,
            format,
            vec![MergeEntry {
                mode: 0o100644,
                name: b"a.rs".to_vec(),
                oid: a1,
            }],
        );
        let root1 = add_tree(
            &mut repo,
            format,
            vec![
                MergeEntry {
                    mode: 0o100644,
                    name: b"README.md".to_vec(),
                    oid: readme1,
                },
                MergeEntry {
                    mode: 0o040000,
                    name: b"foo".to_vec(),
                    oid: sub1,
                },
            ],
        );
        let c1 = add_commit(&mut repo, format, root1, vec![], "root");

        let sub2 = add_tree(
            &mut repo,
            format,
            vec![MergeEntry {
                mode: 0o100644,
                name: b"a.rs".to_vec(),
                oid: a2,
            }],
        );
        let root2 = add_tree(
            &mut repo,
            format,
            vec![
                MergeEntry {
                    mode: 0o100644,
                    name: b"README.md".to_vec(),
                    oid: readme1,
                },
                MergeEntry {
                    mode: 0o040000,
                    name: b"foo".to_vec(),
                    oid: sub2,
                },
                MergeEntry {
                    mode: 0o100644,
                    name: b"foo-bar".to_vec(),
                    oid: dash,
                },
            ],
        );
        let c2 = add_commit(
            &mut repo,
            format,
            root2,
            vec![c1],
            "modify a and add foo-bar",
        );

        let sub3 = add_tree(
            &mut repo,
            format,
            vec![
                MergeEntry {
                    mode: 0o100644,
                    name: b"a.rs".to_vec(),
                    oid: a2,
                },
                MergeEntry {
                    mode: 0o100755,
                    name: b"b.rs".to_vec(),
                    oid: b1,
                },
            ],
        );
        let root3 = add_tree(
            &mut repo,
            format,
            vec![
                MergeEntry {
                    mode: 0o100644,
                    name: b"README.md".to_vec(),
                    oid: readme1,
                },
                MergeEntry {
                    mode: 0o040000,
                    name: b"foo".to_vec(),
                    oid: sub3,
                },
                MergeEntry {
                    mode: 0o100644,
                    name: b"foo-bar".to_vec(),
                    oid: dash,
                },
            ],
        );
        let c3 = add_commit(&mut repo, format, root3, vec![c2], "add foo/b.rs");

        // 1. compare_commit_first_parent: full, exact line limit twin, over-limit refusal, paths_only.
        let diff =
            compare_commit_first_parent(&repo, format, c2, None, &CommitDiffOptions::default())
                .expect("c2 diff");
        assert_eq!(diff.first_parent, Some(c1));
        assert!(diff.total_diff_lines >= 5);
        let mut exact = CommitDiffOptions::default();
        exact.limits.max_total_lines = diff.total_diff_lines;
        assert!(compare_commit_first_parent(&repo, format, c2, None, &exact).is_ok());
        let mut under = exact.clone();
        under.limits.max_total_lines = diff.total_diff_lines - 1;
        assert!(matches!(
            compare_commit_first_parent(&repo, format, c2, None, &under),
            Err(ReviewError::Budget("total lines"))
        ));
        let mut paths_only = under;
        paths_only.paths_only = true;
        let listed = compare_commit_first_parent(&repo, format, c2, None, &paths_only)
            .expect("paths_only succeeds");
        assert_eq!(listed.total_diff_lines, 0);
        assert!(
            listed
                .entries
                .iter()
                .all(|e| matches!(e.content, ReviewContent::ObjectOnly))
        );

        // 2. whole_tree_page: component order across foo/ vs foo-bar + subtree pruning.
        let full_wt = whole_tree_page(&repo, format, root3, &WholeTreeOptions::default())
            .expect("whole tree");
        let paths: Vec<String> = full_wt
            .entries
            .iter()
            .map(|e| String::from_utf8(e.path.clone()).unwrap())
            .collect();
        assert_eq!(
            paths,
            vec!["README.md", "foo", "foo/a.rs", "foo/b.rs", "foo-bar"]
        );
        assert_eq!(full_wt.entries[3].kind, SourceEntryKind::Executable);
        assert_eq!(full_wt.entries[3].size, Some(24));

        let mut cursor = None;
        let mut pages = Vec::new();
        loop {
            let p = whole_tree_page(
                &repo,
                format,
                root3,
                &WholeTreeOptions {
                    limit: 2,
                    after_path: cursor.clone(),
                    ..WholeTreeOptions::default()
                },
            )
            .expect("wt page");
            pages.extend(p.entries);
            match p.next_after_path {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        assert_eq!(pages, full_wt.entries);

        repo.tree_reads.set(0);
        let tail = whole_tree_page(
            &repo,
            format,
            root3,
            &WholeTreeOptions {
                after_path: Some(b"foo/b.rs".to_vec()),
                ..WholeTreeOptions::default()
            },
        )
        .expect("pruned tail");
        assert_eq!(tail.entries.len(), 1);
        assert_eq!(tail.entries[0].path, b"foo-bar");
        assert!(matches!(
            whole_tree_page(
                &repo,
                format,
                root3,
                &WholeTreeOptions {
                    max_tree_entries: 1,
                    ..WholeTreeOptions::default()
                },
            ),
            Err(WholeTreeError::Budget("tree entries"))
        ));

        // 3. last_changes_window: full walk == 1-commit window + 1-entry page walk.
        let full_lc = last_changes_window(&repo, format, c3, &LastChangesOptions::default())
            .expect("full last-changes");
        assert!(full_lc.root_reached);
        let mut merged_lc = BTreeMap::new();
        let mut start = Some(c3);
        while let Some(c) = start {
            let mut after = None;
            loop {
                let p = last_changes_window(
                    &repo,
                    format,
                    c,
                    &LastChangesOptions {
                        max_commits: 1,
                        limit: 1,
                        after_path: after.clone(),
                        ..LastChangesOptions::default()
                    },
                )
                .expect("lc page");
                for e in p.entries {
                    merged_lc.entry(e.path).or_insert(e.commit_id);
                }
                if let Some(next_after) = p.next_after_path {
                    after = Some(next_after);
                } else {
                    start = p.next_commit;
                    break;
                }
            }
        }
        let expected_lc: BTreeMap<Vec<u8>, GitOid> = full_lc
            .entries
            .into_iter()
            .map(|e| (e.path, e.commit_id))
            .collect();
        assert_eq!(merged_lc, expected_lc);
        assert_eq!(merged_lc.get(b"README.md".as_slice()), Some(&c1));
        assert_eq!(merged_lc.get(b"foo/a.rs".as_slice()), Some(&c2));
        assert_eq!(merged_lc.get(b"foo/b.rs".as_slice()), Some(&c3));
        assert_eq!(merged_lc.get(b"foo".as_slice()), Some(&c3));

        // 3b. Budget-bounded window stopping on max_tree_entries when max_commits=2048:
        // stops cleanly at commit boundary (commits_scanned >= 1) and matches full walk;
        // single commit exceeding budget still refuses with Budget("tree entries").
        let mut budget_lc = BTreeMap::new();
        let mut budget_start = Some(c3);
        let mut budget_windows = 0_usize;
        while let Some(c) = budget_start {
            budget_windows += 1;
            let p = last_changes_window(
                &repo,
                format,
                c,
                &LastChangesOptions {
                    max_commits: 2048,
                    max_tree_entries: 9,
                    ..LastChangesOptions::default()
                },
            )
            .expect("budget-stopped window");
            assert!(p.commits_scanned >= 1);
            assert!(p.tree_entries_visited <= 9);
            for e in p.entries {
                budget_lc.entry(e.path).or_insert(e.commit_id);
            }
            budget_start = p.next_commit;
        }
        assert!(budget_windows >= 2);
        assert_eq!(budget_lc, expected_lc);
        assert!(matches!(
            last_changes_window(
                &repo,
                format,
                c3,
                &LastChangesOptions {
                    max_commits: 2048,
                    max_tree_entries: 1,
                    ..LastChangesOptions::default()
                },
            ),
            Err(HistoryError::Budget("tree entries"))
        ));

        // 4. first_parent_commit_range: O(page) pagination + exclusive stop + metadata limit refusal.
        let mut ids = Vec::new();
        let mut next = Some(c3);
        let mut root_reached = false;
        while let Some(s) = next {
            let p = first_parent_commit_range(
                &repo,
                format,
                s,
                None,
                CommitRangeOptions {
                    limit: 1,
                    ..CommitRangeOptions::default()
                },
            )
            .expect("range page");
            ids.extend(p.commits.iter().map(|c| c.id));
            root_reached = p.root_reached;
            next = p.next_commit;
        }
        assert!(root_reached);
        assert_eq!(ids, vec![c3, c2, c1]);

        let stopped =
            first_parent_commit_range(&repo, format, c3, Some(c1), CommitRangeOptions::default())
                .expect("stopped range");
        assert!(stopped.stop_reached);
        assert!(!stopped.root_reached);
        assert_eq!(
            stopped.commits.iter().map(|c| c.id).collect::<Vec<_>>(),
            vec![c3, c2]
        );

        assert!(matches!(
            first_parent_commit_range(
                &repo,
                format,
                c3,
                None,
                CommitRangeOptions {
                    limit: 10,
                    max_metadata_bytes: 1,
                },
            ),
            Err(HistoryError::Budget("commit metadata bytes"))
        ));
    }
}

#[test]
fn asupersync_scale_last_changes_whole_tree_and_commit_range_paginate_under_default_budget() {
    use fgit_forge::history::last_changes::{
        DEFAULT_LAST_CHANGES_MAX_TREE_ENTRIES, MAX_LAST_CHANGES_LIMIT,
        MAX_LAST_CHANGES_MAX_TREE_ENTRIES,
    };

    let format = GitHashAlgorithm::Sha1;
    let mut repo = MemoryRepo::default();

    // 12 wide directories x 1,000 files + 4 root files = 12,016 tip entries.
    // 140 commits rotating across directories exceed DEFAULT_LAST_CHANGES_MAX_TREE_ENTRIES (200k)
    // in a single window (~2,016 entries/commit -> ~282k total entries scanned).
    const NUM_DIRS: usize = 12;
    const FILES_PER_DIR: usize = 1_000;
    const TOTAL_COMMITS: usize = 140;

    let base_blob = add_blob(&mut repo, format, b"pub const BASE: u32 = 0;\n");
    let root_blobs: Vec<(&[u8], GitOid)> = [
        (b"Cargo.lock".as_slice(), b"lock\n".as_slice()),
        (b"Cargo.toml".as_slice(), b"[workspace]\n".as_slice()),
        (b"LICENSE".as_slice(), b"MIT\n".as_slice()),
        (b"README.md".as_slice(), b"# Scale\n".as_slice()),
    ]
    .into_iter()
    .map(|(name, body)| (name, add_blob(&mut repo, format, body)))
    .collect();

    let mut dir_entries: Vec<Vec<MergeEntry>> = (0..NUM_DIRS)
        .map(|_| {
            (0..FILES_PER_DIR)
                .map(|file_idx| MergeEntry {
                    mode: 0o100644,
                    name: format!("file_{file_idx:04}.rs").into_bytes(),
                    oid: base_blob,
                })
                .collect()
        })
        .collect();
    let mut dir_oids: Vec<GitOid> = dir_entries
        .iter()
        .map(|entries| add_tree(&mut repo, format, entries.clone()))
        .collect();

    let build_root = |repo: &mut MemoryRepo, dir_oids: &[GitOid]| -> GitOid {
        let mut entries: Vec<MergeEntry> = root_blobs
            .iter()
            .map(|&(name, oid)| MergeEntry {
                mode: 0o100644,
                name: name.to_vec(),
                oid,
            })
            .collect();
        for (idx, &oid) in dir_oids.iter().enumerate() {
            entries.push(MergeEntry {
                mode: 0o040000,
                name: format!("pkg_{idx:02}").into_bytes(),
                oid,
            });
        }
        add_tree(repo, format, entries)
    };

    let mut commits = Vec::with_capacity(TOTAL_COMMITS);
    let mut expected_file_commit: BTreeMap<Vec<u8>, GitOid> = BTreeMap::new();
    let mut expected_dir_commit: Vec<GitOid> = Vec::new();

    let root0 = build_root(&mut repo, &dir_oids);
    let c0 = add_commit(&mut repo, format, root0, vec![], "initial wide tree");
    commits.push(c0);
    expected_dir_commit.resize(NUM_DIRS, c0);

    let mut tip_root = root0;
    for step in 1..TOTAL_COMMITS {
        let d = step % NUM_DIRS;
        let f = (step * 7) % FILES_PER_DIR;
        let updated = add_blob(
            &mut repo,
            format,
            format!("pub const V: usize = {step};\n").as_bytes(),
        );
        dir_entries[d][f].oid = updated;
        dir_oids[d] = add_tree(&mut repo, format, dir_entries[d].clone());
        tip_root = build_root(&mut repo, &dir_oids);
        let cid = add_commit(
            &mut repo,
            format,
            tip_root,
            vec![*commits.last().unwrap()],
            &format!("update pkg_{d:02}/file_{f:04}.rs at step {step}"),
        );
        commits.push(cid);
        expected_file_commit.insert(format!("pkg_{d:02}/file_{f:04}.rs").into_bytes(), cid);
        expected_dir_commit[d] = cid;
    }
    let tip = *commits.last().unwrap();
    let expected_tip_entries = NUM_DIRS * FILES_PER_DIR + NUM_DIRS + root_blobs.len();

    // 1. whole_tree_page paginates all 12,016 entries cleanly across limit=1000 pages.
    let mut wt_entries = Vec::with_capacity(expected_tip_entries);
    let mut wt_cursor = None;
    let mut wt_pages = 0_usize;
    loop {
        wt_pages += 1;
        let page = whole_tree_page(
            &repo,
            format,
            tip_root,
            &WholeTreeOptions {
                limit: 1000,
                after_path: wt_cursor.clone(),
                ..WholeTreeOptions::default()
            },
        )
        .expect("whole-tree scale page");
        wt_entries.extend(page.entries);
        match page.next_after_path {
            Some(next) => wt_cursor = Some(next),
            None => break,
        }
    }
    assert_eq!(wt_entries.len(), expected_tip_entries);
    assert_eq!(wt_pages, 13);

    // 2. first_parent_commit_range paginates all 140 commits cleanly.
    let mut ranged = Vec::with_capacity(TOTAL_COMMITS);
    let mut next_range = Some(tip);
    let mut range_pages = 0_usize;
    while let Some(start) = next_range {
        range_pages += 1;
        let page = first_parent_commit_range(
            &repo,
            format,
            start,
            None,
            CommitRangeOptions {
                limit: 50,
                ..CommitRangeOptions::default()
            },
        )
        .expect("commit-range scale page");
        ranged.extend(page.commits.iter().map(|c| c.id));
        next_range = page.next_commit;
    }
    assert_eq!(range_pages, 3);
    let mut expected_order = commits.clone();
    expected_order.reverse();
    assert_eq!(ranged, expected_order);

    // 3. last_changes_window under DEFAULT_LAST_CHANGES_MAX_TREE_ENTRIES (200k) with
    // max_commits=2048 stops cleanly at commit boundaries across >=2 windows with ZERO Budget
    // refusals and resolves 100% of all 12,016 tip paths identically to a 500k single-window walk.
    let mut merged = BTreeMap::new();
    let mut start = Some(tip);
    let mut windows = 0_usize;
    let mut total_scanned = 0_usize;
    let mut total_tree_entries = 0_usize;
    while let Some(commit) = start {
        windows += 1;
        let mut after = None;
        let (scanned_this_window, visited_this_window) = loop {
            let page = last_changes_window(
                &repo,
                format,
                commit,
                &LastChangesOptions {
                    max_commits: 2048,
                    max_tree_entries: DEFAULT_LAST_CHANGES_MAX_TREE_ENTRIES,
                    limit: MAX_LAST_CHANGES_LIMIT,
                    after_path: after.clone(),
                    ..LastChangesOptions::default()
                },
            )
            .expect("default-budget scale last-changes window must not 413");
            assert!(page.commits_scanned >= 1);
            assert!(page.tree_entries_visited <= DEFAULT_LAST_CHANGES_MAX_TREE_ENTRIES);
            for entry in page.entries {
                merged.entry(entry.path).or_insert(entry.commit_id);
            }
            if let Some(next_after) = page.next_after_path {
                after = Some(next_after);
            } else {
                start = page.next_commit;
                break (page.commits_scanned, page.tree_entries_visited);
            }
        };
        total_scanned += scanned_this_window;
        total_tree_entries += visited_this_window;
    }
    assert!(
        windows >= 2,
        "expected default 200k budget to split cleanly across >=2 windows, got {windows} (visited={total_tree_entries})"
    );
    assert_eq!(total_scanned, TOTAL_COMMITS);
    assert!(
        total_tree_entries > DEFAULT_LAST_CHANGES_MAX_TREE_ENTRIES,
        "scale fixture must exceed single-window 200k default budget (visited={total_tree_entries})"
    );
    assert_eq!(merged.len(), expected_tip_entries);

    // Compare against a single 500k-ceiling walk to prove exact path-for-path equivalence.
    let mut single_window = BTreeMap::new();
    let mut after = None;
    loop {
        let page = last_changes_window(
            &repo,
            format,
            tip,
            &LastChangesOptions {
                max_commits: 2048,
                max_tree_entries: MAX_LAST_CHANGES_MAX_TREE_ENTRIES,
                limit: MAX_LAST_CHANGES_LIMIT,
                after_path: after.clone(),
                ..LastChangesOptions::default()
            },
        )
        .expect("500k ceiling walk");
        assert!(page.root_reached);
        assert_eq!(page.commits_scanned, TOTAL_COMMITS);
        for entry in page.entries {
            single_window.insert(entry.path, entry.commit_id);
        }
        match page.next_after_path {
            Some(next) => after = Some(next),
            None => break,
        }
    }
    assert_eq!(merged, single_window);
    assert_eq!(merged.get(b"README.md".as_slice()), Some(&c0));
    for (path, expected_cid) in &expected_file_commit {
        assert_eq!(merged.get(path), Some(expected_cid));
    }
    for (d, expected_cid) in expected_dir_commit.iter().enumerate() {
        assert_eq!(
            merged.get(format!("pkg_{d:02}").as_bytes()),
            Some(expected_cid)
        );
    }
}
