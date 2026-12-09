use super::*;
use crate::history::commit_history;
use crate::preparation::{CommitInput, MergeEntry, MergeObjectSource, MergeSourceError};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fmt::Write as _;

struct Source {
    format: GitHashAlgorithm,
    commits: BTreeMap<GitOid, (CommitInput, Vec<u8>)>,
    reads: RefCell<Vec<GitOid>>,
    checkpoints: Cell<usize>,
    stop_at: Cell<usize>,
}
impl Source {
    fn new(format: GitHashAlgorithm) -> Self {
        Self {
            format,
            commits: BTreeMap::new(),
            reads: RefCell::new(Vec::new()),
            checkpoints: Cell::new(0),
            stop_at: Cell::new(usize::MAX),
        }
    }
    fn add(&mut self, parents: &[GitOid], message: &str) -> GitOid {
        let tree = git_object_id(self.format, GitObjectKind::Tree, b"");
        let mut body = format!("tree {tree}\n");
        for parent in parents {
            writeln!(body, "parent {parent}").unwrap();
        }
        write!(body,
            "author Untrusted <u@example.invalid> 1 +0000\ncommitter Untrusted <u@example.invalid> 1 +0000\n\n{message}"
        ).unwrap();
        let body = body.into_bytes();
        let id = git_object_id(self.format, GitObjectKind::Commit, &body);
        self.commits.insert(
            id,
            (
                CommitInput {
                    tree,
                    parents: parents.to_vec(),
                },
                body,
            ),
        );
        id
    }
}
impl MergeObjectSource for Source {
    fn checkpoint(&self) -> Result<(), MergeSourceError> {
        let next = self.checkpoints.get() + 1;
        self.checkpoints.set(next);
        if next >= self.stop_at.get() {
            Err(MergeSourceError::Cancelled)
        } else {
            Ok(())
        }
    }
    fn commit(&self, id: GitOid) -> Result<CommitInput, MergeSourceError> {
        self.commits
            .get(&id)
            .map(|(metadata, _)| metadata.clone())
            .ok_or(MergeSourceError::Unavailable(id))
    }
    fn tree(&self, _: GitOid) -> Result<Vec<MergeEntry>, MergeSourceError> {
        panic!("first-parent history never reads trees")
    }
    fn blob(&self, _: GitOid) -> Result<Vec<u8>, MergeSourceError> {
        panic!("first-parent history never reads blobs")
    }
}
impl HistorySource for Source {
    fn commit_body(&self, id: GitOid) -> Result<Vec<u8>, MergeSourceError> {
        self.reads.borrow_mut().push(id);
        self.commits
            .get(&id)
            .map(|(_, body)| body.clone())
            .ok_or(MergeSourceError::Unavailable(id))
    }
}

#[test]
fn recent_pages_succeed_above_the_unchanged_full_graph_ceiling_in_both_formats() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut source = Source::new(format);
        let mut chain = vec![source.add(&[], "root")];
        for n in 1..4098 {
            chain.push(source.add(&[*chain.last().unwrap()], &n.to_string()));
        }
        let tip = *chain.last().unwrap();
        let query = LogOptions {
            limit: 3,
            ..LogOptions::default()
        };
        assert_eq!(
            commit_history(&source, format, tip, query),
            Err(HistoryError::Budget("commits"))
        );
        let page = first_parent_history(&source, format, tip, query).unwrap();
        let expected: Vec<_> = chain.iter().rev().take(3).copied().collect();
        assert_eq!(
            page.commits
                .iter()
                .map(|commit| commit.id)
                .collect::<Vec<_>>(),
            expected
        );
        assert_eq!(*source.reads.borrow(), expected);
        assert_eq!(page.visited_commits, 3);
        assert_eq!(page.visited_parent_edges, 3);
        assert_eq!(page.next_after, Some(3));
        assert!(!page.root_reached);
        source.reads.borrow_mut().clear();
        let next =
            first_parent_history(&source, format, tip, LogOptions { after: 3, ..query }).unwrap();
        assert_eq!(next.commits[0].id, chain[chain.len() - 4]);
        assert_eq!(next.visited_commits, 6);
        assert_eq!(source.reads.borrow().len(), 6);
        assert_eq!(
            first_parent_history(&source, format, tip, query).unwrap(),
            page
        );
        let sparse = message::FirstParentMessageOptions {
            message_contains: b"4096".to_vec(),
            cursor: None,
            limit: 1,
            scan_limit: 3,
            limits: HistoryLimits::default(),
        };
        source.reads.borrow_mut().clear();
        let matched = message::first_parent_message_history(&source, format, tip, &sparse).unwrap();
        matched.validate(&sparse).unwrap();
        assert_eq!(matched.commits[0].id, chain[4096]);
        assert_eq!(*source.reads.borrow(), [tip, chain[4096]]);
        let horizon = message::FirstParentMessageOptions {
            message_contains: b"missing".to_vec(),
            scan_limit: 4096,
            ..sparse
        };
        let bounded =
            message::first_parent_message_history(&source, format, tip, &horizon).unwrap();
        bounded.validate(&horizon).unwrap();
        assert!(bounded.commits.is_empty());
        assert_eq!(bounded.visited_commits, 4096);
        assert_eq!(bounded.stop_reason(&horizon), "commit_limit");
        assert!(!bounded.root_reached);
        assert_eq!(bounded.next_after, None);
    }
}

#[test]
fn stored_first_parent_order_is_explicit_and_side_history_is_not_read() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut source = Source::new(format);
        let first = source.add(&[], "first root");
        let side = source.add(&[], "side root");
        let tip = source.add(&[first, side, first], "merge");
        source.commits.remove(&side);
        let page = first_parent_history(&source, format, tip, LogOptions::default()).unwrap();
        assert_eq!(
            page.commits
                .iter()
                .map(|commit| commit.id)
                .collect::<Vec<_>>(),
            [tip, first]
        );
        assert_eq!(page.commits[0].parents, [first, side, first]);
        assert_eq!(page.visited_parent_edges, 3);
        assert!(page.root_reached);
        assert_eq!(page.next_after, None);
        assert_eq!(*source.reads.borrow(), [tip, first]);
    }
}

#[test]
fn prefix_page_edges_and_metadata_share_the_original_limits() {
    let format = GitHashAlgorithm::Sha1;
    let mut source = Source::new(format);
    let root = source.add(&[], "root");
    let tip = source.add(&[root, root], "merge");
    let mut query = LogOptions {
        limit: 1,
        limits: HistoryLimits {
            max_commits: 1,
            ..HistoryLimits::default()
        },
        ..LogOptions::default()
    };
    assert_eq!(
        first_parent_history(&source, format, tip, query)
            .unwrap()
            .next_after,
        Some(1)
    );
    query.after = 1;
    assert_eq!(
        first_parent_history(&source, format, tip, query),
        Err(HistoryError::Budget("commits"))
    );
    query.limits.max_commits = 2;
    let page = first_parent_history(&source, format, tip, query).unwrap();
    assert_eq!(page.commits[0].id, root);
    assert_eq!(page.visited_commits, 2);
    query.limits.max_edges = 1;
    assert_eq!(
        first_parent_history(&source, format, tip, query),
        Err(HistoryError::Budget("commit edges"))
    );
    query.limits.max_edges = 2;
    assert!(first_parent_history(&source, format, tip, query).is_ok());
    let total_bytes = source
        .commits
        .values()
        .map(|(_, body)| body.len())
        .sum::<usize>();
    query.limits.max_metadata_bytes = total_bytes - 1;
    assert_eq!(
        first_parent_history(&source, format, tip, query),
        Err(HistoryError::Budget("metadata bytes"))
    );
    query.limits.max_metadata_bytes = total_bytes;
    assert_eq!(
        first_parent_history(&source, format, tip, query)
            .unwrap()
            .metadata_bytes,
        total_bytes
    );
    query.after = 3;
    query.limits = HistoryLimits::default();
    assert_eq!(
        first_parent_history(&source, format, tip, query),
        Err(HistoryError::LineRange)
    );
}

#[test]
fn missing_corrupt_and_cancelled_visited_history_never_becomes_a_short_success() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut source = Source::new(format);
        let root = source.add(&[], "root");
        let tip = source.add(&[root], "tip");
        let query = LogOptions {
            limit: 1,
            ..LogOptions::default()
        };
        let saved = source.commits.remove(&root).unwrap();
        assert!(first_parent_history(&source, format, tip, query).is_ok());
        assert_eq!(
            first_parent_history(&source, format, tip, LogOptions { after: 1, ..query }),
            Err(HistoryError::Source(MergeSourceError::Unavailable(root)))
        );
        source.commits.insert(root, saved);
        source.commits.get_mut(&tip).unwrap().1.push(b'!');
        assert_eq!(
            first_parent_history(&source, format, tip, LogOptions { after: 1, ..query }),
            Err(HistoryError::InvalidObject(tip))
        );
        source.commits.get_mut(&tip).unwrap().1.pop();
        source.checkpoints.set(0);
        first_parent_history(&source, format, tip, query).unwrap();
        let checkpoints = source.checkpoints.get();
        for stop in 1..=checkpoints {
            source.checkpoints.set(0);
            source.stop_at.set(stop);
            assert_eq!(
                first_parent_history(&source, format, tip, query),
                Err(HistoryError::Source(MergeSourceError::Cancelled))
            );
        }
        source.stop_at.set(usize::MAX);
        assert!(first_parent_history(&source, format, tip, query).is_ok());
    }
}

#[test]
fn malformed_options_domains_and_cyclic_source_metadata_refuse() {
    let mut source = Source::new(GitHashAlgorithm::Sha1);
    let root = source.add(&[], "root");
    assert!(
        matches!(first_parent_history(&source, GitHashAlgorithm::Sha256, root, LogOptions::default()),
        Err(HistoryError::InvalidObject(id)) if id == root)
    );
    for query in [
        LogOptions {
            limit: 0,
            ..LogOptions::default()
        },
        LogOptions {
            limit: 101,
            ..LogOptions::default()
        },
        LogOptions {
            after: usize::MAX,
            ..LogOptions::default()
        },
        LogOptions {
            limits: HistoryLimits {
                max_commits: 4097,
                ..HistoryLimits::default()
            },
            ..LogOptions::default()
        },
    ] {
        assert_eq!(
            first_parent_history(&source, GitHashAlgorithm::Sha1, root, query),
            Err(HistoryError::InvalidOptions)
        );
    }
    source.commits.get_mut(&root).unwrap().0.parents.push(root);
    assert_eq!(
        first_parent_history(
            &source,
            GitHashAlgorithm::Sha1,
            root,
            LogOptions {
                limit: 1,
                ..LogOptions::default()
            }
        ),
        Err(HistoryError::CyclicHistory)
    );
}

#[test]
fn recent_message_windows_charge_nonmatches_skip_side_parents_and_resume_sparse_pages() {
    use super::message::{
        FirstParentMessageCursor, FirstParentMessageOptions, first_parent_message_history,
    };
    use fgit_types::{CANONICAL_CODEC_VERSION, DigestAlgorithmId, DigestBytes};

    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut source = Source::new(format);
        let root = source.add(&[], "Release old");
        let hit = source.add(&[root], "Release new");
        let absent_side = source.add(&[], "Release on other branch");
        let merge = source.add(&[hit, absent_side], "release");
        let tip = source.add(&[merge], "unrelated");
        source.commits.remove(&absent_side);
        let head = RepositoryAuthorityHeadId::from_digest(
            DigestAlgorithmId::try_new(1).unwrap(),
            CANONICAL_CODEC_VERSION,
            DigestBytes::try_new(&[7; 32]).unwrap(),
        );
        let reference = RefName::try_new(b"refs/heads/\xff").unwrap();
        let mut query = FirstParentMessageOptions {
            message_contains: b"Release".to_vec(),
            cursor: None,
            limit: 1,
            scan_limit: 2,
            limits: HistoryLimits::default(),
        };
        let page = first_parent_message_history(&source, format, tip, &query).unwrap();
        page.validate(&query).unwrap();
        assert!(page.commits.is_empty());
        assert_eq!(page.stop_reason(&query), "scan_limit");
        assert_eq!(page.visited_parent_edges, 3);
        assert_eq!(*source.reads.borrow(), [tip, merge]);
        let cursor = page.continuation(head, &reference).unwrap();
        assert_eq!(cursor.position.after, 2);
        assert_eq!(
            FirstParentMessageCursor::decode(&cursor.encode()).unwrap(),
            cursor
        );
        assert!(FirstParentCursor::decode(&cursor.encode()).is_err());
        assert!(FirstParentMessageCursor::decode(&cursor.position.encode()).is_err());
        query.cursor = Some(cursor);
        query.message_contains = b"release".to_vec();
        assert_eq!(
            first_parent_message_history(&source, format, tip, &query),
            Err(HistoryError::InvalidOptions)
        );
        query.message_contains = b"Release".to_vec();
        source.reads.borrow_mut().clear();
        let page = first_parent_message_history(&source, format, tip, &query).unwrap();
        page.validate(&query).unwrap();
        assert_eq!(page.stop_reason(&query), "match_limit");
        assert_eq!(page.commits[0].id, hit);
        assert_eq!(*source.reads.borrow(), [tip, merge, hit]);
        query.cursor = page.continuation(head, &reference);
        let last = first_parent_message_history(&source, format, tip, &query).unwrap();
        last.validate(&query).unwrap();
        assert_eq!(last.stop_reason(&query), "root_reached");
        assert_eq!(last.commits[0].id, root);
        assert!(last.continuation(head, &reference).is_none());

        query.cursor = None;
        query.message_contains = b"unrelated".to_vec();
        query.limits.max_commits = 1;
        let tied = first_parent_message_history(&source, format, tip, &query).unwrap();
        assert_eq!(tied.commits[0].id, tip);
        assert_eq!(tied.stop_reason(&query), "commit_limit");
        assert!(!tied.root_reached);
        query.cursor = tied.continuation(head, &reference);
        assert_eq!(
            first_parent_message_history(&source, format, tip, &query),
            Err(HistoryError::Budget("commits"))
        );
        query.limits.max_commits = 4;
        query.scan_limit = 3;
        let empty = first_parent_message_history(&source, format, tip, &query).unwrap();
        empty.validate(&query).unwrap();
        assert!(empty.commits.is_empty());
        assert_eq!(empty.visited_commits, 4);
        assert_eq!(empty.stop_reason(&query), "root_reached");
        assert_eq!(empty.next_after, None);
    }
}

#[test]
fn recent_message_search_returns_verified_commit_window_and_refuses_unverified_metadata() {
    use super::message::{FirstParentMessageOptions, first_parent_message_history};
    let format = GitHashAlgorithm::Sha1;
    let mut source = Source::new(format);
    let root = source.add(&[], "old");
    let tip = source.add(&[root], "new");
    let mut options = FirstParentMessageOptions {
        message_contains: b"Untrusted".to_vec(),
        cursor: None,
        limit: 5,
        scan_limit: 10,
        limits: HistoryLimits {
            max_commits: 1,
            ..HistoryLimits::default()
        },
    };
    let page = first_parent_message_history(&source, format, tip, &options).unwrap();
    page.validate(&options).unwrap();
    assert!(page.commits.is_empty()); // Author header is outside the message.
    assert_eq!(page.stop_reason(&options), "commit_limit");
    assert_eq!(page.next_after, Some(1));
    options.limits.max_commits = 2;
    let page = first_parent_message_history(&source, format, tip, &options).unwrap();
    page.validate(&options).unwrap();
    assert!(page.root_reached);
    assert!(page.commits.is_empty());
    options.limits.max_metadata_bytes = page.metadata_bytes - 1;
    assert_eq!(
        first_parent_message_history(&source, format, tip, &options),
        Err(HistoryError::Budget("metadata bytes"))
    );
    options.limits = HistoryLimits::default();
    source.commits.get_mut(&root).unwrap().1.push(0);
    assert_eq!(
        first_parent_message_history(&source, format, tip, &options),
        Err(HistoryError::InvalidObject(root))
    );
    source.stop_at.set(source.checkpoints.get() + 1);
    assert_eq!(
        first_parent_message_history(&source, format, tip, &options),
        Err(HistoryError::Source(MergeSourceError::Cancelled))
    );
}
