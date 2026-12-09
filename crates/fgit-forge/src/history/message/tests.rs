use super::*;
use crate::preparation::{CommitInput, MergeEntry, MergeObjectSource, MergeSourceError};
use fgit_crypto::{GitObjectKind, git_object_id};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::fmt::Write as _;

struct Source {
    format: GitHashAlgorithm,
    commits: BTreeMap<GitOid, (CommitInput, Vec<u8>)>,
    body_reads: Cell<usize>,
    cancel_after_reads: Cell<usize>,
}
impl Source {
    fn new(format: GitHashAlgorithm) -> Self {
        Self {
            format,
            commits: BTreeMap::new(),
            body_reads: Cell::new(0),
            cancel_after_reads: Cell::new(usize::MAX),
        }
    }
    fn add_commit(&mut self, parents: &[GitOid], message: Option<&[u8]>) -> GitOid {
        let tree = git_object_id(self.format, GitObjectKind::Tree, b"");
        let mut header = format!("tree {tree}\n");
        for parent in parents {
            writeln!(header, "parent {parent}").unwrap();
        }
        header.push_str(
            "author HeaderNeedle <a@invalid> 1 +0000\ncommitter HeaderNeedle <c@invalid> 1 +0000\n",
        );
        let mut body = header.into_bytes();
        if let Some(message) = message {
            body.push(b'\n');
            body.extend_from_slice(message);
        }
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
        if self.body_reads.get() >= self.cancel_after_reads.get() {
            Err(MergeSourceError::Cancelled)
        } else {
            Ok(())
        }
    }
    fn commit(&self, id: GitOid) -> Result<CommitInput, MergeSourceError> {
        self.commits
            .get(&id)
            .map(|row| row.0.clone())
            .ok_or(MergeSourceError::Unavailable(id))
    }
    fn tree(&self, _: GitOid) -> Result<Vec<MergeEntry>, MergeSourceError> {
        panic!("message search must not read trees")
    }
    fn blob(&self, _: GitOid) -> Result<Vec<u8>, MergeSourceError> {
        panic!("message search must not read blobs")
    }
}
impl HistorySource for Source {
    fn commit_body(&self, id: GitOid) -> Result<Vec<u8>, MergeSourceError> {
        self.body_reads.set(self.body_reads.get() + 1);
        self.commits
            .get(&id)
            .map(|row| row.1.clone())
            .ok_or(MergeSourceError::Unavailable(id))
    }
}
fn options(needle: &[u8]) -> MessageLogOptions {
    MessageLogOptions {
        message_contains: needle.to_vec(),
        log: LogOptions::default(),
    }
}
fn ids(page: &HistoryPage) -> Vec<GitOid> {
    page.commits.iter().map(|row| row.id).collect()
}

#[test]
fn matching_precedes_pagination_and_preserves_full_graph_order_and_parent_identity() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut source = Source::new(format);
        let root = source.add_commit(&[], Some(b"fix root\n"));
        let left = source.add_commit(&[root], Some(b"fix left\n"));
        let right = source.add_commit(&[root], Some(b"fix right\n"));
        let merge = source.add_commit(&[left, right], Some(b"integration\n"));
        let tip = source.add_commit(&[merge], Some(b"release\n"));
        let mut query = options(b"fix");
        query.log.limit = 1;
        let first = message_history(&source, format, tip, &query).unwrap();
        assert_eq!(first.tip, tip);
        assert_eq!(first.total_commits, 3);
        assert_eq!(first.next_after, Some(1));
        assert_eq!(ids(&first), vec![left.min(right)]);
        assert_eq!(
            source.body_reads.get(),
            5,
            "all examined bodies are read exactly once"
        );
        query.log.after = 1;
        query.log.limit = 2;
        let last = message_history(&source, format, tip, &query).unwrap();
        assert_eq!(ids(&last), vec![left.max(right), root]);
        assert_eq!(last.commits[0].parents, vec![root]);
        assert_eq!(last.next_after, None);
        query.log.after = 3;
        assert!(
            message_history(&source, format, tip, &query)
                .unwrap()
                .commits
                .is_empty()
        );
        query.log.after = 4;
        assert_eq!(
            message_history(&source, format, tip, &query),
            Err(HistoryError::LineRange)
        );
        let merge_page = message_history(&source, format, tip, &options(b"integration")).unwrap();
        assert_eq!(merge_page.commits[0].parents, vec![left, right]);
    }
}

#[test]
fn messages_are_raw_bytes_and_headers_and_separator_free_imports_do_not_match() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut source = Source::new(format);
        let imported = source.add_commit(&[], None);
        let raw = source.add_commit(&[imported], Some(b"Title\nbody\xff\0tail\n"));
        let tip = source.add_commit(&[raw], Some(b"other\n"));
        for needle in [b"HeaderNeedle".as_slice(), b"title", b"absent"] {
            let page = message_history(&source, format, tip, &options(needle)).unwrap();
            assert_eq!((page.total_commits, page.next_after), (0, None));
            assert!(page.commits.is_empty());
        }
        let page = message_history(&source, format, tip, &options(b"Title\nbody\xff\0")).unwrap();
        assert_eq!(ids(&page), vec![raw]);
        assert_eq!(page.commits[0].body, source.commits[&raw].1);
        for needle in [vec![], vec![b'x'; MAX_MESSAGE_CONTAINS_BYTES + 1]] {
            assert_eq!(
                message_history(&source, format, tip, &options(&needle)),
                Err(HistoryError::InvalidOptions)
            );
        }
    }
}

#[test]
fn nonmatches_skipped_matches_and_the_tail_all_consume_metadata_budget() {
    let mut source = Source::new(GitHashAlgorithm::Sha256);
    let root = source.add_commit(&[], Some(b"match root"));
    let middle = source.add_commit(&[root], Some(b"match middle"));
    let tip = source.add_commit(&[middle], Some(b"irrelevant tip"));
    let total: usize = source.commits.values().map(|row| row.1.len()).sum();
    let mut query = options(b"match");
    query.log.limit = 1;
    query.log.limits.max_metadata_bytes = total;
    assert_eq!(
        ids(&message_history(&source, source.format, tip, &query).unwrap()),
        vec![middle]
    );
    query.log.after = 1;
    assert_eq!(
        ids(&message_history(&source, source.format, tip, &query).unwrap()),
        vec![root]
    );
    query.log.limits.max_metadata_bytes = total - 1;
    assert_eq!(
        message_history(&source, source.format, tip, &query),
        Err(HistoryError::Budget("metadata bytes"))
    );
    query.log.after = 0;
    query.message_contains = b"not present".to_vec();
    assert_eq!(
        message_history(&source, source.format, tip, &query),
        Err(HistoryError::Budget("metadata bytes"))
    );
    query.log.limits.max_metadata_bytes = total;
    query.log.limits.max_commits = 2;
    assert!(matches!(
        message_history(&source, source.format, tip, &query),
        Err(HistoryError::Budget(_))
    ));
}

#[test]
fn corrupt_nonmatching_ancestors_missing_history_and_cancellation_never_truncate_success() {
    let mut source = Source::new(GitHashAlgorithm::Sha1);
    let root = source.add_commit(&[], Some(b"irrelevant"));
    let tip = source.add_commit(&[root], Some(b"match"));
    let mut query = options(b"match");
    query.log.limit = 1;
    source.commits.get_mut(&root).unwrap().1.push(b'!');
    assert_eq!(
        message_history(&source, source.format, tip, &query),
        Err(HistoryError::InvalidObject(root))
    );
    source.commits.get_mut(&root).unwrap().1.pop();
    source.body_reads.set(0);
    source.cancel_after_reads.set(1);
    assert_eq!(
        message_history(&source, source.format, tip, &query),
        Err(HistoryError::Source(MergeSourceError::Cancelled))
    );
    source.cancel_after_reads.set(usize::MAX);
    source.commits.remove(&root);
    assert_eq!(
        message_history(&source, source.format, tip, &query),
        Err(HistoryError::Source(MergeSourceError::Unavailable(root)))
    );
}
