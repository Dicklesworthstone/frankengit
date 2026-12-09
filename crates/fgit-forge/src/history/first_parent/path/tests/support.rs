use super::*;
use crate::preparation::{CommitInput, MergeObjectSource};
use fgit_types::{CANONICAL_CODEC_VERSION, DigestAlgorithmId, DigestBytes};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fmt::Write as _;

pub(super) struct Source {
    pub format: GitHashAlgorithm,
    pub commits: BTreeMap<GitOid, (CommitInput, Vec<u8>)>,
    pub trees: BTreeMap<GitOid, Vec<MergeEntry>>,
    pub body_reads: RefCell<Vec<GitOid>>,
    pub checkpoints: Cell<usize>,
    pub stop_at: Cell<usize>,
}

impl Source {
    pub fn new(format: GitHashAlgorithm) -> Self {
        Self {
            format,
            commits: BTreeMap::new(),
            trees: BTreeMap::new(),
            body_reads: RefCell::new(Vec::new()),
            checkpoints: Cell::new(0),
            stop_at: Cell::new(usize::MAX),
        }
    }

    pub fn entry(&self, name: &[u8], mode: u32, bytes: &[u8]) -> MergeEntry {
        MergeEntry {
            name: name.to_vec(),
            mode,
            oid: git_object_id(self.format, GitObjectKind::Blob, bytes),
        }
    }

    pub fn add_tree(&mut self, mut entries: Vec<MergeEntry>) -> GitOid {
        entries.sort_by_key(|entry| {
            let mut key = entry.name.clone();
            key.push(if entry.mode == 0o040000 { b'/' } else { 0 });
            key
        });
        let mut body = Vec::new();
        for entry in &entries {
            body.extend_from_slice(format!("{:o} ", entry.mode).as_bytes());
            body.extend_from_slice(&entry.name);
            body.push(0);
            body.extend_from_slice(entry.oid.as_bytes());
        }
        let id = git_object_id(self.format, GitObjectKind::Tree, &body);
        self.trees.insert(id, entries);
        id
    }

    pub fn add_commit(&mut self, tree: GitOid, parents: &[GitOid], label: &str) -> GitOid {
        let mut body = format!("tree {tree}\n");
        for parent in parents {
            writeln!(body, "parent {parent}").unwrap();
        }
        writeln!(body, "author Untrusted <a@invalid> 1 +0000\ncommitter Untrusted <a@invalid> 1 +0000\n\n{label}").unwrap();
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
            .map(|(commit, _)| commit.clone())
            .ok_or(MergeSourceError::Unavailable(id))
    }
    fn tree(&self, id: GitOid) -> Result<Vec<MergeEntry>, MergeSourceError> {
        self.trees
            .get(&id)
            .cloned()
            .ok_or(MergeSourceError::Unavailable(id))
    }
    fn blob(&self, _: GitOid) -> Result<Vec<u8>, MergeSourceError> {
        panic!("path history must not read blob content or follow links")
    }
}

impl HistorySource for Source {
    fn commit_body(&self, id: GitOid) -> Result<Vec<u8>, MergeSourceError> {
        self.body_reads.borrow_mut().push(id);
        self.commits
            .get(&id)
            .map(|(_, body)| body.clone())
            .ok_or(MergeSourceError::Unavailable(id))
    }
}

pub(super) fn options(path: &[u8]) -> FirstParentPathOptions {
    FirstParentPathOptions {
        path: path.to_vec(),
        ..FirstParentPathOptions::default()
    }
}

pub(super) fn ids(page: &FirstParentPathPage) -> Vec<GitOid> {
    page.commits.iter().map(|commit| commit.id).collect()
}

pub(super) fn cursor(tip: GitOid, path: &[u8], after: usize) -> FirstParentPathCursor {
    FirstParentPathCursor {
        source_head: RepositoryAuthorityHeadId::from_digest(
            DigestAlgorithmId::try_new(1).unwrap(),
            CANONICAL_CODEC_VERSION,
            DigestBytes::try_new(&[0xab; 32]).unwrap(),
        ),
        reference: RefName::try_new(b"refs/heads/main").unwrap(),
        tip,
        path: path.to_vec(),
        after,
    }
}
