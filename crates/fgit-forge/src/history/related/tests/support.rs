use super::*;
use std::cell::{Cell, RefCell};
use std::fmt::Write as _;

pub(super) struct Source {
    pub(super) format: GitHashAlgorithm,
    pub(super) commits: BTreeMap<GitOid, (CommitInput, Vec<u8>)>,
    pub(super) trees: BTreeMap<GitOid, Vec<MergeEntry>>,
    pub(super) commit_reads: RefCell<Vec<GitOid>>,
    pub(super) tree_reads: RefCell<Vec<GitOid>>,
    pub(super) checkpoints: Cell<usize>,
    pub(super) stop_at: Cell<usize>,
}
impl Source {
    pub(super) fn new(format: GitHashAlgorithm) -> Self {
        Self {
            format,
            commits: BTreeMap::new(),
            trees: BTreeMap::new(),
            commit_reads: RefCell::new(Vec::new()),
            tree_reads: RefCell::new(Vec::new()),
            checkpoints: Cell::new(0),
            stop_at: Cell::new(usize::MAX),
        }
    }

    pub(super) fn blob_id(&self, label: &[u8]) -> GitOid {
        git_object_id(self.format, GitObjectKind::Blob, label)
    }

    pub(super) fn add_tree(&mut self, rows: &[(&[u8], u32, GitOid)]) -> GitOid {
        let mut entries: Vec<_> = rows
            .iter()
            .map(|(name, mode, oid)| MergeEntry {
                name: name.to_vec(),
                mode: *mode,
                oid: *oid,
            })
            .collect();
        entries.sort_by(|a, b| {
            let mut a_name = a.name.clone();
            let mut b_name = b.name.clone();
            if a.mode == 0o040000 {
                a_name.push(b'/');
            }
            if b.mode == 0o040000 {
                b_name.push(b'/');
            }
            a_name.cmp(&b_name)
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

    pub(super) fn add_commit(&mut self, tree: GitOid, parents: &[GitOid], label: &str) -> GitOid {
        let mut body = format!("tree {tree}\n");
        for parent in parents {
            writeln!(body, "parent {parent}").unwrap();
        }
        write!(
            body,
            "author Test <a@example.invalid> 1 +0000\ncommitter Test <a@example.invalid> 1 +0000\n\n{label}"
        )
        .unwrap();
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

    pub(super) fn reset(&self) {
        self.commit_reads.borrow_mut().clear();
        self.tree_reads.borrow_mut().clear();
        self.checkpoints.set(0);
        self.stop_at.set(usize::MAX);
    }
}

impl MergeObjectSource for Source {
    fn checkpoint(&self) -> Result<(), MergeSourceError> {
        let n = self.checkpoints.get() + 1;
        self.checkpoints.set(n);
        if n >= self.stop_at.get() {
            Err(MergeSourceError::Cancelled)
        } else {
            Ok(())
        }
    }

    fn commit(&self, id: GitOid) -> Result<CommitInput, MergeSourceError> {
        self.commits
            .get(&id)
            .map(|(value, _)| value.clone())
            .ok_or(MergeSourceError::Unavailable(id))
    }

    fn tree(&self, id: GitOid) -> Result<Vec<MergeEntry>, MergeSourceError> {
        self.tree_reads.borrow_mut().push(id);
        self.trees
            .get(&id)
            .cloned()
            .ok_or(MergeSourceError::Unavailable(id))
    }

    fn blob(&self, _: GitOid) -> Result<Vec<u8>, MergeSourceError> {
        panic!("related-file discovery must never read a blob")
    }
}

impl HistorySource for Source {
    fn commit_body(&self, id: GitOid) -> Result<Vec<u8>, MergeSourceError> {
        self.commit_reads.borrow_mut().push(id);
        self.commits
            .get(&id)
            .map(|(_, body)| body.clone())
            .ok_or(MergeSourceError::Unavailable(id))
    }
}

pub(super) fn options(seeds: &[&[u8]], max_commits: usize) -> RelatedOptions {
    RelatedOptions {
        seed_paths: seeds.iter().map(|path| path.to_vec()).collect(),
        max_commits,
        ..RelatedOptions::default()
    }
}

pub(super) fn fixture(format: GitHashAlgorithm) -> (Source, Vec<GitOid>, GitOid, GitOid) {
    let mut source = Source::new(format);
    let s0 = source.blob_id(b"seed0");
    let s1 = source.blob_id(b"seed1");
    let s2 = source.blob_id(b"seed2");
    let s3 = source.blob_id(b"seed3");
    let a0 = source.blob_id(b"a0");
    let a1 = source.blob_id(b"a1");
    let a2 = source.blob_id(b"a2");
    let b0 = source.blob_id(b"b0");
    let b1 = source.blob_id(b"b1");
    let tree0 = source.add_tree(&[
        (b"seed", 0o100644, s0),
        (b"alpha", 0o100644, a0),
        (b"beta", 0o100644, b0),
    ]);
    let c0 = source.add_commit(tree0, &[], "root");
    let tree1 = source.add_tree(&[
        (b"seed", 0o100644, s1),
        (b"alpha", 0o100644, a1),
        (b"beta", 0o100644, b0),
    ]);
    let c1 = source.add_commit(tree1, &[c0], "alpha");
    let tree2 = source.add_tree(&[
        (b"seed", 0o100644, s2),
        (b"alpha", 0o100644, a1),
        (b"beta", 0o100755, b1),
    ]);
    let c2 = source.add_commit(tree2, &[c1], "beta");
    let tree3 = source.add_tree(&[
        (b"seed", 0o100644, s3),
        (b"alpha", 0o100644, a2),
        (b"beta", 0o100755, b1),
    ]);
    let c3 = source.add_commit(tree3, &[c2], "alpha again");
    (source, vec![c0, c1, c2, c3], a2, b1)
}
