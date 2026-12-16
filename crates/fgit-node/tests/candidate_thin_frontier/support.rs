//! Shared real-node fixture for the public inspection target and its private
//! pack-limit cases. Every original is imported through canonical admission.

#[path = "core.rs"]
mod core;
pub use core::{Entry, Scratch, commit, corrupt_object, pack};

use super::{NodeConfig, OneNode};
use fgit_git_object::ObjectType;
use fgit_types::{GitHashAlgorithm, GitOid};
use std::ops::{Deref, DerefMut};

pub struct History {
    core: core::History,
    pub source: GitOid,
    pub reused_blob: Option<GitOid>,
    pub secret: GitOid,
}

impl Deref for History {
    type Target = core::History;

    fn deref(&self) -> &Self::Target {
        &self.core
    }
}

impl DerefMut for History {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.core
    }
}

/// Native review includes directory identities as well as the edited file.
/// Check every record so retaining those directories cannot hide an extra
/// file change, an incorrect identity, or missing text evidence.
pub fn assert_deep_file_change(
    comparison: &fgit_forge::review::SourceComparison,
    history: &History,
) {
    use fgit_forge::review::{ChangeKind, EntryIdentity, ReviewContent};

    let entries = &comparison.entries;
    assert_eq!(
        entries
            .iter()
            .map(|entry| entry.path.as_slice())
            .collect::<Vec<_>>(),
        [
            b"z".as_slice(),
            b"z/deep".as_slice(),
            b"z/deep/file".as_slice()
        ]
    );
    for (entry, mode, old, new) in [
        (&entries[0], 0o040000, history.old_dir, history.new_dir),
        (&entries[1], 0o040000, history.old_deep, history.new_deep),
        (&entries[2], 0o100644, history.leaf, history.changed),
    ] {
        assert_eq!(entry.kind, ChangeKind::Modified);
        assert_eq!(entry.before, Some(EntryIdentity { mode, oid: old }));
        assert_eq!(entry.after, Some(EntryIdentity { mode, oid: new }));
    }
    assert_eq!(entries[0].content, ReviewContent::ObjectOnly);
    assert_eq!(entries[1].content, ReviewContent::ObjectOnly);
    let ReviewContent::Text {
        additions,
        deletions,
        before_bytes,
        after_bytes,
        hunks,
        ..
    } = &entries[2].content
    else {
        panic!("the edited file requires actual text review evidence");
    };
    assert_eq!((*additions, *deletions), (1, 1));
    assert_eq!(*before_bytes, history.originals[&history.leaf].1.len());
    assert_eq!(*after_bytes, history.uploaded[&history.changed].1.len());
    assert_eq!(hunks.len(), 1);
    assert_eq!(hunks[0].before, history.originals[&history.leaf].1);
    assert_eq!(hunks[0].after, history.uploaded[&history.changed].1);
}

pub fn fixture(root: &Scratch, format: GitHashAlgorithm) -> (OneNode, History) {
    wrap_fixture(core::build_fixture(root, format, None))
}

pub fn fixture_with_reused_blob(
    root: &Scratch,
    format: GitHashAlgorithm,
    blob_bytes: usize,
) -> (OneNode, History) {
    wrap_fixture(core::build_fixture(root, format, Some(blob_bytes)))
}

fn wrap_fixture(
    (node, core, source, reused_blob, secret): (
        OneNode,
        core::History,
        GitOid,
        Option<GitOid>,
        GitOid,
    ),
) -> (OneNode, History) {
    (
        node,
        History {
            core,
            source,
            reused_blob,
            secret,
        },
    )
}

impl History {
    pub fn thick_entries(&self) -> Vec<Entry> {
        [
            self.changed,
            self.new_deep,
            self.new_dir,
            self.new_root,
            self.candidate,
        ]
        .iter()
        .map(|id| {
            let (kind, body) = &self.uploaded[id];
            let code = match kind {
                ObjectType::Commit => 1,
                ObjectType::Tree => 2,
                ObjectType::Blob => 3,
                ObjectType::Tag => 4,
            };
            Entry::Direct(code, body.clone())
        })
        .collect()
    }
}

pub fn bundle(history: &History, entries: &[Entry]) -> Vec<u8> {
    let format = history.parent.algorithm();
    let mut bytes = format!(
        "# v3 git bundle\n@object-format={}\n-{} parent\n{} refs/heads/main\n\n",
        format.as_str(),
        history.parent,
        history.candidate
    )
    .into_bytes();
    bytes.extend(pack(format, entries));
    bytes
}
