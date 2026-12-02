//! Run the real pure merge/resolution planners before classifying their result.
//! This exercises combined content input and marker-output bounds without
//! fabricating a ContentMergeError or claiming a persisted-node transport run.
use super::*;
use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_forge::preparation::resolution::{ResolutionInputs, prepare_resolved_merge};
use fgit_forge::preparation::{
    CommitInput, MergeEntry, MergeMetadata, MergeObjectSource, MergeSourceError, PreparationError,
    PreparationLimits,
};
use std::cell::Cell;
use std::collections::BTreeMap;

const SOURCE_PATH: &[u8] = b"private-\xff";

#[derive(Default)]
struct Source {
    commits: BTreeMap<GitOid, CommitInput>,
    trees: BTreeMap<GitOid, Vec<MergeEntry>>,
    blobs: BTreeMap<GitOid, Vec<u8>>,
    cancelled: Cell<bool>,
}

impl Source {
    fn add_commit(
        &mut self,
        format: GitHashAlgorithm,
        bytes: &[u8],
        parents: &[GitOid],
        label: &str,
    ) -> GitOid {
        let blob = git_object_id(format, GitObjectKind::Blob, bytes);
        self.blobs.insert(blob, bytes.to_vec());
        let mut tree_body = b"100644 ".to_vec();
        tree_body.extend_from_slice(SOURCE_PATH);
        tree_body.push(0);
        tree_body.extend_from_slice(blob.as_bytes());
        let tree = git_object_id(format, GitObjectKind::Tree, &tree_body);
        self.trees.insert(
            tree,
            vec![MergeEntry {
                name: SOURCE_PATH.to_vec(),
                mode: 0o100644,
                oid: blob,
            }],
        );
        let parents_text = parents
            .iter()
            .map(|parent| format!("parent {parent}\n"))
            .collect::<String>();
        let body = format!(
            "tree {tree}\n{parents_text}author T <t@example.invalid> 1 +0000\ncommitter T <t@example.invalid> 1 +0000\n\n{label}\n"
        );
        let commit = git_object_id(format, GitObjectKind::Commit, body.as_bytes());
        self.commits.insert(
            commit,
            CommitInput {
                tree,
                parents: parents.to_vec(),
            },
        );
        commit
    }
}

impl MergeObjectSource for Source {
    fn checkpoint(&self) -> Result<(), MergeSourceError> {
        if self.cancelled.get() {
            Err(MergeSourceError::Cancelled)
        } else {
            Ok(())
        }
    }

    fn commit(&self, id: GitOid) -> Result<CommitInput, MergeSourceError> {
        self.commits
            .get(&id)
            .cloned()
            .ok_or(MergeSourceError::Unavailable(id))
    }

    fn tree(&self, id: GitOid) -> Result<Vec<MergeEntry>, MergeSourceError> {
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
}

#[test]
fn real_content_limits_remain_resource_errors_and_the_permitted_twin_resolves() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut source = Source::default();
        let base = source.add_commit(format, b"base\n", &[], "base");
        let target = source.add_commit(format, b"ours\n", &[base], "target");
        let incoming = source.add_commit(format, b"theirs\n", &[base], "incoming");
        let inputs = ResolutionInputs {
            base,
            target,
            source: incoming,
        };
        let resolutions = [ConflictResolution {
            path: SOURCE_PATH.to_vec(),
            choice: ResolutionChoice::Theirs,
        }];
        let metadata = MergeMetadata {
            author: "T <t@example.invalid>".into(),
            committer: "T <t@example.invalid>".into(),
            timestamp: 2,
            message: b"resolved\n".to_vec(),
        };
        // Each source fits independently. The first envelope cannot fit their
        // combined input; the second fits input but not the conflict markers.
        for max_text_bytes in [16, 32] {
            let error = prepare_resolved_merge(
                &source,
                format,
                inputs,
                &resolutions,
                &metadata,
                PreparationLimits {
                    max_text_bytes,
                    ..PreparationLimits::default()
                },
            )
            .unwrap_err();
            assert!(matches!(
                &error,
                ResolutionError::Preparation(PreparationError::Content { path, .. })
                    if path.as_slice() == SOURCE_PATH
            ));
            let public = resolution_error(&error);
            assert_eq!(public.code, "resource_limit");
            assert!(!public.invalid);
        }

        let limits = PreparationLimits {
            max_text_bytes: 128,
            ..PreparationLimits::default()
        };
        let permitted = prepare_resolved_merge(
            &source,
            format,
            inputs,
            &resolutions,
            &metadata,
            limits,
        )
        .unwrap();
        assert_eq!(permitted.plan.target, target);
        assert_eq!(permitted.plan.source, incoming);
        assert_eq!(permitted.resolutions.len(), 1);
        assert_eq!(
            permitted.resolutions[0].result.as_ref().unwrap().oid,
            git_object_id(format, GitObjectKind::Blob, b"theirs\n")
        );

        source.cancelled.set(true);
        let stopped = prepare_resolved_merge(
            &source,
            format,
            inputs,
            &resolutions,
            &metadata,
            limits,
        )
        .unwrap_err();
        assert_eq!(resolution_error(&stopped).code, "resolution_cancelled");
        source.cancelled.set(false);
        assert_eq!(
            prepare_resolved_merge(
                &source,
                format,
                inputs,
                &resolutions,
                &metadata,
                limits,
            )
            .unwrap(),
            permitted
        );
    }
}

#[test]
fn content_source_diagnostics_cannot_be_relabelled_as_a_work_refusal() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let private = git_object_id(format, GitObjectKind::Blob, b"private cancellation resource");
        for error in [
            PreparationError::Source(MergeSourceError::Unavailable(private)),
            PreparationError::Source(MergeSourceError::InvalidObject(private)),
            PreparationError::InvalidTree,
        ] {
            let public = resolution_error(&ResolutionError::Preparation(error));
            assert_eq!(public.code, "pull_resolution_failed");
            assert!(!public.invalid);
        }
    }
}
