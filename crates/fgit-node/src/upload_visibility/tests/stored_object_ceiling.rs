//! frankengit-ryqh: a root whose objects were written under a larger object
//! ceiling and are served under a smaller one. The visible-graph proof reads
//! every blob's header, and the fabric refuses a stored file over its bound
//! before reading it. That refusal is a size bound and must be reported as
//! one, naming the flag that raises it. It used to come back as
//! `MissingCanonicalObject`, which reads like data loss. A genuinely absent
//! object stays `MissingCanonicalObject`, and the same root under a ceiling
//! that admits the blob serves.

use super::*;
use crate::{GitDaemonSessionTimeout, GitDaemonSessionWorkScaling, NodeGitDaemonServeRefusal};
use fgit_object_fabric::fabric::{StorageOperation, StoreRefusal};

/// Larger than [`SMALL_CEILING`] by more than any envelope, smaller than
/// [`ADMITTING_CEILING`] by more than any envelope.
const BODY: usize = 8 * 1024;
const SMALL_CEILING: u64 = 4 * 1024;
const ADMITTING_CEILING: u64 = 64 * 1024;

/// Reopen the fixture's root under `config` and run the discovery proof that
/// every ls-remote, fetch and clone runs before negotiating.
fn discover(config: NodeConfig) -> Result<(), NodeGitDaemonServeRefusal> {
    let node = OneNode::open_existing(config).unwrap();
    let request = node.request_context();
    let materialized = node
        .runtime()
        .block_on(node.materialize_admission_in(&request))
        .unwrap();
    let deadline = GitDaemonSessionDeadline::new(
        GitDaemonSessionTimeout::DEFAULT,
        GitDaemonSessionWorkScaling::FLAT,
    );
    let result = node
        .prepare_visible_upload_pack(&request, &materialized, &WireLimits::default(), &deadline)
        .map(|_| ());
    node.shutdown().unwrap();
    result
}

fn pack_refusal(refusal: &NodeGitDaemonServeRefusal) -> &NodePackMaterializationRefusal {
    match refusal {
        NodeGitDaemonServeRefusal::Pack(refusal) => refusal.as_ref(),
        other => panic!("expected a pack refusal, got {other:?}"),
    }
}

fn pack_error(refusal: &NodeGitDaemonServeRefusal) -> &PackWriteError {
    match pack_refusal(refusal) {
        NodePackMaterializationRefusal::Pack(error) => error.as_ref(),
        other => panic!("expected a pack writer refusal, got {other:?}"),
    }
}

#[test]
fn a_stored_blob_over_the_serving_ceiling_refuses_discovery_as_a_size_limit() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let body = vec![b's'; BODY];
        let blob = git_object_id(format, GitObjectKind::Blob, &body);
        let Fixture {
            scratch: _scratch,
            node,
            config,
            ..
        } = fixture_with_public_body(format, body);
        let stored = node.fabric.object_file_path(blob);
        let stored_bytes = std::fs::metadata(&stored).unwrap().len();
        assert!(
            stored_bytes > BODY as u64,
            "framing and envelope are stored too"
        );
        node.shutdown().unwrap();

        let refusal = discover(config.clone().with_max_object_bytes(SMALL_CEILING)).unwrap_err();
        assert_eq!(
            pack_error(&refusal),
            &PackWriteError::Pack(PackError::ObjectSizeLimit {
                actual: usize::try_from(stored_bytes).unwrap(),
                limit: usize::try_from(SMALL_CEILING).unwrap(),
            }),
            "{format:?}"
        );
        let public = pack_refusal(&refusal).to_string();
        assert_eq!(
            public,
            format!(
                "an object of {stored_bytes} bytes is over this server's per-object limit \
                 (4096 bytes); the operator can raise the blob limit with fg serve \
                 --pack-max-blob-mib"
            )
        );
        assert!(crate::upload_refusal::is_configured_bound(pack_refusal(
            &refusal
        )));

        // Twin: the same root under a ceiling that admits the stored blob.
        discover(config.with_max_object_bytes(ADMITTING_CEILING)).unwrap();
    }
}

#[test]
fn an_absent_stored_blob_still_refuses_discovery_as_missing() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let body = vec![b'a'; BODY];
        let blob = git_object_id(format, GitObjectKind::Blob, &body);
        let Fixture {
            scratch: _scratch,
            node,
            config,
            ..
        } = fixture_with_public_body(format, body);
        let stored = node.fabric.object_file_path(blob);
        node.shutdown().unwrap();

        // Twin: present and admitted, the root serves at the admitting ceiling.
        discover(config.clone().with_max_object_bytes(ADMITTING_CEILING)).unwrap();

        // Losing the file from this test's own scratch root is real absence.
        // Config clones share the visible-projection cache, and an entry
        // computed under the same object ceiling would answer without reading
        // the blob again, so this proof runs under different terms.
        std::fs::remove_file(&stored).unwrap();
        let refusal = discover(config.with_max_object_bytes(2 * ADMITTING_CEILING)).unwrap_err();
        assert_eq!(
            pack_error(&refusal),
            &PackWriteError::MissingCanonicalObject(blob),
            "{format:?}"
        );
        assert!(!crate::upload_refusal::is_configured_bound(pack_refusal(
            &refusal
        )));
    }
}

#[test]
fn each_fabric_read_refusal_keeps_its_own_class() {
    let id = git_object_id(GitHashAlgorithm::Sha1, GitObjectKind::Blob, b"mapped");
    let map = |error| crate::fabric_read_refusal(id, error, 4095);
    assert_eq!(
        map(StoreRefusal::ObjectAbsent),
        PackWriteError::MissingCanonicalObject(id)
    );
    // The caller's payload budget is reported against its own limit...
    assert_eq!(
        map(StoreRefusal::StreamingBudgetExceeded {
            offered: 4096,
            maximum: 4095,
        }),
        PackWriteError::Pack(PackError::ObjectSizeLimit {
            actual: 4096,
            limit: 4095,
        })
    );
    // ...and the fabric's stored-file bound against the stored bound.
    assert_eq!(
        map(StoreRefusal::StoredObjectTooLarge {
            offered: 36_847_600,
            maximum: 33_554_432,
        }),
        PackWriteError::Pack(PackError::ObjectSizeLimit {
            actual: 36_847_600,
            limit: 33_554_432,
        })
    );
    assert_eq!(
        map(StoreRefusal::RuntimeCheckpointRejected),
        PackWriteError::Pack(PackError::DeadlineExceeded)
    );
    for (error, cause) in [
        (
            StoreRefusal::StorageIo {
                operation: StorageOperation::ReadBody,
                kind: std::io::ErrorKind::PermissionDenied,
            },
            "storage I/O failed",
        ),
        (
            StoreRefusal::PayloadCommitmentMismatch,
            "stored bytes failed verification",
        ),
        (
            StoreRefusal::StoredObjectReconstructionMismatch {
                requested: id,
                reconstructed: git_object_id(GitHashAlgorithm::Sha1, GitObjectKind::Blob, b"other"),
            },
            "stored bytes failed verification",
        ),
        (
            StoreRefusal::NamespaceMismatch,
            "stored under another repository namespace",
        ),
        (
            StoreRefusal::MalformedStoredObject,
            "stored framing or envelope is malformed",
        ),
        (
            StoreRefusal::RuntimeSpawnUnavailable,
            "stored object refused",
        ),
    ] {
        let mapped = map(error);
        assert_eq!(
            mapped,
            PackWriteError::CanonicalObjectUnreadable { id, cause },
            "an unreadable object is not reported as absent"
        );
        assert!(!mapped.is_resource_limit());
        assert!(!mapped.is_cancelled());
    }
}
