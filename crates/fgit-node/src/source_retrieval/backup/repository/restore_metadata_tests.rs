//! Real file-backed placements. The full restore and resume tests in the
//! parent module cover the graph, archive pin and authority publication.
use super::super::Profile;
use super::*;
use crate::NodeConfig;
use fgit_types::{GitHashAlgorithm, RepositoryId, TenantId};
use std::sync::atomic::{AtomicU64, Ordering};

fn in_both_formats(mut test: impl FnMut(&OneNode)) {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = std::env::temp_dir().join(format!(
            "fg-restore-metadata-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&root).unwrap();
        let config = NodeConfig::new(
            root.join("node"),
            TenantId::from_bytes([1; 16]),
            RepositoryId::from_bytes([2; 16]),
        )
        .with_object_format(format);
        let (node, _) = OneNode::init(config).unwrap();
        test(&node);
        node.shutdown().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }
}

fn records(node: &OneNode, count: usize, length: usize) -> Vec<(RecordHeader, Vec<u8>)> {
    let kind = GitObjectKind::Tag;
    let target = node
        .verified_git_object(GitObjectKind::Tree, Vec::new())
        .unwrap();
    let mut records = (0..count)
        .map(|index| {
            let mut body = format!(
                "object {}\ntype tree\ntag v{index}\ntagger Fixture <t@example.org> 1 +0000\n\n",
                target.identity()
            )
            .into_bytes();
            assert!(body.len() <= length);
            body.resize(length, b'x');
            let verified = node.verified_git_object(kind, body.clone()).unwrap();
            let record = RecordHeader {
                oid: verified.identity(),
                kind,
                length: body.len() as u64,
                commitment: verified.envelope().payload_commitment(),
            };
            (record, body)
        })
        .collect::<Vec<_>>();
    records.sort_unstable_by_key(|(record, _)| record.oid);
    records
}

#[test]
fn count_and_byte_boundaries_flush_before_the_next_record_and_preserve_exact_bytes() {
    in_both_formats(|node| {
        let request = node.request_context();
        for (count, length) in [(MAX_RECORDS, 256), (2, GROUP_BYTES / 2)] {
            let mut batch = MetadataBatch::new(node, &request, Profile::default().start());
            let inputs = records(node, count + 1, length);
            for (record, bytes) in &inputs[..count] {
                batch.push(*record, &mut bytes.as_slice()).unwrap();
            }
            assert_eq!(batch.objects.len(), count);
            assert!(node.read_git_object(inputs[0].0.oid).is_err());
            let (last, bytes) = &inputs[count];
            batch.push(*last, &mut bytes.as_slice()).unwrap();
            assert_eq!(batch.objects.len(), 1);
            assert_eq!(batch.bytes, length);
            assert!(node.read_git_object(inputs[count - 1].0.oid).is_ok());
            assert!(node.read_git_object(last.oid).is_err());
            batch.flush().unwrap();
            for (record, expected) in inputs {
                assert_eq!(
                    node.read_git_object(record.oid).unwrap().payload(),
                    expected
                );
            }
        }
        // A legal metadata object larger than the grouping budget is admitted
        // on its own under the existing per-object limit.
        let (one, bytes) = records(node, 1, GROUP_BYTES + 1).pop().unwrap();
        let mut batch = MetadataBatch::new(node, &request, Profile::default().start());
        batch.push(one, &mut bytes.as_slice()).unwrap();
        assert!(batch.objects.is_empty());
        assert_eq!(node.read_git_object(one.oid).unwrap().payload(), bytes);
    });
}

#[test]
fn truncated_and_changed_input_never_queues_an_unverified_object() {
    in_both_formats(|node| {
        let request = node.request_context();
        let mut batch = MetadataBatch::new(node, &request, Profile::default().start());
        let (record, bytes) = records(node, 1, 512).pop().unwrap();
        let mut changed = record;
        changed.commitment[0] ^= 1;
        assert_eq!(
            batch.push(changed, &mut bytes.as_slice()).unwrap_err(),
            "restored object changed payload commitment"
        );
        let mut blob = record;
        blob.kind = GitObjectKind::Blob;
        let mut unread = bytes.as_slice();
        assert!(batch.push(blob, &mut unread).is_err());
        assert_eq!(unread.len(), bytes.len());
        assert!(batch.push(record, &mut &bytes[1..]).is_err());
        let mut altered = bytes.clone();
        altered[511] ^= 1;
        assert_eq!(
            batch.push(record, &mut altered.as_slice()).unwrap_err(),
            "restored object changed identity"
        );
        assert!(batch.objects.is_empty());
        assert!(node.read_git_object(record.oid).is_err());
        batch.push(record, &mut bytes.as_slice()).unwrap();
        batch.flush().unwrap();
        assert_eq!(node.read_git_object(record.oid).unwrap().payload(), bytes);
    });
}

#[test]
fn out_of_order_or_duplicate_metadata_cannot_partially_install_a_group() {
    in_both_formats(|node| {
        let inputs = records(node, 2, 512);
        for order in [[1, 0], [0, 0], [0, 1]] {
            let request = node.request_context();
            let mut batch = MetadataBatch::new(node, &request, Profile::default().start());
            for index in order {
                let (record, bytes) = &inputs[index];
                batch.push(*record, &mut bytes.as_slice()).unwrap();
            }
            if order == [0, 1] {
                batch.flush().unwrap();
                for (record, bytes) in &inputs {
                    let object = node.read_git_object(record.oid).unwrap();
                    assert_eq!(object.payload(), bytes.as_slice());
                    assert_eq!(object.envelope().payload_commitment(), record.commitment);
                }
            } else {
                assert!(batch.flush().is_err());
                assert!(
                    inputs
                        .iter()
                        .all(|(r, _)| node.read_git_object(r.oid).is_err())
                );
            }
        }
    });
}

#[test]
fn cancelled_or_gc_fenced_flush_refuses_and_a_fresh_retry_reuses_verified_files() {
    in_both_formats(|node| {
        let inputs = records(node, 3, 384);
        for attempt in 0..4 {
            let request = node.request_context();
            let mut batch = MetadataBatch::new(node, &request, Profile::default().start());
            for (record, bytes) in &inputs {
                batch.push(*record, &mut bytes.as_slice()).unwrap();
            }
            if attempt == 0 {
                request.cancel();
                assert_eq!(
                    batch.flush().unwrap_err(),
                    "restore metadata placement interrupted"
                );
            } else if attempt == 1 {
                let _exclusive = node.try_object_gc_lease().unwrap();
                assert!(batch.flush().is_err());
            } else {
                batch.flush().unwrap();
            }
            for (record, bytes) in &inputs {
                let stored = node.read_git_object(record.oid);
                if attempt < 2 {
                    assert!(stored.is_err());
                } else {
                    assert_eq!(stored.unwrap().payload(), bytes.as_slice());
                }
            }
        }
    });
}

fn blob_record(node: &OneNode, bytes: Vec<u8>) -> (RecordHeader, Vec<u8>) {
    let kind = GitObjectKind::Blob;
    let object = node.verified_git_object(kind, bytes.clone()).unwrap();
    (
        RecordHeader {
            oid: object.identity(),
            kind,
            length: bytes.len() as u64,
            commitment: object.envelope().payload_commitment(),
        },
        bytes,
    )
}

#[test]
fn streamed_blobs_do_not_fragment_the_ordered_metadata_group() {
    in_both_formats(|node| {
        let request = node.request_context();
        let mut batch = MetadataBatch::new(node, &request, Profile::default().start());
        let mut inputs = records(node, MAX_RECORDS + 1, 256);
        // A zero-length blob is valid. A zero streaming allowance is not.
        let empty = blob_record(node, Vec::new());
        assert!(batch.place(empty.0, &mut empty.1.as_slice(), 0).is_err());
        assert!(node.read_git_object(empty.0.oid).is_err());
        inputs.push(empty);
        inputs.push(blob_record(node, vec![0x42; 2 * 64 * 1024 + 1]));
        inputs.sort_unstable_by_key(|(record, _)| record.oid);
        let mut pending = Vec::new();
        let mut interleaved = false;
        for (record, bytes) in &inputs {
            let mut input = bytes.as_slice();
            batch
                .place(*record, &mut input, record.length.max(1))
                .unwrap();
            assert!(input.is_empty());
            if record.kind == GitObjectKind::Blob {
                interleaved |= !pending.is_empty() && pending.len() < MAX_RECORDS;
                assert_eq!(node.read_git_object(record.oid).unwrap().payload(), bytes);
            } else {
                if pending.len() == MAX_RECORDS {
                    for oid in std::mem::take(&mut pending) {
                        assert!(node.read_git_object(oid).is_ok());
                    }
                }
                pending.push(record.oid);
            }
            assert_eq!(batch.bytes, pending.len() * 256);
            assert_eq!(batch.objects.len(), pending.len());
            if let Some(&oid) = pending.first() {
                assert!(node.read_git_object(oid).is_err());
            }
        }
        assert!(interleaved);
        assert_eq!(pending.len(), 1);
        batch.flush().unwrap();
        for (record, bytes) in inputs {
            assert_eq!(node.read_git_object(record.oid).unwrap().payload(), bytes);
        }
    });
}

#[test]
fn interrupted_blob_cannot_publish_pending_metadata_and_retry_rechecks_custody() {
    struct Interrupt<'a> {
        node: &'a OneNode,
        request: &'a NodeRequestContext,
        input: &'a [u8],
    }
    impl Read for Interrupt<'_> {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            assert!(self.node.try_object_gc_lease().is_err());
            let read = self.input.read(out)?;
            self.request.cancel();
            Ok(read)
        }
    }
    in_both_formats(|node| {
        let (blob, bytes) = blob_record(node, vec![0x73; 128 * 1024 + 1]);
        let (tag, tag_bytes) = records(node, 1, 256).pop().unwrap();
        let request = node.request_context();
        let mut batch = MetadataBatch::new(node, &request, Profile::default().start());
        batch.place(tag, &mut tag_bytes.as_slice(), 0).unwrap();
        let mut reader = Interrupt {
            node,
            request: &request,
            input: &bytes,
        };
        assert!(batch.place(blob, &mut reader, blob.length).is_err());
        assert!(reader.input.len() < bytes.len() && !reader.input.is_empty());
        assert!(batch.flush().is_err());
        assert!(node.read_git_object(blob.oid).is_err());
        assert!(node.read_git_object(tag.oid).is_err());

        let retry = node.request_context();
        let mut batch = MetadataBatch::new(node, &retry, Profile::default().start());
        {
            let _gc = node.try_object_gc_lease().unwrap();
            let mut input = bytes.as_slice();
            assert!(batch.place(blob, &mut input, blob.length).is_err());
            assert_eq!(input.len(), bytes.len());
        }
        let mut wrong = blob;
        wrong.commitment[0] ^= 1;
        assert!(
            batch
                .place(wrong, &mut bytes.as_slice(), blob.length)
                .is_err()
        );
        assert!(
            batch
                .place(blob, &mut bytes.as_slice(), blob.length - 1)
                .is_err()
        );
        assert!(node.read_git_object(blob.oid).is_err());
        batch.place(tag, &mut tag_bytes.as_slice(), 0).unwrap();
        batch
            .place(blob, &mut bytes.as_slice(), blob.length)
            .unwrap();
        batch.flush().unwrap();
        assert_eq!(node.read_git_object(blob.oid).unwrap().payload(), bytes);
        assert_eq!(node.read_git_object(tag.oid).unwrap().payload(), tag_bytes);
    });
}
