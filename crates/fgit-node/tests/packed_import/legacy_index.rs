use super::*;

/// Convert the small fixture's native index to Git's unversioned interleaved
/// offset/OID layout. Neither the pack nor its trailer changes.
fn legacy_bytes(repository: &PackedRepository) -> Vec<u8> {
    let format = repository.commit.algorithm();
    let modern = fs::read(&repository.index_path).unwrap();
    let mut bytes = modern[8..1032].to_vec();
    let count = u32::from_be_bytes(bytes[1020..].try_into().unwrap()) as usize;
    let width = format.digest_len();
    let offsets = 1032 + count * (width + 4);
    for i in 0..count {
        bytes.extend_from_slice(&modern[offsets + i * 4..offsets + (i + 1) * 4]);
        bytes.extend_from_slice(&modern[1032 + i * width..1032 + (i + 1) * width]);
    }
    bytes.extend_from_slice(&modern[modern.len() - 2 * width..modern.len() - width]);
    bytes.extend_from_slice(&fixture_digest(format, &bytes));
    bytes
}

#[test]
fn unversioned_index_imports_deltas_and_reindexes_without_changing_retry_identity() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = ScratchDirectory::new();
        let source = scratch.0.join("source.git");
        let repository =
            write_packed_repository_with_format(&source, BlobStorage::RefDeltaBeforeBase, format);
        let modern = fs::read(&repository.index_path).unwrap();
        fs::write(&repository.index_path, legacy_bytes(&repository)).unwrap();
        let node_root = scratch.0.join("node");
        let node = serving_node_with_format(node_root.clone(), format);
        let first = import_duplicated_source(&node, &source, b"legacy-index");
        let (refs, closure, _, payloads) = imported_state(&node, &node_root, &repository);
        assert_eq!(
            refs.get(&RefName::try_new(b"refs/heads/main").unwrap()),
            Some(&repository.commit)
        );
        assert_eq!(
            closure,
            BTreeSet::from([repository.blob, repository.tree, repository.commit])
        );
        assert_eq!(
            payloads,
            [
                repository.commit_body,
                repository.tree_body,
                repository.blob_body
            ]
        );
        fs::write(&repository.index_path, modern).unwrap();
        assert_eq!(
            import_duplicated_source(&node, &source, b"legacy-index"),
            first
        );
        node.shutdown().unwrap();
    }
}

#[test]
fn validly_checksummed_v1_index_cannot_reassign_member_offsets() {
    assert_corruption_refuses(
        |repository| {
            let mut bytes = legacy_bytes(repository);
            // Repeat the second row's offset in the first, keeping its ID and
            // fanout intact. Native pack validation must reject this association.
            bytes.copy_within(1024 + 24..1024 + 28, 1024);
            refresh_index_checksum(&mut bytes);
            fs::write(&repository.index_path, bytes).unwrap();
        },
        |error| matches!(error, PackError::DuplicateObjectOffset(_)),
    );
}
