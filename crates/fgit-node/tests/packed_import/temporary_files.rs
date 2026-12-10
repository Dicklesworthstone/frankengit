//! Git's pack-directory temporaries (`tmp_pack_XXXXXX`, `tmp_idx_XXXXXX`, ...)
//! are garbage left by an interrupted index-pack, fetch or push. Git readers
//! never open them, so native import skips exactly that shape and refuses
//! every other unknown pack-directory entry (frankengit-hmtw).

use super::*;
use std::ffi::OsStr;

const TEMPORARIES: [&str; 5] = [
    "tmp_pack_7Skew6",
    "tmp_idx_9xVgSA",
    "tmp_rev_Ab12Cd",
    "tmp_mtimes_000000",
    "tmp_bitmap_zZ9yY8",
];

fn import(node: &OneNode, source: &Path) -> AdmissionResult {
    node.runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &node.import_request_context(None),
            source,
            PrincipalId::from_bytes([0xc3; 16]),
            b"temporary-pack-files-import",
        ))
        .expect("a pack directory holding only Git temporaries besides its pairs imports")
}

#[test]
fn git_pack_temporaries_import_exactly_like_the_same_repository_without_them() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = ScratchDirectory::new();
        let source = scratch.0.join("source.git");
        let repository = write_packed_repository_with_format(&source, BlobStorage::Base, format);

        let baseline_root = scratch.0.join("baseline");
        let baseline = serving_node_with_format(baseline_root.clone(), format);
        let admitted = import(&baseline, &source);
        assert!(matches!(
            admitted.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
        let expected = imported_state(&baseline, &baseline_root, &repository);
        baseline.shutdown().unwrap();

        // An interrupted transfer: a partial pack and index that are not valid
        // Git data at all. They must never be parsed or become object sources.
        for name in TEMPORARIES {
            fs::write(
                source.join("objects/pack").join(name),
                b"PACK\0\0\0\x02 interrupted index-pack output",
            )
            .unwrap();
        }
        let node_root = scratch.0.join("with-temporaries");
        let node = serving_node_with_format(node_root.clone(), format);
        let admitted = import(&node, &source);
        assert!(matches!(
            admitted.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
        assert_eq!(
            imported_state(&node, &node_root, &repository),
            expected,
            "temporaries change neither refs, the object set, nor payloads"
        );
        node.shutdown().unwrap();
    }
}

#[test]
fn near_miss_temporary_names_and_other_unknown_entries_remain_refused() {
    // The permitted twin is the test above; each of these differs from a Git
    // temporary in exactly one respect.
    for name in [
        "notes.txt",
        "tmp_pack_7Skew",
        "tmp_pack_7Skew6x",
        "tmp_pack_7Ske-6",
        "tmp_cache_7Skew6",
        "tmp_pack7Skew6",
        "TMP_PACK_7Skew6",
        "pack_7Skew6",
    ] {
        assert_source_refusal(
            |repository| {
                fs::write(repository.root.join("objects/pack").join(name), b"x").unwrap();
            },
            |refusal| {
                matches!(refusal, LooseGitImportRefusal::PackDirectoryEntryUnsupported(path)
                    if path.file_name() == Some(OsStr::new(name)))
            },
        );
    }
}

#[test]
fn a_directory_using_a_temporary_name_is_still_refused() {
    let name = "tmp_pack_7Skew6";
    assert_source_refusal(
        |repository| {
            fs::create_dir(repository.root.join("objects/pack").join(name)).unwrap();
        },
        |refusal| {
            matches!(refusal, LooseGitImportRefusal::PathKind {
                expected: "regular pack-directory file", path,
            } if path.file_name() == Some(OsStr::new(name)))
        },
    );
}

#[cfg(unix)]
#[test]
fn a_symlink_using_a_temporary_name_is_still_refused() {
    let name = "tmp_idx_9xVgSA";
    assert_source_refusal(
        |repository| {
            let target = repository.root.join("outside-temporary");
            fs::write(&target, b"x").unwrap();
            std::os::unix::fs::symlink(&target, repository.root.join("objects/pack").join(name))
                .unwrap();
        },
        |refusal| {
            matches!(refusal, LooseGitImportRefusal::SymbolicLink(path)
                if path.file_name() == Some(OsStr::new(name)))
        },
    );
}
