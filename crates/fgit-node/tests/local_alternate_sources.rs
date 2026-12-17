#![forbid(unsafe_code)]
#![cfg(unix)]
//! Real native import/fetch from borrowed object stores, including cold serving
//! after every donor is gone. Fixtures encode actual loose objects and Git packs;
//! no foreign Git process or replacement importer participates in these tests.

#[path = "import_pack_reuse/support.rs"]
pub mod packed;
#[path = "local_alternate_sources/support.rs"]
mod support;

use std::fs;

use fgit_git_object::ObjectType;
use fgit_node::LooseGitImportRefusal;
use fgit_pack::PackError;

use packed::{CACHE_BYTES, FORMATS, Layout, Scratch};
use support::*;

#[test]
fn borrowed_loose_packed_and_mixed_histories_import_fetch_and_survive_source_removal() {
    for format in FORMATS {
        for storage in [Storage::Loose, Storage::Packed, Storage::Mixed] {
            let scratch = Scratch::new();
            let donor = packed::fixture(
                &scratch.0.join("donor.git"),
                format,
                if matches!(storage, Storage::Mixed) {
                    Layout::Split
                } else {
                    Layout::Ofs
                },
                true,
            );
            let base = base_commit(&donor);
            let source = scratch.0.join("borrower.git");
            borrower(&source, format, base, b"../../donor.git/objects\n");
            match storage {
                Storage::Loose => unpack(&donor),
                Storage::Packed => {}
                Storage::Mixed => {
                    // The selected tip's pack is primary; its history lives in
                    // the donor. Neither directory contains a complete closure.
                    let primary = source.join("objects/pack");
                    fs::create_dir(&primary).unwrap();
                    let path = &donor.pack_paths[1];
                    for extension in ["pack", "idx"] {
                        fs::rename(
                            path.with_extension(extension),
                            primary.join(format!("new-tip.{extension}")),
                        )
                        .unwrap();
                    }
                }
            }
            let root = scratch.0.join("node");
            let node = packed::node(&root, format, CACHE_BYTES);
            packed::assert_committed(&packed::import(&node, &source, b"borrowed-base"));
            let state = snapshot(&node);
            assert_eq!(state.snapshot().refs, one_ref(base));
            assert_eq!(state.selected_closure().closure().objects().len(), 3);
            assert!(node.read_git_object(donor.tip).is_err());
            assert!(node.read_git_object(donor.unselected.unwrap()).is_err());

            // Advance only the borrower's ref. Import never copied donor refs,
            // and ordinary mapped fetch must still verify the new ancestry.
            write_ref(&source, donor.tip);
            let first = mapped_fetch(&node, &source, base, b"borrowed-advance").unwrap();
            packed::assert_committed(&first);
            assert_eq!(first.commands.len(), 1);
            assert!(first.session.atomic);
            assert_selected(&node, &donor);
            let head = node.runtime().block_on(node.read_authority_head()).unwrap();
            let retried = mapped_fetch(&node, &source, base, b"borrowed-advance").unwrap();
            assert_eq!(retried, first);
            assert_eq!(
                node.runtime().block_on(node.read_authority_head()).unwrap(),
                head
            );
            assert!(node.read_git_object(donor.unselected.unwrap()).is_err());
            node.shutdown().unwrap();

            fs::remove_dir_all(&source).unwrap();
            fs::remove_dir_all(&donor.root).unwrap();
            // New configuration means no inherited in-memory representation
            // cache. Actual wire serving must resolve everything from custody.
            let node = packed::reopen(&root, format, CACHE_BYTES);
            assert_selected(&node, &donor);
            let (node, served) = packed::fetch(node, donor.tip, format);
            assert_eq!(packed::decode(&served, format), donor.objects);
            node.shutdown().unwrap();
        }
    }
}

#[test]
fn mapped_fetch_discovers_a_new_donor_pack_after_the_original_import() {
    for format in FORMATS {
        let scratch = Scratch::new();
        let donor = packed::fixture(&scratch.0.join("donor"), format, Layout::Split, false);
        let source = scratch.0.join("borrower");
        let base = base_commit(&donor);
        borrower(&source, format, base, &donor_line(&donor.root));
        write_ref(&donor.root, base);
        let next_pack = &donor.pack_paths[1];
        for extension in ["pack", "idx"] {
            fs::rename(
                next_pack.with_extension(extension),
                scratch.0.join(format!("pending.{extension}")),
            )
            .unwrap();
        }
        let node = packed::node(&scratch.0.join("node"), format, CACHE_BYTES);
        packed::assert_committed(&packed::import(&node, &source, b"before-donor-advance"));
        assert_eq!(snapshot(&node).snapshot().refs, one_ref(base));
        assert!(node.read_git_object(donor.tip).is_err());

        // This pack did not exist in either declared source at import time.
        // A later fetch must enumerate and validate its new native contents.
        for extension in ["pack", "idx"] {
            fs::rename(
                scratch.0.join(format!("pending.{extension}")),
                next_pack.with_extension(extension),
            )
            .unwrap();
        }
        write_ref(&donor.root, donor.tip);
        write_ref(&source, donor.tip);
        packed::assert_committed(
            &mapped_fetch(&node, &source, base, b"after-donor-advance").unwrap(),
        );
        assert_selected(&node, &donor);
        node.shutdown().unwrap();
    }
}

#[test]
fn relative_quoted_chains_duplicates_and_cycles_share_one_bounded_closure() {
    for format in FORMATS {
        let scratch = Scratch::new();
        let donor = packed::fixture(
            &scratch.0.join("donor store"),
            format,
            Layout::ForwardRef,
            false,
        );
        let source = scratch.0.join("borrower");
        let bridge = scratch.0.join("bridge store");
        fs::create_dir_all(bridge.join("objects")).unwrap();
        borrower(
            &source,
            format,
            donor.tip,
            b"# local object sources\n\n\"../../bridge store/objects\"\n../../bridge store/objects\n",
        );
        set_alternates(&bridge, b"\"../../donor\\040store/objects\"\n");
        set_alternates(&donor.root, b"../../borrower/objects\n");
        // Repeated source paths cannot replenish the body's byte allowance.
        let bytes = donor
            .objects
            .values()
            .map(|(_, body)| body.len() as u64)
            .sum();
        let node = packed::node(&scratch.0.join("node"), format, 0);
        let request = node
            .import_request_context_with_byte_limit(None, bytes)
            .unwrap();
        let result = node
            .runtime()
            .block_on(node.import_loose_git_directory_with_byte_limit_durable_in(
                &request,
                &source,
                actor(),
                b"cyclic-borrowed-source",
                bytes,
            ))
            .unwrap();
        packed::assert_committed(&result);
        assert_selected(&node, &donor);
        node.shutdown().unwrap();
    }
}

#[test]
fn missing_non_directory_and_malformed_donors_refuse_then_same_key_succeeds() {
    for format in FORMATS {
        for fault in [
            ControlFault::Missing,
            ControlFault::File,
            ControlFault::Quoted,
        ] {
            let scratch = Scratch::new();
            let donor = packed::fixture(&scratch.0.join("donor"), format, Layout::Ofs, false);
            let source = scratch.0.join("borrower");
            let valid = donor_line(&donor.root);
            borrower(&source, format, donor.tip, &valid);
            match fault {
                ControlFault::Missing => set_alternates(&source, b"../../absent/objects\n"),
                ControlFault::File => {
                    fs::write(scratch.0.join("not-a-directory"), b"regular file").unwrap();
                    set_alternates(&source, b"../../not-a-directory\n");
                }
                ControlFault::Quoted => set_alternates(&source, b"\"../../donor/objects\\q\"\n"),
            }
            let node = packed::node(&scratch.0.join("node"), format, CACHE_BYTES);
            assert_refused_without_placement(&node, &source, &donor, |reason| match fault {
                ControlFault::Missing => matches!(reason, LooseGitImportRefusal::Io { .. }),
                ControlFault::File => matches!(reason, LooseGitImportRefusal::PathKind { .. }),
                ControlFault::Quoted => matches!(
                    reason,
                    LooseGitImportRefusal::ObjectAlternatesInvalid { .. }
                ),
            });
            set_alternates(&source, &valid);
            permitted_retry(&node, &source, &donor);
            node.shutdown().unwrap();
        }
    }
}

#[test]
fn alternate_file_byte_ceiling_has_an_exact_permitted_boundary() {
    const LIMIT: usize = 16 * 1024;
    for format in FORMATS {
        let scratch = Scratch::new();
        let donor = packed::fixture(&scratch.0.join("donor"), format, Layout::Ofs, false);
        let source = scratch.0.join("borrower");
        let mut exact = donor_line(&donor.root);
        exact.push(b'#');
        exact.resize(LIMIT - 1, b'x');
        exact.push(b'\n');
        let mut excessive = exact.clone();
        excessive.push(b'\n');
        borrower(&source, format, donor.tip, &excessive);
        let node = packed::node(&scratch.0.join("node"), format, 0);
        assert_refused_without_placement(&node, &source, &donor, |reason| {
            matches!(
                reason,
                LooseGitImportRefusal::DirectoryInputBytesExceeded { limit, observed, .. }
                    if *limit == LIMIT as u64 && *observed == (LIMIT + 1) as u64
            )
        });
        set_alternates(&source, &exact);
        permitted_retry(&node, &source, &donor);
        node.shutdown().unwrap();
    }
}

#[test]
fn alternate_depth_and_unique_source_limits_refuse_before_any_placement() {
    for format in FORMATS {
        for depth in [true, false] {
            let scratch = Scratch::new();
            let donor = packed::fixture(&scratch.0.join("donor"), format, Layout::Ofs, false);
            let source = scratch.0.join("borrower");
            borrower(&source, format, donor.tip, &donor_line(&donor.root));
            let mut roots = Vec::new();
            for index in 0..if depth { 8 } else { 63 } {
                let root = scratch.0.join(format!("source-{index}"));
                fs::create_dir_all(root.join("objects")).unwrap();
                roots.push(root);
            }
            let (resource, limit, repair) = if depth {
                for (index, root) in roots.iter().enumerate() {
                    set_alternates(
                        root,
                        &donor_line(roots.get(index + 1).unwrap_or(&donor.root)),
                    );
                }
                set_alternates(&source, &donor_line(&roots[0]));
                ("alternate depth", 8, donor_line(&roots[1]))
            } else {
                let excessive = roots
                    .iter()
                    .chain(std::iter::once(&donor.root))
                    .flat_map(|root| donor_line(root))
                    .collect::<Vec<_>>();
                set_alternates(&source, &excessive);
                let allowed = roots
                    .iter()
                    .skip(1)
                    .chain(std::iter::once(&donor.root))
                    .flat_map(|root| donor_line(root))
                    .collect::<Vec<_>>();
                ("object directories", 64, allowed)
            };
            let node = packed::node(&scratch.0.join("node"), format, 0);
            assert_refused_without_placement(&node, &source, &donor, |reason| {
                matches!(
                    reason,
                    LooseGitImportRefusal::ObjectAlternatesLimitExceeded { resource: actual, limit: maximum, .. }
                        if *actual == resource && *maximum == limit
                )
            });
            set_alternates(&source, &repair);
            permitted_retry(&node, &source, &donor);
            node.shutdown().unwrap();
        }
    }
}

#[test]
fn symlinked_donor_or_alternates_file_refuses_beside_direct_regular_sources() {
    for format in FORMATS {
        for control_link in [false, true] {
            let scratch = Scratch::new();
            let donor = packed::fixture(&scratch.0.join("donor"), format, Layout::Ofs, false);
            let source = scratch.0.join("borrower");
            let valid = donor_line(&donor.root);
            borrower(&source, format, donor.tip, &valid);
            if control_link {
                let control = source.join("objects/info/alternates");
                fs::rename(&control, scratch.0.join("borrowed-control")).unwrap();
                std::os::unix::fs::symlink(scratch.0.join("borrowed-control"), &control).unwrap();
            } else {
                std::os::unix::fs::symlink(
                    donor.root.join("objects"),
                    scratch.0.join("object-alias"),
                )
                .unwrap();
                set_alternates(&source, b"../../object-alias\n");
            }
            let node = packed::node(&scratch.0.join("node"), format, 0);
            assert_refused_without_placement(&node, &source, &donor, |reason| {
                matches!(reason, LooseGitImportRefusal::SymbolicLink(_))
            });
            if control_link {
                fs::remove_file(source.join("objects/info/alternates")).unwrap();
            }
            set_alternates(&source, &valid);
            permitted_retry(&node, &source, &donor);
            node.shutdown().unwrap();
        }
    }
}

#[test]
fn corrupt_preferred_loose_objects_do_not_fall_back_to_valid_donor_copies() {
    for format in FORMATS {
        for primary in [true, false] {
            let scratch = Scratch::new();
            let donor = packed::fixture(&scratch.0.join("donor"), format, Layout::Ofs, false);
            let source = scratch.0.join("borrower");
            borrower(&source, format, donor.tip, &donor_line(&donor.root));
            let (&oid, (kind, body)) = donor
                .objects
                .iter()
                .find(|(_, (kind, _))| *kind == ObjectType::Blob)
                .unwrap();
            let preferred = if primary { &source } else { &donor.root };
            write_loose(preferred, oid, *kind, b"wrong but well-formed blob\n");
            let node = packed::node(&scratch.0.join("node"), format, 0);
            assert_refused_without_placement(&node, &source, &donor, |reason| {
                matches!(
                    reason,
                    LooseGitImportRefusal::ObjectIdentityMismatch { expected, .. } if *expected == oid
                )
            });
            write_loose(preferred, oid, *kind, body);
            permitted_retry(&node, &source, &donor);
            node.shutdown().unwrap();
        }
    }
}

#[test]
fn corrupt_alternate_pack_trailer_leaves_no_authority_or_native_object_changes() {
    for format in FORMATS {
        let scratch = Scratch::new();
        let donor = packed::fixture(&scratch.0.join("donor"), format, Layout::ForwardRef, false);
        let source = scratch.0.join("borrower");
        borrower(&source, format, donor.tip, &donor_line(&donor.root));
        let mut corrupt = donor.packs[0].clone();
        *corrupt.last_mut().unwrap() ^= 1;
        fs::write(&donor.pack_paths[0], corrupt).unwrap();
        let node = packed::node(&scratch.0.join("node"), format, CACHE_BYTES);
        assert_refused_without_placement(&node, &source, &donor, |reason| {
            matches!(
                reason,
                LooseGitImportRefusal::PackedObject { source, .. }
                    if matches!(source.as_ref(), PackError::TrailerChecksumMismatch)
            )
        });
        fs::write(&donor.pack_paths[0], &donor.packs[0]).unwrap();
        permitted_retry(&node, &source, &donor);
        node.shutdown().unwrap();
    }
}
