use super::*;
use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_types::GitHashAlgorithm;

fn file(path: &[u8], bytes: &[u8]) -> PlannedFile {
    PlannedFile {
        path: path.to_vec(),
        blob: git_object_id(GitHashAlgorithm::Sha256, GitObjectKind::Blob, bytes),
        source_bytes: Some(bytes.len()),
        witnesses: Vec::new(),
        authorization_labels: Vec::new(),
    }
}
fn witness(file: &mut PlannedFile, channel: ContextChannel, at: usize, expected: &[u8], raw: bool) {
    file.push(
        ContextAnchor {
            channel,
            byte_offset: at,
            byte_length: expected.len(),
        },
        expected,
        raw,
        [match channel {
            ContextChannel::Content => 1,
            ContextChannel::Path => 2,
            ContextChannel::Symbol => 3,
        }; 32],
        &mut 0,
    )
    .unwrap();
}

#[test]
fn unicode_witnesses_revalidate_original_lengths_and_boundaries_for_content_and_paths() {
    let profile = LexicalTokenProfile::UnicodeWordV1;
    let bytes = "// \u{212a} İ 搜索\n".as_bytes();
    let path = "src/\u{212a}/İ-搜索.rs".as_bytes();
    let mut planned = file(path, bytes);
    for (channel, source) in [
        (ContextChannel::Content, bytes),
        (ContextChannel::Path, path),
    ] {
        let text = std::str::from_utf8(source).unwrap();
        for original in ["\u{212a}", "İ", "搜索"] {
            planned
                .push_with_profile(
                    profile,
                    ContextAnchor {
                        channel,
                        byte_offset: text.find(original).unwrap(),
                        byte_length: original.len(),
                    },
                    &profile.normalize(original.as_bytes()).unwrap(),
                    false,
                    [1; 32],
                    &mut 0,
                )
                .unwrap();
        }
    }
    planned.finish_witnesses();
    let mut assembly = Assembly::default();
    assembly
        .observe(&planned, bytes, ContextLimits::default(), &|| false)
        .unwrap();
    assert_eq!(assembly.files[0].anchors().len(), 6);
    assert_eq!(assembly.files[0].excerpts()[0].untrusted_bytes(), bytes);
    assert_eq!(assembly.files[0].path(), path);

    // A span that looks valid in ASCII may still be only part of a Unicode word.
    for (source, at, length, expected) in [
        ("界alpha", 3, 5, "alpha"),
        ("alpha界", 0, 5, "alpha"),
        ("cafe\u{301}", 0, 4, "cafe"),
        ("\u{212a}", 0, 1, "k"),
        ("İ", 0, 3, "i\u{307}"),
    ] {
        let mut planned = file(b"a", source.as_bytes());
        planned
            .push_with_profile(
                profile,
                ContextAnchor {
                    channel: ContextChannel::Content,
                    byte_offset: at,
                    byte_length: length,
                },
                expected.as_bytes(),
                false,
                [1; 32],
                &mut 0,
            )
            .unwrap();
        let mut assembly = Assembly::default();
        assert!(
            assembly
                .observe(
                    &planned,
                    source.as_bytes(),
                    ContextLimits::default(),
                    &|| false
                )
                .is_err()
        );
        assert!(assembly.files.is_empty());
    }
}

#[test]
fn unicode_hydration_keeps_long_original_spellings_of_bounded_query_terms() {
    let profile = LexicalTokenProfile::UnicodeWordV1;
    for (original, query) in [
        ("\u{212a}".repeat(43), "k".repeat(43)),
        ("i\u{307}".repeat(64), "İ".repeat(64)),
    ] {
        assert!(original.len() > 128);
        let normalized = profile.normalize(query.as_bytes()).unwrap();
        let mut planned = file(b"a", original.as_bytes());
        planned
            .push_with_profile(
                profile,
                ContextAnchor {
                    channel: ContextChannel::Content,
                    byte_offset: 0,
                    byte_length: original.len(),
                },
                &normalized,
                false,
                [1; 32],
                &mut 0,
            )
            .unwrap();
        planned.finish_witnesses();
        let mut assembly = Assembly::default();
        assembly
            .observe(
                &planned,
                original.as_bytes(),
                ContextLimits {
                    max_source_bytes: original.len(),
                    max_excerpt_bytes: original.len(),
                    ..Default::default()
                },
                &|| false,
            )
            .unwrap();
        assert_eq!(assembly.files[0].anchors()[0].byte_length, original.len());
        assert_eq!(
            assembly.files[0].excerpts()[0].untrusted_bytes(),
            original.as_bytes()
        );
    }
}

#[test]
fn unicode_expansion_is_retained_under_the_original_metadata_and_source_budgets() {
    let profile = LexicalTokenProfile::UnicodeWordV1;
    let original = "İ".repeat(64);
    let normalized = profile.normalize(original.as_bytes()).unwrap();
    assert_eq!(original.len(), 128);
    assert_eq!(normalized.len(), 192);
    let mut planned = file(b"a", original.as_bytes());
    planned
        .push_with_profile(
            profile,
            ContextAnchor {
                channel: ContextChannel::Content,
                byte_offset: 0,
                byte_length: original.len(),
            },
            &normalized,
            false,
            [1; 32],
            &mut 0,
        )
        .unwrap();
    planned.finish_witnesses();
    let plan = Plan {
        files: vec![planned],
        candidate_files: 1,
    };
    assert_eq!(
        plan.lineage_metadata_bytes().unwrap(),
        256 + 256 + 1024 + 64 + 192
    );
    let mut assembly = Assembly::default();
    assembly
        .observe(
            &plan.files[0],
            original.as_bytes(),
            ContextLimits {
                max_source_bytes: 128,
                max_excerpt_bytes: 128,
                ..Default::default()
            },
            &|| false,
        )
        .unwrap();
    assert_eq!(assembly.files[0].anchors()[0].byte_length, 128);
    assert_eq!(
        assembly.files[0].excerpts()[0].untrusted_bytes(),
        original.as_bytes()
    );
}

#[test]
fn overlapping_windows_merge_without_changing_original_bytes_or_channel_anchors() {
    let bytes = b"//\xff\r\nfn Thing() {}\n";
    let mut file = file(b"src/Thing.rs", bytes);
    witness(&mut file, ContextChannel::Symbol, 8, b"Thing", false);
    witness(&mut file, ContextChannel::Content, 8, b"thing", false);
    witness(&mut file, ContextChannel::Path, 4, b"thing", false);
    let mut result = Assembly::default();
    result
        .observe(
            &file,
            bytes,
            ContextLimits {
                radius_bytes: 10,
                ..Default::default()
            },
            &|| false,
        )
        .unwrap();
    assert_eq!(result.source_bytes, bytes.len());
    assert_eq!(result.excerpt_bytes, bytes.len());
    assert_eq!(result.files[0].anchors.len(), 3);
    assert_eq!(
        result.files[0].excerpts,
        vec![ContextExcerpt {
            offset: 0,
            bytes: bytes.to_vec()
        }]
    );
}

#[test]
fn path_only_offsets_address_the_path_and_empty_files_remain_real_context() {
    for bytes in [b"hi".as_slice(), b""] {
        let mut file = file(b"long/subdir/Thing.rs", bytes);
        witness(&mut file, ContextChannel::Path, 12, b"thing", false);
        let mut result = Assembly::default();
        result
            .observe(&file, bytes, ContextLimits::default(), &|| false)
            .unwrap();
        assert_eq!(result.files[0].excerpts[0].offset(), 0);
        assert_eq!(result.files[0].excerpts[0].untrusted_bytes(), bytes);
        assert_eq!(result.files[0].anchors[0].byte_offset, 12);
    }
}

#[test]
fn invalid_spans_wrong_terms_subwords_and_false_raw_markers_are_integrity_failures() {
    for (bytes, at, expected, channel, raw) in [
        (
            b"Other".as_slice(),
            0,
            b"thing".as_slice(),
            ContextChannel::Content,
            false,
        ),
        (b"ThingExtra", 0, b"thing", ContextChannel::Content, false),
        (b"aThing", 1, b"thing", ContextChannel::Content, false),
        (b"r#type", 2, b"Type", ContextChannel::Symbol, true),
        (b"  type", 2, b"type", ContextChannel::Symbol, true),
        (
            b"Thing",
            usize::MAX,
            b"Thing",
            ContextChannel::Symbol,
            false,
        ),
    ] {
        let mut file = file(b"file.rs", bytes);
        witness(&mut file, channel, at, expected, raw);
        let mut result = Assembly::default();
        assert!(
            result
                .observe(&file, bytes, ContextLimits::default(), &|| false)
                .is_err()
        );
        assert!(result.files.is_empty());
    }
    let mut file = file(b"file.rs", b"fn r#type() {}\n");
    witness(&mut file, ContextChannel::Symbol, 5, b"type", true);
    assert!(
        Assembly::default()
            .observe(
                &file,
                b"fn r#type() {}\n",
                ContextLimits::default(),
                &|| false
            )
            .is_ok()
    );
}

#[test]
fn exact_output_and_source_limits_have_one_byte_under_refusal_twins() {
    let bytes = b"Thing other words Thing";
    let mut file = file(b"file.rs", bytes);
    witness(&mut file, ContextChannel::Content, 0, b"thing", false);
    witness(
        &mut file,
        ContextChannel::Symbol,
        bytes.len() - 5,
        b"Thing",
        false,
    );
    let limits = ContextLimits {
        radius_bytes: 0,
        max_source_bytes: bytes.len(),
        max_excerpt_bytes: 10,
        ..Default::default()
    };
    let mut result = Assembly::default();
    result.observe(&file, bytes, limits, &|| false).unwrap();
    assert_eq!(result.files[0].excerpts.len(), 2);
    assert_eq!(result.excerpt_bytes, 10);
    for limits in [
        ContextLimits {
            max_source_bytes: bytes.len() - 1,
            ..limits
        },
        ContextLimits {
            max_excerpt_bytes: 9,
            ..limits
        },
    ] {
        let mut refused = Assembly::default();
        assert!(refused.observe(&file, bytes, limits, &|| false).is_err());
        assert!(refused.files.is_empty());
    }
    assert!(
        Assembly::default()
            .observe(&file, bytes, limits, &|| true)
            .is_err()
    );
    file.source_bytes = Some(bytes.len() + 1);
    assert!(
        Assembly::default()
            .observe(&file, bytes, limits, &|| false)
            .is_err()
    );
}

#[test]
fn source_shares_are_fixed_before_reads_and_namespace_collisions_never_merge() {
    let limits = ContextLimits {
        max_source_bytes: 25,
        ..Default::default()
    };
    assert_eq!(limits.file_limit(3).unwrap(), 8);
    assert!(limits.file_limit(26).is_err());
    assert!(
        ContextLimits {
            max_files: 33,
            ..limits
        }
        .validate()
        .is_err()
    );
    assert!(
        ContextLimits {
            radius_bytes: usize::MAX,
            ..limits
        }
        .validate()
        .is_err()
    );
    let one = file(b"a.rs", b"one");
    let other = file(b"a.rs", b"two");
    let mut identities = BTreeMap::new();
    identity(&mut identities, &one.path, one.blob, None).unwrap();
    identity(&mut identities, &one.path, one.blob, Some(3)).unwrap();
    assert_eq!(identities.len(), 1);
    assert_eq!(identities[b"a.rs".as_slice()].source_bytes, Some(3));
    assert!(identity(&mut identities, &one.path, other.blob, Some(3)).is_err());
    assert!(identity(&mut identities, &one.path, one.blob, Some(4)).is_err());
}

#[test]
fn too_many_disjoint_windows_never_exposes_a_truncated_success() {
    let bytes = b"Thing ".repeat(MAX_WINDOWS + 1);
    let mut file = file(b"file.rs", &bytes);
    for at in (0..bytes.len()).step_by(6) {
        witness(&mut file, ContextChannel::Symbol, at, b"Thing", false);
    }
    let mut result = Assembly::default();
    assert!(matches!(
        result.observe(
            &file,
            &bytes,
            ContextLimits {
                radius_bytes: 0,
                ..Default::default()
            },
            &|| false
        ),
        Err(RetrievalError::Limit("context windows"))
    ));
    assert!(result.files.is_empty());
}

// These are saved-commitment contract tests over verified-byte assembly, not
// authentication, native object-store or HTTP execution evidence.
#[test]
fn saved_lineage_rejects_substituted_file_blob_anchor_excerpt_and_origin() {
    let bytes = b"fn Thing() {}\n";
    let mut selected = file(b"src/Thing.rs", bytes);
    witness(&mut selected, ContextChannel::Content, 3, b"thing", false);
    witness(&mut selected, ContextChannel::Path, 4, b"thing", false);
    let mut assembly = Assembly::default();
    assembly
        .observe(&selected, bytes, ContextLimits::default(), &|| false)
        .unwrap();
    let original = &assembly.files[0];
    original.validate_saved_lineage(&mut || Ok(())).unwrap();
    assert_eq!(original.authorization_labels().len(), 2);
    assert_eq!(
        original.anchor_authorization_labels().len(),
        original.anchors().len()
    );
    assert_eq!(
        original.anchors()[0].channel.position_domain(),
        "source-blob-bytes"
    );
    assert_eq!(
        original.anchors()[1].channel.position_domain(),
        "raw-path-bytes"
    );

    let mut path = original.clone();
    path.path = b"src/Other.rs".to_vec();
    let mut blob = original.clone();
    blob.blob = git_object_id(GitHashAlgorithm::Sha256, GitObjectKind::Blob, b"other");
    let mut anchor = original.clone();
    anchor.anchors[0].byte_offset += 1;
    let mut channel = original.clone();
    channel.anchors[0].channel = ContextChannel::Path;
    let mut excerpt = original.clone();
    excerpt.excerpts[0].bytes[0] ^= 1;
    let mut excerpt_offset = original.clone();
    excerpt_offset.excerpts[0].offset += 1;
    let mut origin = original.clone();
    origin.authorization_labels[0] = [9; 32];
    let mut anchor_origin = original.clone();
    anchor_origin.anchor_authorization_labels[0] = [9; 32];
    for changed in [
        path,
        blob,
        anchor,
        channel,
        excerpt,
        excerpt_offset,
        origin,
        anchor_origin,
    ] {
        assert!(matches!(
            changed.validate_saved_lineage(&mut || Ok(())),
            Err(RetrievalError::Invalid("context lineage commitment"))
        ));
        original.validate_saved_lineage(&mut || Ok(())).unwrap();
    }
    assert!(matches!(
        original.validate_saved_lineage(&mut || Err(RetrievalError::Source(
            crate::NodeWorkspaceRefusal::Cancelled { exhaustion: None }
        ))),
        Err(RetrievalError::Source(
            crate::NodeWorkspaceRefusal::Cancelled { .. }
        ))
    ));
    original.validate_saved_lineage(&mut || Ok(())).unwrap();
}

#[test]
fn lineage_preserves_original_dedup_key_and_fits_retained_planning_storage() {
    let empty = Plan {
        files: vec![],
        candidate_files: 0,
    };
    assert_eq!(empty.lineage_metadata_bytes().unwrap(), 0);
    let mut selected = file(b"src/Thing.rs", b"Thing");
    for _ in 0..513 {
        witness(&mut selected, ContextChannel::Content, 0, b"thing", false);
    }
    let original_label = selected.witnesses[0].authorization_label;
    // A different origin for the same original witness key cannot create an
    // extra observable anchor. Its file-level lineage reference survives.
    selected
        .push(
            ContextAnchor {
                channel: ContextChannel::Content,
                byte_offset: 0,
                byte_length: 5,
            },
            b"thing",
            false,
            [9; 32],
            &mut 0,
        )
        .unwrap();
    selected.finish_witnesses();
    assert_eq!(selected.witnesses.len(), 1);
    assert_eq!(selected.witnesses[0].authorization_label, original_label);
    assert_eq!(selected.authorization_labels, vec![original_label, [9; 32]]);
    assert_eq!(selected.witnesses.capacity(), selected.witnesses.len());
    assert_eq!(
        selected.authorization_labels.capacity(),
        selected.authorization_labels.len()
    );
    let plan = Plan {
        files: vec![selected],
        candidate_files: 1,
    };
    assert!(plan.lineage_metadata_bytes().unwrap() >= 32 * (2 + 1));
}
