//! Native candidate construction through the public preparation API. These
//! fixtures exercise real Git bytes and identity, not durable-node admission.
use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_diff::{ContentMergeError, DiffError, MergeBaseError};
use fgit_forge::preparation;
use fgit_types::{GitHashAlgorithm, GitOid};
use preparation::queue_prefix::{PrefixInput, PrefixPreparation, prepare_queue_prefix};
use preparation::{
    MergeCommitStyle, MergePreparation, MergeProfile, MergeSourceError, PreparationError,
    PreparationLimits, PreparedMerge, prepare_merge, prepare_merge_with_options,
};

#[path = "../src/preparation/queue_prefix/tests/support.rs"]
pub mod support;
use support::{
    MERGED_FIRST, MERGED_SECOND, MERGED_THIRD, Source, commit_body, files, fixture, metadata,
};

const FORMATS: [GitHashAlgorithm; 2] = [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256];
const COMPACT: MergeProfile = MergeProfile::CompactPathMergeV1;

fn clean(result: Result<MergePreparation, PreparationError>) -> PreparedMerge {
    let MergePreparation::Clean(plan) = result.expect("complete native preparation") else {
        panic!("expected a clean candidate");
    };
    plan
}

fn prepare(
    source: &Source,
    target: GitOid,
    incoming: GitOid,
    profile: MergeProfile,
    style: MergeCommitStyle,
) -> Result<MergePreparation, PreparationError> {
    prepare_merge_with_options(
        source,
        source.format,
        target,
        incoming,
        &metadata(),
        PreparationLimits::default(),
        profile,
        style,
    )
}

fn sparse_text(changes: &[usize]) -> Vec<u8> {
    (0..4000)
        .flat_map(|line| {
            let state = if changes.contains(&(line % 80)) {
                "changed"
            } else {
                "base"
            };
            format!("line {line:05} {state}\n").into_bytes()
        })
        .collect()
}

fn sparse_branches(format: GitHashAlgorithm) -> (Source, GitOid, [GitOid; 2]) {
    let mut source = Source::new(format);
    let base = source.write_commit(&files(&sparse_text(&[])), &[], "base");
    let target = source.write_commit(&files(&sparse_text(&[10])), &[base], "target");
    let first = source.write_commit(&files(&sparse_text(&[30])), &[base], "first");
    let second = source.write_commit(&files(&sparse_text(&[50])), &[base], "second");
    (source, target, [first, second])
}

#[test]
fn sparse_four_thousand_line_edits_complete_with_the_existing_native_limits() {
    for format in FORMATS {
        let (source, target, tips) = sparse_branches(format);
        let original = source.objects.clone();
        assert!(matches!(
            prepare(
                &source,
                target,
                tips[0],
                MergeProfile::PathMergeV1,
                MergeCommitStyle::TwoParent
            ),
            Err(PreparationError::Content {
                error: ContentMergeError::Diff(DiffError::WorkExceeded { limit: 1_000_000 }),
                ..
            })
        ));
        for style in [MergeCommitStyle::TwoParent, MergeCommitStyle::Squash] {
            let plan = clean(prepare(&source, target, tips[0], COMPACT, style));
            assert_eq!(
                plan,
                clean(prepare(&source, target, tips[0], COMPACT, style))
            );
            let expected = sparse_text(&[10, 30]);
            let blob = git_object_id(format, GitObjectKind::Blob, &expected);
            assert!(plan.objects.iter().any(|object| {
                object.id == blob && object.kind == GitObjectKind::Blob && object.body == expected
            }));
            let mut independent = Source::new(format);
            let expected_tree = independent.write_tree(&files(&expected));
            assert_eq!(plan.tree, expected_tree);
            for object in &plan.objects {
                assert_eq!(object.id, git_object_id(format, object.kind, &object.body));
            }
            if style == MergeCommitStyle::TwoParent {
                let bytes = commit_body(expected_tree, target, tips[0], &metadata());
                assert_eq!(
                    plan.commit,
                    git_object_id(format, GitObjectKind::Commit, &bytes)
                );
            }
        }
        assert_eq!(
            source.objects, original,
            "preparation cannot install its candidate"
        );
    }
}

#[test]
fn small_native_candidates_keep_the_legacy_object_bytes_under_the_new_default() {
    assert_eq!(MergeProfile::default(), MergeProfile::BuiltinAttributesV1);
    for format in FORMATS {
        let (source, _, target, tips) = fixture(format);
        for style in [MergeCommitStyle::TwoParent, MergeCommitStyle::Squash] {
            assert_eq!(
                prepare(&source, target, tips[0], COMPACT, style).unwrap(),
                prepare(&source, target, tips[0], MergeProfile::PathMergeV1, style).unwrap()
            );
        }
        assert_eq!(
            prepare_merge(
                &source,
                format,
                target,
                tips[0],
                &metadata(),
                PreparationLimits::default()
            )
            .unwrap(),
            prepare(
                &source,
                target,
                tips[0],
                MergeProfile::PathMergeV1,
                MergeCommitStyle::TwoParent
            )
            .unwrap()
        );
    }
}

#[test]
fn small_stacked_prefix_preserves_every_legacy_candidate_and_native_blob() {
    for format in FORMATS {
        let (source, _, target, tips) = fixture(format);
        let metadata = metadata();
        let inputs: Vec<_> = tips
            .iter()
            .map(|&source| PrefixInput {
                source,
                metadata: &metadata,
            })
            .collect();
        let compact = prepare_queue_prefix(
            &source,
            format,
            target,
            &inputs,
            PreparationLimits::default(),
            COMPACT,
        )
        .unwrap();
        assert_eq!(
            compact,
            prepare_queue_prefix(
                &source,
                format,
                target,
                &inputs,
                PreparationLimits::default(),
                MergeProfile::PathMergeV1,
            )
            .unwrap()
        );
        let PrefixPreparation::Clean(plan) = compact else {
            panic!("clean stacked prefix");
        };
        for bytes in [MERGED_FIRST, MERGED_SECOND, MERGED_THIRD] {
            let id = git_object_id(format, GitObjectKind::Blob, bytes);
            assert!(
                plan.objects
                    .iter()
                    .any(|object| object.id == id && object.body == bytes)
            );
        }
    }
}

#[test]
fn every_prefix_step_uses_compact_traces_and_shares_the_existing_content_budget() {
    for format in FORMATS {
        let (source, target, tips) = sparse_branches(format);
        let original = source.objects.clone();
        let metadata = metadata();
        let inputs: Vec<_> = tips
            .iter()
            .map(|&source| PrefixInput {
                source,
                metadata: &metadata,
            })
            .collect();
        let PrefixPreparation::Clean(plan) = prepare_queue_prefix(
            &source,
            format,
            target,
            &inputs,
            PreparationLimits::default(),
            COMPACT,
        )
        .unwrap() else {
            panic!("both sparse changes must construct");
        };
        assert_eq!(plan.steps.len(), 2);
        let mut independent = Source::new(format);
        let expected_tree = independent.write_tree(&files(&sparse_text(&[10, 30, 50])));
        assert_eq!(plan.steps[1].tree, expected_tree);
        let mut projected = source.clone();
        for (index, input) in inputs.iter().enumerate() {
            let before = if index == 0 {
                target
            } else {
                plan.steps[index - 1].commit
            };
            let ordinary = clean(prepare(
                &projected,
                before,
                input.source,
                COMPACT,
                MergeCommitStyle::TwoParent,
            ));
            assert_eq!(ordinary.commit, plan.steps[index].commit);
            projected.install(&ordinary.objects);
        }
        let limits = PreparationLimits {
            max_content_merges: 1,
            ..PreparationLimits::default()
        };
        assert!(matches!(
            prepare_queue_prefix(&source, format, target, &inputs, limits, COMPACT),
            Err(PreparationError::Budget("content merges"))
        ));
        assert_eq!(source.objects, original);
    }
}

#[test]
fn conflicts_and_unsupported_drivers_keep_exact_path_semantics() {
    for format in FORMATS {
        for (base_bytes, our_bytes, their_bytes, attributes) in [
            (
                b"one\ntwo\n".as_slice(),
                b"ONE\ntwo\n".as_slice(),
                b"other\ntwo\n".as_slice(),
                None,
            ),
            (
                b"\0base".as_slice(),
                b"\0ours".as_slice(),
                b"\0theirs".as_slice(),
                None,
            ),
            (
                b"one\ntwo\n".as_slice(),
                b"ONE\ntwo\n".as_slice(),
                b"one\nTWO\n".as_slice(),
                Some(b"* merge=custom\n".as_slice()),
            ),
        ] {
            let mut source = Source::new(format);
            let make = |bytes| {
                let mut files = vec![(b"file".as_slice(), bytes, 0o100644)];
                if let Some(attributes) = attributes {
                    files.push((b".gitattributes".as_slice(), attributes, 0o100644));
                }
                files
            };
            let base = source.write_commit(&make(base_bytes), &[], "base");
            let target = source.write_commit(&make(our_bytes), &[base], "target");
            let incoming = source.write_commit(&make(their_bytes), &[base], "incoming");
            let compact = prepare(
                &source,
                target,
                incoming,
                COMPACT,
                MergeCommitStyle::TwoParent,
            )
            .unwrap();
            assert!(matches!(compact, MergePreparation::Conflicted { .. }));
            assert_eq!(
                compact,
                prepare(
                    &source,
                    target,
                    incoming,
                    MergeProfile::PathMergeV1,
                    MergeCommitStyle::TwoParent
                )
                .unwrap()
            );
        }
    }
}

#[test]
fn cancellation_at_every_native_checkpoint_returns_no_candidate() {
    for format in FORMATS {
        let (source, _, target, tips) = fixture(format);
        let original = source.objects.clone();
        clean(prepare(
            &source,
            target,
            tips[0],
            COMPACT,
            MergeCommitStyle::TwoParent,
        ));
        let polls = source.polls.get();
        assert!(polls > 10);
        for stop in 1..=polls {
            source.polls.set(0);
            source.stop.set(stop);
            assert!(
                matches!(
                    prepare(
                        &source,
                        target,
                        tips[0],
                        COMPACT,
                        MergeCommitStyle::TwoParent
                    ),
                    Err(PreparationError::Source(MergeSourceError::Cancelled)
                        | PreparationError::Graph(MergeBaseError::Source(
                            MergeSourceError::Cancelled
                        ))
                        | PreparationError::Content {
                            error: ContentMergeError::Diff(DiffError::Cancelled),
                            ..
                        }
                        | PreparationError::Content {
                            error: ContentMergeError::Cancelled,
                            ..
                        })
                ),
                "checkpoint {stop} of {polls}"
            );
        }
        assert_eq!(source.objects, original);
    }
}
