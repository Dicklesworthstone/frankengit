//! Real planner refusals retain their source and resource meaning at adapters.
//! Sources here are deterministic fixtures, not persisted-node evidence.

use super::*;
use fgit_diff::DiffError;

fn text_branches(
    format: GitHashAlgorithm,
    base: &[u8],
    ours: &[u8],
    theirs: &[u8],
) -> (Source, GitOid, GitOid) {
    let mut source = Source::new(format);
    let b = source.file(b"file", base, 0o100644);
    let o = source.file(b"file", ours, 0o100644);
    let t = source.file(b"file", theirs, 0o100644);
    let (target, incoming) = branch_pair(&mut source, vec![b], vec![o], vec![t]);
    (source, target, incoming)
}

fn prepare<S: MergeObjectSource>(
    source: &S,
    format: GitHashAlgorithm,
    target: GitOid,
    incoming: GitOid,
    limits: PreparationLimits,
    profile: MergeProfile,
) -> Result<MergePreparation, PreparationError> {
    prepare_merge_with_profile(
        source,
        format,
        target,
        incoming,
        &metadata(),
        limits,
        profile,
    )
}

#[test]
fn text_byte_limit_retains_resource_class_and_exact_permitted_twin() {
    let base = b"one\ntwo\nthree\nfour\nfive\n";
    let ours = b"ONE\ntwo\nthree\nfour\nfive\n";
    let theirs = b"one\ntwo\nthree\nfour\nFIVE\n";
    let bytes = base.len() + ours.len() + theirs.len();
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (source, target, incoming) = text_branches(format, base, ours, theirs);
        for profile in [MergeProfile::PathMergeV1, MergeProfile::CompactPathMergeV1] {
            let limits = PreparationLimits {
                max_text_bytes: bytes - 1,
                ..PreparationLimits::default()
            };
            let error = prepare(&source, format, target, incoming, limits, profile).unwrap_err();
            assert!(matches!(
                &error,
                PreparationError::Content {
                    path,
                    error: ContentMergeError::InputBytesExceeded { limit, actual },
                } if path == b"file" && *limit == bytes - 1 && *actual == bytes
            ));
            assert!(error.is_resource_limit(), "{error:?}");
            assert!(!error.is_cancelled());

            let permitted = PreparationLimits {
                max_text_bytes: bytes,
                ..limits
            };
            let result = prepare(&source, format, target, incoming, permitted, profile).unwrap();
            let MergePreparation::Clean(plan) = &result else {
                panic!("the exact byte-boundary twin must merge");
            };
            assert!(plan.objects.iter().any(|object| {
                object.kind == GitObjectKind::Blob
                    && object.body == b"ONE\ntwo\nthree\nfour\nFIVE\n"
            }));
            assert_eq!(
                prepare(&source, format, target, incoming, permitted, profile).unwrap(),
                result
            );
        }
    }
}

#[test]
fn text_line_limit_retains_nested_diff_class_and_permitted_twin() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for lines in [8192, 8193] {
            // Unique lines make the first/last replacements unambiguous under
            // the selected Myers profile while retaining the exact unit bound.
            let base: Vec<u8> = (0..lines)
                .flat_map(|line| format!("line {line:04}\n").into_bytes())
                .collect();
            let last_line = base.len() - b"line 0000\n".len();
            let mut ours = base.clone();
            let mut theirs = base.clone();
            ours[0] = b'O';
            theirs[last_line] = b'T';
            let (source, target, incoming) = text_branches(format, &base, &ours, &theirs);
            let result = prepare(
                &source,
                format,
                target,
                incoming,
                PreparationLimits::default(),
                MergeProfile::PathMergeV1,
            );
            if lines == 8193 {
                let error = result.unwrap_err();
                assert!(matches!(
                    &error,
                    PreparationError::Content {
                        error: ContentMergeError::Diff(DiffError::UnitsExceeded {
                            limit: 16_384,
                            actual: 16_386,
                        }),
                        ..
                    }
                ));
                assert!(error.is_resource_limit(), "{error:?}");
                assert!(!error.is_cancelled());
            } else {
                let MergePreparation::Clean(plan) = result.unwrap() else {
                    panic!("the exact line-boundary twin must merge");
                };
                let mut expected = base;
                expected[0] = b'O';
                expected[last_line] = b'T';
                assert!(plan.objects.iter().any(|object| {
                    object.kind == GitObjectKind::Blob && object.body == expected
                }));
            }
        }
    }
}

/// Start fault injection after all three content inputs have been read. This
/// reaches the actual merge/diff probes as well as the surrounding planner
/// checkpoints, without relying on a fixed number of graph or tree reads.
struct ContentStop<'a> {
    source: &'a Source,
    blob_reads: Cell<usize>,
    checkpoints: Cell<usize>,
    stop_at: Option<usize>,
    first: MergeSourceError,
    later: Option<MergeSourceError>,
}

impl MergeObjectSource for ContentStop<'_> {
    fn checkpoint(&self) -> Result<(), MergeSourceError> {
        self.source.checkpoint()?;
        if self.blob_reads.get() < 3 {
            return Ok(());
        }
        let next = self.checkpoints.get() + 1;
        self.checkpoints.set(next);
        match self.stop_at {
            Some(stop) if stop == next => Err(self.first.clone()),
            Some(stop) if stop < next => self.later.clone().map_or(Ok(()), Err),
            _ => Ok(()),
        }
    }

    fn commit(&self, id: GitOid) -> Result<CommitInput, MergeSourceError> {
        self.source.commit(id)
    }

    fn tree(&self, id: GitOid) -> Result<Vec<MergeEntry>, MergeSourceError> {
        self.source.tree(id)
    }

    fn blob(&self, id: GitOid) -> Result<Vec<u8>, MergeSourceError> {
        self.blob_reads.set(self.blob_reads.get() + 1);
        self.source.blob(id)
    }
}

#[test]
fn every_content_checkpoint_preserves_the_first_refusal_without_reprobing() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (source, target, incoming) = text_branches(
            format,
            b"one\ntwo\nthree\nfour\nfive\n",
            b"ONE\ntwo\nthree\nfour\nfive\n",
            b"one\ntwo\nthree\nfour\nFIVE\n",
        );
        for profile in [MergeProfile::PathMergeV1, MergeProfile::CompactPathMergeV1] {
            let observed = ContentStop {
                source: &source,
                blob_reads: Cell::new(0),
                checkpoints: Cell::new(0),
                stop_at: None,
                first: MergeSourceError::Cancelled,
                later: None,
            };
            let good = prepare(
                &observed,
                format,
                target,
                incoming,
                PreparationLimits::default(),
                profile,
            )
            .unwrap();
            assert!(matches!(good, MergePreparation::Clean(_)));
            let checkpoints = observed.checkpoints.get();
            assert!(checkpoints > 20, "the content/diff work must actually run");
            for (first, later) in [
                (MergeSourceError::Cancelled, None),
                (MergeSourceError::BudgetExceeded, None),
                (
                    MergeSourceError::BudgetExceeded,
                    Some(MergeSourceError::Cancelled),
                ),
                (
                    MergeSourceError::Cancelled,
                    Some(MergeSourceError::BudgetExceeded),
                ),
            ] {
                for stop_at in 1..=checkpoints {
                    let stopped = ContentStop {
                        source: &source,
                        blob_reads: Cell::new(0),
                        checkpoints: Cell::new(0),
                        stop_at: Some(stop_at),
                        first: first.clone(),
                        later: later.clone(),
                    };
                    let error = prepare(
                        &stopped,
                        format,
                        target,
                        incoming,
                        PreparationLimits::default(),
                        profile,
                    )
                    .unwrap_err();
                    assert!(
                        matches!(&error, PreparationError::Source(error) if *error == first),
                        "{format:?}/{profile:?}, checkpoint {stop_at}, first={first:?}: {error:?}"
                    );
                    assert_eq!(error.is_cancelled(), first == MergeSourceError::Cancelled);
                    assert_eq!(
                        error.is_resource_limit(),
                        first == MergeSourceError::BudgetExceeded
                    );
                    assert_eq!(stopped.checkpoints.get(), stop_at);
                }
            }
            assert_eq!(
                prepare(
                    &source,
                    format,
                    target,
                    incoming,
                    PreparationLimits::default(),
                    profile,
                )
                .unwrap(),
                good
            );
        }
    }
}

#[test]
fn nested_content_refusals_classify_only_cancellation_and_explicit_limits() {
    let content = |error| PreparationError::Content {
        path: b"private-path".to_vec(),
        error,
    };
    for error in [
        ContentMergeError::Cancelled,
        ContentMergeError::Diff(DiffError::Cancelled),
    ] {
        assert!(content(error.clone()).is_cancelled());
        assert!(!content(error).is_resource_limit());
    }
    for error in [
        ContentMergeError::InputBytesExceeded {
            limit: 3,
            actual: 4,
        },
        ContentMergeError::OutputBytesExceeded { limit: 3 },
        ContentMergeError::HunkLimitExceeded { limit: 3 },
        ContentMergeError::ConflictLimitExceeded { limit: 3 },
        ContentMergeError::WorkLimitExceeded { limit: 3 },
        ContentMergeError::DepthLimitExceeded { limit: 3 },
        ContentMergeError::Diff(DiffError::InputBytesExceeded {
            limit: 3,
            actual: 4,
        }),
        ContentMergeError::Diff(DiffError::UnitsExceeded {
            limit: 3,
            actual: 4,
        }),
        ContentMergeError::Diff(DiffError::WorkExceeded { limit: 3 }),
        ContentMergeError::Diff(DiffError::AllocationFailed { requested: 4 }),
    ] {
        assert!(content(error.clone()).is_resource_limit());
        assert!(!content(error).is_cancelled());
    }
    for error in [
        ContentMergeError::NoMergeBase,
        ContentMergeError::MultipleBasesRequireVirtualBase,
        ContentMergeError::ArithmeticOverflow,
        ContentMergeError::MalformedDiffHunk,
        ContentMergeError::Diff(DiffError::ArithmeticOverflow),
        ContentMergeError::Diff(DiffError::MalformedScript),
    ] {
        assert!(!content(error.clone()).is_resource_limit());
        assert!(!content(error).is_cancelled());
    }
}
