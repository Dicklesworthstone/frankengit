//! Content assembly must remain bounded after its input diffs are complete.

use super::*;
use std::cell::Cell;

fn overlapping_edits() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut base = Vec::new();
    let mut ours = Vec::new();
    for line in 0..64 {
        let original = format!("line {line:02}\n");
        base.extend_from_slice(original.as_bytes());
        if line % 2 == 0 {
            ours.extend_from_slice(format!("ours {line:02}\n").as_bytes());
        } else {
            ours.extend_from_slice(original.as_bytes());
        }
    }
    (base, ours, b"replacement of the entire file\n".to_vec())
}

fn options(profile: DiffProfile) -> ContentMergeOptions {
    ContentMergeOptions {
        profile: MergeProfile {
            diff_options: DiffOptions {
                profile,
                ..DiffOptions::myers_lines(crate::DiffLimits::default())
            },
            ..MergeProfile::default()
        },
        ..ContentMergeOptions::default()
    }
}

#[test]
fn a_single_conflict_cluster_cannot_hide_unbounded_hunk_work() {
    let (base, ours, theirs) = overlapping_edits();
    for profile in [
        DiffProfile::MyersMinimal,
        DiffProfile::MyersCompact,
        DiffProfile::Patience,
        DiffProfile::Histogram,
    ] {
        let generous = options(profile);
        let expected = merge_content(&base, &ours, &theirs, generous).unwrap();
        let ContentMergeOutcome::Conflicted { conflicts, .. } = &expected.outcome else {
            panic!("the full-file replacement must conflict with all individual edits");
        };
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].base.bytes, base);
        assert_eq!(conflicts[0].ours.bytes, ours);
        assert_eq!(conflicts[0].theirs.bytes, theirs);

        let bounded = ContentMergeOptions {
            limits: ContentMergeLimits {
                max_work_steps: 1,
                ..generous.limits
            },
            ..generous
        };
        assert_eq!(
            merge_content(&base, &ours, &theirs, bounded),
            Err(ContentMergeError::WorkLimitExceeded { limit: 1 })
        );
        assert_eq!(
            merge_content(&base, &ours, &theirs, generous).unwrap(),
            expected
        );
    }
}

struct StopAfter {
    remaining: Cell<usize>,
}

impl MergeCancellation for StopAfter {
    fn is_cancelled(&self) -> bool {
        match self.remaining.get().checked_sub(1) {
            Some(next) => {
                self.remaining.set(next);
                false
            }
            None => true,
        }
    }
}

#[test]
fn cancellation_during_one_large_conflict_returns_no_partial_proposal() {
    let (base, ours, theirs) = overlapping_edits();
    let options = options(DiffProfile::MyersCompact);
    let ours = crate::diff(&base, &ours, options.profile.diff_options).unwrap();
    let theirs = crate::diff(&base, &theirs, options.profile.diff_options).unwrap();
    let ours = changes_from_diff(
        ours,
        options.limits.max_hunks,
        &mut WorkBudget::new(options.limits.max_work_steps),
        &NeverCancelled,
    )
    .unwrap();
    let theirs = changes_from_diff(
        theirs,
        options.limits.max_hunks,
        &mut WorkBudget::new(options.limits.max_work_steps),
        &NeverCancelled,
    )
    .unwrap();
    assert!(ours.len() > 16);
    assert_eq!(theirs.len(), 1);
    let receipt = ContentMergeReceipt {
        profile_version: options.profile.version,
        diff_profile: options.profile.diff_options.profile,
        conflict_style: options.profile.conflict_style,
        virtual_base: options.profile.virtual_base,
        base_count: 1,
    };
    let live = merge_change_lists(
        &base,
        &ours,
        &theirs,
        options,
        &NeverCancelled,
        receipt,
        &mut WorkBudget::new(options.limits.max_work_steps),
    )
    .expect("identical uncancelled assembly must complete");
    assert!(!live.outcome.is_clean());
    let stopped = StopAfter {
        remaining: Cell::new(1),
    };
    assert_eq!(
        merge_change_lists(
            &base,
            &ours,
            &theirs,
            options,
            &stopped,
            receipt,
            &mut WorkBudget::new(options.limits.max_work_steps),
        ),
        Err(ContentMergeError::Cancelled)
    );
    assert_eq!(
        merge_change_lists(
            &base,
            &ours,
            &theirs,
            options,
            &NeverCancelled,
            receipt,
            &mut WorkBudget::new(options.limits.max_work_steps),
        )
        .unwrap(),
        live
    );
}

#[test]
fn streamed_changes_preserve_reference_hunks_for_every_profile() {
    let mut state = 0x517c_c1b7_2722_0a95_u64;
    for case in 0..64 {
        let mut base = Vec::new();
        let mut changed = Vec::new();
        for line in 0..32 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            let original = format!("{}\n", state % 8);
            base.extend_from_slice(original.as_bytes());
            match (state >> 16) % 4 {
                0 => {}
                1 => changed.extend_from_slice(format!("new {line}\n").as_bytes()),
                2 => {
                    changed.extend_from_slice(original.as_bytes());
                    changed.extend_from_slice(b"inserted\n");
                }
                _ => changed.extend_from_slice(original.as_bytes()),
            }
        }
        // Exercise terminal inserts/deletes and unterminated final lines.
        if case % 2 == 0 {
            changed.extend_from_slice(b"unterminated");
        }
        for profile in [
            DiffProfile::MyersMinimal,
            DiffProfile::MyersCompact,
            DiffProfile::Patience,
            DiffProfile::Histogram,
        ] {
            let options = options(profile);
            let diff = crate::diff(&base, &changed, options.profile.diff_options).unwrap();
            let reference = diff.hunks();
            let streamed = changes_from_diff(
                diff,
                options.limits.max_hunks,
                &mut WorkBudget::new(options.limits.max_work_steps),
                &NeverCancelled,
            )
            .unwrap();
            assert_eq!(streamed.len(), reference.len());
            for (actual, expected) in streamed.iter().zip(&reference) {
                assert_eq!(actual.old, expected.old);
                assert_eq!(actual.new, expected.new);
                assert_eq!(actual.edits, expected.edits);
                let replacement: Vec<u8> = expected
                    .edits
                    .iter()
                    .flat_map(|edit| match edit {
                        Edit::Insert { bytes, .. } => bytes.as_slice(),
                        _ => &[],
                    })
                    .copied()
                    .collect();
                assert_eq!(actual.replacement, replacement);
            }
        }
    }
}

#[test]
fn streamed_changes_stop_before_consuming_the_remaining_edits() {
    let (base, ours, _) = overlapping_edits();
    let options = options(DiffProfile::MyersCompact);
    let diff = crate::diff(&base, &ours, options.profile.diff_options).unwrap();
    let mut ample = WorkBudget::new(options.limits.max_work_steps);
    assert!(matches!(
        changes_from_diff(
            diff.clone(),
            options.limits.max_hunks,
            &mut ample,
            &StopAfter {
                remaining: Cell::new(3)
            }
        ),
        Err(ContentMergeError::Cancelled)
    ));
    assert!(matches!(
        changes_from_diff(
            diff.clone(),
            options.limits.max_hunks,
            &mut WorkBudget::new(1),
            &NeverCancelled
        ),
        Err(ContentMergeError::WorkLimitExceeded { limit: 1 })
    ));
    assert!(matches!(
        changes_from_diff(diff.clone(), 1, &mut ample, &NeverCancelled),
        Err(ContentMergeError::HunkLimitExceeded { limit: 1 })
    ));
    assert_eq!(
        changes_from_diff(diff, options.limits.max_hunks, &mut ample, &NeverCancelled)
            .unwrap()
            .len(),
        32
    );
}

#[test]
fn streamed_changes_reject_reversed_completed_hunks() {
    let span = |start, end| Span {
        byte_start: start,
        byte_end: end,
        unit_start: start,
        unit_end: end,
    };
    let malformed = vec![
        Edit::Delete {
            old: span(100, 101),
            new: span(0, 0),
        },
        Edit::Insert {
            old: span(0, 0),
            new: span(0, 1),
            bytes: vec![b'x'],
        },
    ];
    for terminate_with_equal in [false, true] {
        let mut edits = malformed.clone();
        if terminate_with_equal {
            edits.push(Edit::Equal {
                old: span(0, 1),
                new: span(1, 2),
            });
        }
        let diff = DiffResult {
            profile: DiffProfile::MyersMinimal,
            granularity: crate::SequenceGranularity::Lines,
            algorithm: crate::DiffAlgorithm::MyersTrace,
            edits,
        };
        assert!(matches!(
            changes_from_diff(diff, 8, &mut WorkBudget::new(100), &NeverCancelled),
            Err(ContentMergeError::MalformedDiffHunk)
        ));
    }
}

#[test]
fn cancellation_after_the_trailing_copy_discards_the_result() {
    let options = options(DiffProfile::MyersMinimal);
    let receipt = ContentMergeReceipt {
        profile_version: options.profile.version,
        diff_profile: options.profile.diff_options.profile,
        conflict_style: options.profile.conflict_style,
        virtual_base: options.profile.virtual_base,
        base_count: 1,
    };
    assert_eq!(
        merge_change_lists(
            b"unchanged tail\n",
            &[],
            &[],
            options,
            &StopAfter {
                remaining: Cell::new(1)
            },
            receipt,
            &mut WorkBudget::new(options.limits.max_work_steps),
        ),
        Err(ContentMergeError::Cancelled)
    );
    let permitted = merge_change_lists(
        b"unchanged tail\n",
        &[],
        &[],
        options,
        &NeverCancelled,
        receipt,
        &mut WorkBudget::new(options.limits.max_work_steps),
    )
    .unwrap();
    assert_eq!(permitted.outcome.proposed_bytes(), b"unchanged tail\n");
}

#[test]
fn content_assembly_has_an_inclusive_shared_work_boundary() {
    let (base, ours, theirs) = overlapping_edits();
    let generous = options(DiffProfile::MyersCompact);
    let expected = merge_content(&base, &ours, &theirs, generous).unwrap();
    let mut low = 1;
    let mut high = generous.limits.max_work_steps;
    while low < high {
        let limit = low + (high - low) / 2;
        let bounded = ContentMergeOptions {
            limits: ContentMergeLimits {
                max_work_steps: limit,
                ..generous.limits
            },
            ..generous
        };
        match merge_content(&base, &ours, &theirs, bounded) {
            Err(ContentMergeError::WorkLimitExceeded { limit: observed }) => {
                assert_eq!(observed, limit);
                low = limit + 1;
            }
            Ok(result) => {
                assert_eq!(result, expected);
                high = limit;
            }
            Err(other) => panic!("unexpected refusal: {other:?}"),
        }
    }
    assert!(
        low > 32,
        "one overlapping cluster still charges its individual edits"
    );
    for (limit, allowed) in [(low - 1, false), (low, true)] {
        let bounded = ContentMergeOptions {
            limits: ContentMergeLimits {
                max_work_steps: limit,
                ..generous.limits
            },
            ..generous
        };
        if allowed {
            assert_eq!(
                merge_content(&base, &ours, &theirs, bounded).unwrap(),
                expected
            );
        } else {
            assert_eq!(
                merge_content(&base, &ours, &theirs, bounded),
                Err(ContentMergeError::WorkLimitExceeded { limit })
            );
        }
    }
}
