#![forbid(unsafe_code)]
//! The legacy, generously bounded Myers trace is the exact edit/tie oracle.
//! Large-file cases use the native merge planner's unchanged finite budgets.

use fgit_diff::{
    ContentMergeError, ContentMergeOptions, ContentMergeOutcome, DiffAlgorithm, DiffError,
    DiffLimits, DiffOptions, DiffProfile, Edit, SequenceGranularity, diff, diff_with_cancellation,
    diff_with_cancellation_and_work, merge_content,
};
use std::cell::Cell;

const fn options(granularity: SequenceGranularity) -> DiffOptions {
    DiffOptions {
        profile: DiffProfile::MyersCompact,
        granularity,
        limits: DiffLimits {
            max_input_bytes: 1024 * 1024,
            max_units: 32_768,
            max_work: 20_000_000,
            max_trace_cells: 8_000_000,
        },
    }
}

fn assert_trace_oracle(old: &[u8], new: &[u8], options: DiffOptions) {
    let (compact, compact_work) =
        diff_with_cancellation_and_work(old, new, options, &|| false).unwrap();
    let (oracle, oracle_work) = diff_with_cancellation_and_work(
        old,
        new,
        DiffOptions {
            profile: DiffProfile::MyersMinimal,
            ..options
        },
        &|| false,
    )
    .unwrap();
    assert_eq!(compact.algorithm, DiffAlgorithm::MyersCompactTrace);
    assert_eq!(oracle.algorithm, DiffAlgorithm::MyersTrace);
    assert_eq!(compact.profile, DiffProfile::MyersCompact);
    assert_eq!(compact.edits, oracle.edits, "old={old:?}; new={new:?}");
    assert_eq!(
        compact_work, oracle_work,
        "trace work retains the legacy recurrence"
    );
    assert_eq!(compact.apply_to(old).unwrap(), new);
}

fn binary_corpus(maximum: usize) -> Vec<Vec<u8>> {
    let mut corpus = vec![Vec::new()];
    for length in 1..=maximum {
        for bits in 0..(1 << length) {
            corpus.push((0..length).map(|bit| b'a' + ((bits >> bit) & 1)).collect());
        }
    }
    corpus
}

#[test]
fn exhaustive_byte_and_line_scripts_preserve_every_legacy_myers_tie() {
    let corpus = binary_corpus(5);
    for granularity in [SequenceGranularity::Bytes, SequenceGranularity::Lines] {
        for old in &corpus {
            for new in &corpus {
                if granularity == SequenceGranularity::Lines {
                    let old: Vec<_> = old.iter().flat_map(|byte| [*byte, b'\n']).collect();
                    let new: Vec<_> = new.iter().flat_map(|byte| [*byte, b'\n']).collect();
                    assert_trace_oracle(&old, &new, options(granularity));
                } else {
                    assert_trace_oracle(old, new, options(granularity));
                }
            }
        }
    }
}

struct Random(u64);
impl Random {
    const fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn bytes(&mut self, length: usize) -> Vec<u8> {
        const ALPHABET: &[u8] = b"ab\n\r\0\xff";
        (0..length)
            .map(|_| ALPHABET[(self.next() % 6) as usize])
            .collect()
    }
}

#[test]
fn randomized_binary_and_unterminated_line_inputs_match_the_scalar_trace() {
    let mut random = Random(0x2b21_540e_38ce_719a);
    for _ in 0..512 {
        let old_len = (random.next() % 129) as usize;
        let new_len = (random.next() % 129) as usize;
        let old = random.bytes(old_len);
        let new = random.bytes(new_len);
        for granularity in [SequenceGranularity::Bytes, SequenceGranularity::Lines] {
            assert_trace_oracle(&old, &new, options(granularity));
        }
    }
}

fn edit_distance(edits: &[Edit]) -> usize {
    edits
        .iter()
        .map(|edit| match edit {
            Edit::Equal { .. } => 0,
            Edit::Delete { old, .. } => old.unit_end - old.unit_start,
            Edit::Insert { new, .. } => new.unit_end - new.unit_start,
        })
        .sum()
}

#[test]
fn exact_triangle_cell_budget_selects_trace_and_one_less_selects_refinement() {
    for (old, new) in [
        (b"".as_slice(), b"".as_slice()),
        (b"same", b"same"),
        (b"", b"insert"),
        (b"delete", b""),
        (b"ab", b"ba"),
        (b"aaaa", b"bbbb"),
        (b"abcabc", b"cabacb"),
    ] {
        let mut options = options(SequenceGranularity::Bytes);
        let oracle = diff(old, new, options).unwrap();
        let distance = edit_distance(&oracle.edits);
        let cells = (distance + 1) * (distance + 2) / 2;
        options.limits.max_trace_cells = cells;
        assert_eq!(diff(old, new, options).unwrap(), oracle);
        options.limits.max_trace_cells = cells - 1;
        let fallback = diff(old, new, options).unwrap();
        assert_eq!(fallback.algorithm, DiffAlgorithm::MyersLinearRefinement);
        let forced = diff(
            old,
            new,
            DiffOptions {
                profile: DiffProfile::MyersMinimal,
                limits: DiffLimits {
                    max_trace_cells: 0,
                    ..options.limits
                },
                ..options
            },
        )
        .unwrap();
        assert_eq!(fallback.edits, forced.edits);
        assert_eq!(fallback.apply_to(old).unwrap(), new);
    }
}

#[test]
fn fallback_keeps_attempted_trace_work_in_the_same_finite_allowance() {
    let old = b"aaaa";
    let new = b"bbbb";
    let mut options = options(SequenceGranularity::Bytes);
    options.limits.max_trace_cells = 0;
    let (forced, refinement_work) =
        diff_with_cancellation_and_work(old, new, options, &|| false).unwrap();
    options.limits.max_trace_cells = 6; // Complete rows d=0,1,2.
    let (fallback, work) = diff_with_cancellation_and_work(old, new, options, &|| false).unwrap();
    assert_eq!(fallback, forced);
    assert_eq!(work, refinement_work + 1 + 3 + 5);
    options.limits.max_work = work;
    assert_eq!(
        diff_with_cancellation_and_work(old, new, options, &|| false).unwrap(),
        (fallback, work)
    );
    options.limits.max_work -= 1;
    assert_eq!(
        diff(old, new, options),
        Err(DiffError::WorkExceeded { limit: work - 1 })
    );
}

#[test]
fn work_receipts_have_exact_success_and_refusal_boundaries() {
    for cells in [0, 6, 4096] {
        for (old, new) in [
            (b"".as_slice(), b"".as_slice()),
            (b"same", b"same"),
            (b"ababab", b"babaab"),
            (b"\0\xff\r\ntail", b"prefix\n\0\xff\r\n"),
        ] {
            let mut options = options(SequenceGranularity::Bytes);
            options.limits.max_trace_cells = cells;
            let (expected, work) =
                diff_with_cancellation_and_work(old, new, options, &|| false).unwrap();
            options.limits.max_work = work;
            assert_eq!(
                diff_with_cancellation_and_work(old, new, options, &|| false).unwrap(),
                (expected.clone(), work)
            );
            if work != 0 {
                options.limits.max_work -= 1;
                assert_eq!(
                    diff(old, new, options),
                    Err(DiffError::WorkExceeded { limit: work - 1 })
                );
            }
            assert_eq!(expected.apply_to(old).unwrap(), new);
        }
    }
}

#[test]
fn cancellation_at_every_trace_backtrack_and_refinement_checkpoint_returns_no_script() {
    let old = b"one\ntwo\nthree\nfour\n";
    let new = b"four\nthree\nfive\none\n";
    for cells in [0, 6, 4096] {
        let mut options = options(SequenceGranularity::Lines);
        options.limits.max_trace_cells = cells;
        let total = Cell::new(0);
        let expected = diff_with_cancellation(old, new, options, &|| {
            total.set(total.get() + 1);
            false
        })
        .unwrap();
        for stop in 1..=total.get() {
            let calls = Cell::new(0);
            let actual = diff_with_cancellation_and_work(old, new, options, &|| {
                calls.set(calls.get() + 1);
                calls.get() == stop
            });
            assert_eq!(
                actual,
                Err(DiffError::Cancelled),
                "trace limit {cells}, checkpoint {stop}"
            );
            assert_eq!(calls.get(), stop);
        }
        assert_eq!(
            diff(old, new, options).unwrap(),
            expected,
            "retry has no retained scratch"
        );
    }
}

fn file(lines: usize, changes: &[(usize, &str)]) -> Vec<u8> {
    let mut result = Vec::new();
    for index in 0..lines {
        let label = changes
            .iter()
            .find(|(offset, _)| index % 80 == *offset)
            .map_or("original", |(_, label)| *label);
        result.extend_from_slice(format!("{label}-{index:08}\n").as_bytes());
    }
    result
}

const fn native_limits() -> DiffLimits {
    DiffLimits {
        max_input_bytes: 1024 * 1024,
        max_units: 16_384,
        max_work: 1_000_000,
        max_trace_cells: 262_144,
    }
}

#[test]
fn long_files_with_sparse_edits_fit_native_merge_budgets_without_quadratic_refinement() {
    for lines in [4000, 8000] {
        let old = file(lines, &[]);
        let new = file(lines, &[(0, "changed")]);
        let limits = native_limits();
        assert_eq!(
            diff(&old, &new, DiffOptions::myers_lines(limits)),
            Err(DiffError::WorkExceeded {
                limit: limits.max_work
            }),
            "legacy full-width trace reaches its cell bound, then LCS exhausts work"
        );
        let (actual, work) = diff_with_cancellation_and_work(
            &old,
            &new,
            DiffOptions::myers_compact_lines(limits),
            &|| false,
        )
        .unwrap();
        assert_eq!(actual.algorithm, DiffAlgorithm::MyersCompactTrace);
        assert_eq!(actual.apply_to(&old).unwrap(), new);
        assert!(
            work < 100_000,
            "sparse edit distance bounds actual trace work: {work}"
        );
        let oracle = diff(
            &old,
            &new,
            DiffOptions::myers_lines(DiffLimits {
                max_trace_cells: 8_000_000,
                ..limits
            }),
        )
        .unwrap();
        assert_eq!(oracle.algorithm, DiffAlgorithm::MyersTrace);
        assert_eq!(actual.edits, oracle.edits);
    }
}

fn merge_options(profile: DiffProfile, trace_cells: usize) -> ContentMergeOptions {
    let mut options = ContentMergeOptions::default();
    options.profile.diff_options = DiffOptions {
        profile,
        granularity: SequenceGranularity::Lines,
        limits: DiffLimits {
            max_trace_cells: trace_cells,
            ..native_limits()
        },
    };
    options.limits.max_work_steps = 1_000_000;
    options.limits.max_hunks = 4096;
    options.limits.max_conflicts = 128;
    options
}

#[test]
fn real_three_way_content_merges_gain_large_file_success_without_changing_tie_semantics() {
    let base = file(4000, &[]);
    let ours = file(4000, &[(0, "ours")]);
    let theirs = file(4000, &[(40, "theirs")]);
    assert!(matches!(
        merge_content(
            &base,
            &ours,
            &theirs,
            merge_options(DiffProfile::MyersMinimal, 262_144)
        ),
        Err(ContentMergeError::Diff(DiffError::WorkExceeded {
            limit: 1_000_000
        }))
    ));
    let compact = merge_content(
        &base,
        &ours,
        &theirs,
        merge_options(DiffProfile::MyersCompact, 262_144),
    )
    .unwrap();
    assert_eq!(compact.receipt.diff_profile, DiffProfile::MyersCompact);
    assert_eq!(
        compact.outcome,
        ContentMergeOutcome::Clean {
            bytes: file(4000, &[(0, "ours"), (40, "theirs")]),
        }
    );
    let oracle = merge_content(
        &base,
        &ours,
        &theirs,
        merge_options(DiffProfile::MyersMinimal, 8_000_000),
    )
    .unwrap();
    assert_eq!(compact.outcome, oracle.outcome);

    let overlapping = file(4000, &[(0, "theirs")]);
    let compact = merge_content(
        &base,
        &ours,
        &overlapping,
        merge_options(DiffProfile::MyersCompact, 262_144),
    )
    .unwrap();
    let oracle = merge_content(
        &base,
        &ours,
        &overlapping,
        merge_options(DiffProfile::MyersMinimal, 8_000_000),
    )
    .unwrap();
    assert!(matches!(
        compact.outcome,
        ContentMergeOutcome::Conflicted { .. }
    ));
    assert_eq!(
        compact.outcome, oracle.outcome,
        "conflict evidence and marker bytes stay exact"
    );
}

#[test]
fn compact_profile_preserves_input_unit_and_work_limits() {
    let mut options = options(SequenceGranularity::Bytes);
    options.limits.max_input_bytes = 5;
    assert_eq!(
        diff(b"old", b"new", options),
        Err(DiffError::InputBytesExceeded {
            limit: 5,
            actual: 6
        })
    );
    options.limits.max_input_bytes = 6;
    options.limits.max_units = 5;
    assert_eq!(
        diff(b"old", b"new", options),
        Err(DiffError::UnitsExceeded {
            limit: 5,
            actual: 6
        })
    );
    options.limits.max_units = 6;
    options.limits.max_work = 0;
    assert_eq!(
        diff(b"old", b"new", options),
        Err(DiffError::WorkExceeded { limit: 0 })
    );
    assert_eq!(
        diff_with_cancellation(b"old", b"new", options, &|| true),
        Err(DiffError::Cancelled)
    );
}

#[test]
fn compact_trace_uses_four_byte_cells_within_32_mib_at_eight_million_cells() {
    assert_eq!(fgit_diff::COMPACT_TRACE_CELL_BYTES, 4);
    assert_eq!(
        8_000_000_usize * fgit_diff::COMPACT_TRACE_CELL_BYTES,
        32_000_000
    );
}

#[test]
fn trimmed_compact_profile_preserves_minimal_distance_and_documents_suffix_tie_versioning() {
    let corpus = binary_corpus(5);
    for granularity in [SequenceGranularity::Bytes, SequenceGranularity::Lines] {
        for old in &corpus {
            for new in &corpus {
                let (old_bytes, new_bytes) = if granularity == SequenceGranularity::Lines {
                    (
                        old.iter().flat_map(|byte| [*byte, b'\n']).collect(),
                        new.iter().flat_map(|byte| [*byte, b'\n']).collect(),
                    )
                } else {
                    (old.clone(), new.clone())
                };
                let mut trimmed_options = options(granularity);
                trimmed_options.profile = DiffProfile::MyersCompactTrimmed;
                let trimmed = diff(&old_bytes, &new_bytes, trimmed_options).unwrap();
                let oracle = diff(&old_bytes, &new_bytes, options(granularity)).unwrap();
                assert_eq!(trimmed.algorithm, DiffAlgorithm::MyersCompactTrimmedTrace);
                assert_eq!(trimmed.apply_to(&old_bytes).unwrap(), new_bytes);
                assert_eq!(
                    edit_distance(&trimmed.edits),
                    edit_distance(&oracle.edits),
                    "trimmed profile must preserve minimal edit distance on old={old_bytes:?}, new={new_bytes:?}"
                );
            }
        }
    }

    // Repetitive suffix tie counterexample proving why common-suffix trimming
    // must be versioned as `MyersCompactTrimmed` rather than altering `MyersCompact`:
    // `[A, B, C, B, A]` vs `[B, A]` has minimal distance D = 3 under both,
    // while untrimmed Myers matches the earlier `B` and trimmed anchors the suffix `[B, A]`.
    let old = b"A\nB\nC\nB\nA\n";
    let new = b"B\nA\n";
    let untrimmed = diff(old, new, options(SequenceGranularity::Lines)).unwrap();
    let trimmed = diff(
        old,
        new,
        DiffOptions {
            profile: DiffProfile::MyersCompactTrimmed,
            ..options(SequenceGranularity::Lines)
        },
    )
    .unwrap();
    assert_eq!(edit_distance(&untrimmed.edits), 3);
    assert_eq!(edit_distance(&trimmed.edits), 3);
    assert_eq!(trimmed.apply_to(old).unwrap(), new);
    assert_ne!(
        untrimmed.edits, trimmed.edits,
        "suffix trimming shifts repetitive suffix ties and requires its own versioned profile"
    );
}

#[test]
fn trimmed_compact_profile_matches_untrimmed_on_random_and_repetitive_non_suffix_ambiguous_inputs()
{
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    // Prefix-only sharing always produces the exact same edit script as untrimmed Myers.
    for _ in 0..256 {
        let prefix_len = (random.next() % 40) as usize;
        let prefix: Vec<u8> = (0..prefix_len)
            .flat_map(|index| format!("p-{index:04}\n").into_bytes())
            .collect();
        let mut old = prefix.clone();
        let mut new = prefix;
        for index in 0..((random.next() % 24) as usize) {
            let symbol = if random.next() & 1 == 0 { "a" } else { "b" };
            old.extend_from_slice(format!("{symbol}-{}\n", index % 4).as_bytes());
        }
        for index in 0..((random.next() % 24) as usize) {
            let symbol = if random.next() & 1 == 0 { "a" } else { "b" };
            new.extend_from_slice(format!("{symbol}-{}\n", index % 4).as_bytes());
        }
        old.extend_from_slice(b"old-tail-sentinel\n");
        new.extend_from_slice(b"new-tail-sentinel\n");
        let untrimmed = diff(&old, &new, options(SequenceGranularity::Lines)).unwrap();
        let trimmed = diff(
            &old,
            &new,
            DiffOptions {
                profile: DiffProfile::MyersCompactTrimmed,
                ..options(SequenceGranularity::Lines)
            },
        )
        .unwrap();
        assert_eq!(trimmed.edits, untrimmed.edits);
        assert_eq!(trimmed.apply_to(&old).unwrap(), new);
    }

    // Disjoint unique prefix and unique suffix around repetitive changed middles
    // also match untrimmed Myers verbatim while skipping both ends in O(N).
    for repeat in [1_usize, 8, 64] {
        let mut old = b"head-0\nhead-1\n".to_vec();
        let mut new = b"head-0\nhead-1\n".to_vec();
        for _ in 0..repeat {
            old.extend_from_slice(b"rep\n");
        }
        old.extend_from_slice(b"mid-old\n");
        for _ in 0..(repeat / 2) {
            new.extend_from_slice(b"rep\n");
        }
        new.extend_from_slice(b"mid-new\n");
        old.extend_from_slice(b"tail-0\ntail-1\n");
        new.extend_from_slice(b"tail-0\ntail-1\n");
        let untrimmed = diff(&old, &new, options(SequenceGranularity::Lines)).unwrap();
        let trimmed = diff(
            &old,
            &new,
            DiffOptions {
                profile: DiffProfile::MyersCompactTrimmed,
                ..options(SequenceGranularity::Lines)
            },
        )
        .unwrap();
        assert_eq!(trimmed.edits, untrimmed.edits);
        assert_eq!(trimmed.apply_to(&old).unwrap(), new);
    }
}

#[test]
fn trimmed_compact_profile_handles_400k_repetitive_lines_and_stops_disjoint_hostiles_inside_work_limit()
 {
    let v2_limits = DiffLimits {
        max_input_bytes: 16 * 1024 * 1024,
        max_units: 400_000,
        max_work: 100_000_000,
        max_trace_cells: 8_000_000,
    };
    // 200,000 identical lines on each side = 400,000 lines total with one edit
    // in the middle: prefix + suffix trimming finishes in linear time and 6 cells.
    let mut old = Vec::with_capacity(400_000);
    let mut new = Vec::with_capacity(400_000);
    for index in 0..200_000_usize {
        if index == 100_000 {
            old.extend_from_slice(b"old\n");
            new.extend_from_slice(b"new\n");
        } else {
            old.extend_from_slice(b"a\n");
            new.extend_from_slice(b"a\n");
        }
    }
    let (result, work) = diff_with_cancellation_and_work(
        &old,
        &new,
        DiffOptions::myers_compact_trimmed_lines(v2_limits),
        &|| false,
    )
    .unwrap();
    assert_eq!(result.algorithm, DiffAlgorithm::MyersCompactTrimmedTrace);
    assert_eq!(result.apply_to(&old).unwrap(), new);
    assert!(work < 1_000_000, "trimmed repetitive diff work={work}");

    // Hostile: two large files with nothing in common exceed trace cells (32 MiB
    // cap) and stop cleanly inside the work budget without panic or runaway time.
    let disjoint_old: Vec<u8> = (0..100_000_usize)
        .flat_map(|i| format!("o{i:06}\n").into_bytes())
        .collect();
    let disjoint_new: Vec<u8> = (0..100_000_usize)
        .flat_map(|i| format!("n{i:06}\n").into_bytes())
        .collect();
    let hostile_err = diff(
        &disjoint_old,
        &disjoint_new,
        DiffOptions::myers_compact_trimmed_lines(DiffLimits {
            max_work: 20_000_000,
            max_trace_cells: 8_000_000,
            ..v2_limits
        }),
    )
    .unwrap_err();
    assert_eq!(hostile_err, DiffError::WorkExceeded { limit: 20_000_000 });
}

#[test]
fn trimmed_compact_profile_honors_every_cancellation_checkpoint() {
    let old = b"same-head\nalpha\nbeta\nsame-tail\n";
    let new = b"same-head\ngamma\nbeta\ndelta\nsame-tail\n";
    for cells in [0, 6, 4096] {
        let mut opts = options(SequenceGranularity::Lines);
        opts.profile = DiffProfile::MyersCompactTrimmed;
        opts.limits.max_trace_cells = cells;
        let total = Cell::new(0);
        let expected = diff_with_cancellation(old, new, opts, &|| {
            total.set(total.get() + 1);
            false
        })
        .unwrap();
        for stop in 1..=total.get() {
            let calls = Cell::new(0);
            let actual = diff_with_cancellation_and_work(old, new, opts, &|| {
                calls.set(calls.get() + 1);
                calls.get() == stop
            });
            assert_eq!(actual, Err(DiffError::Cancelled));
            assert_eq!(calls.get(), stop);
        }
        assert_eq!(diff(old, new, opts).unwrap(), expected);
    }
}
