//! Native merge size limits, whole-merge budgets, shared concurrent memory
//! budget, readable limit refusals, and legacy-profile preservation tests
//! (frankengit-merge-size-limits-euhq1).
#![forbid(unsafe_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_diff::{ContentMergeError, DiffError};
use fgit_forge::preparation;
use fgit_types::{GitHashAlgorithm, GitOid};
use preparation::resolution::{
    ConflictResolution, ResolutionChoice, ResolutionInputs, prepare_resolved_merge_with_options,
};
use preparation::{
    CommitInput, ConflictKind, DEFAULT_SHARED_MEMORY_BUDGET_BYTES, MergeCommitStyle, MergeEntry,
    MergeMemoryBudget, MergeObjectSource, MergePreparation, MergeProfile, MergeSourceError,
    PreparationError, PreparationLimits, V2_MAX_DIFF_UNITS, V2_MAX_TEXT_BYTES,
    prepare_merge_with_options, with_shared_memory_budget,
};

#[path = "../src/preparation/queue_prefix/tests/support.rs"]
pub mod support;
use support::{Source, metadata};

const FORMATS: [GitHashAlgorithm; 2] = [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256];
const V2: MergeProfile = MergeProfile::BuiltinAttributesCompactV2;

fn prepare_v2<S: MergeObjectSource>(
    source: &S,
    format: GitHashAlgorithm,
    target: GitOid,
    incoming: GitOid,
    limits: PreparationLimits,
) -> Result<MergePreparation, PreparationError> {
    prepare_merge_with_options(
        source,
        format,
        target,
        incoming,
        &metadata(),
        limits,
        V2,
        MergeCommitStyle::TwoParent,
    )
}

fn numbered_lines(lines: usize, override_line: Option<(usize, &str)>) -> Vec<u8> {
    let mut out = Vec::with_capacity(lines * 16);
    for idx in 0..lines {
        if let Some((target, text)) = override_line
            && idx == target
        {
            out.extend_from_slice(text.as_bytes());
            out.push(b'\n');
        } else {
            out.extend_from_slice(format!("line-{idx:06}-base\n").as_bytes());
        }
    }
    out
}

fn single_file_repo(
    format: GitHashAlgorithm,
    path: &[u8],
    base: &[u8],
    ours: &[u8],
    theirs: &[u8],
) -> (Source, GitOid, GitOid, GitOid) {
    let mut source = Source::new(format);
    let base_commit = source.write_commit(&[(path, base, 0o100644)], &[], "base");
    let target = source.write_commit(&[(path, ours, 0o100644)], &[base_commit], "target");
    let incoming = source.write_commit(&[(path, theirs, 0o100644)], &[base_commit], "incoming");
    (source, base_commit, target, incoming)
}

fn assert_limit_message(error: &PreparationError, expected_path: &str, expected_tokens: &[&str]) {
    assert!(
        error.is_resource_limit(),
        "expected resource-limit classification, got {error:?}"
    );
    assert!(!error.is_cancelled());
    let text = error.to_string();
    let detail = error
        .resource_limit_detail()
        .expect("resource-limit error must emit bounded detail");
    for rendered in [text.as_str(), detail.as_str()] {
        assert!(
            rendered.contains(expected_path),
            "limit refusal must name path as text '{expected_path}', got: {rendered}"
        );
        assert!(
            !rendered.contains("[115, 114, 99"),
            "limit refusal must not render path as decimal byte array: {rendered}"
        );
        assert!(
            rendered.contains("merge locally and push"),
            "limit refusal must explain how to proceed, got: {rendered}"
        );
        assert!(
            !rendered.contains("Conflicted"),
            "limit refusal must stay distinct from conflicts: {rendered}"
        );
        for token in expected_tokens {
            assert!(
                rendered.contains(token),
                "limit refusal missing '{token}', got: {rendered}"
            );
        }
    }
}

#[test]
fn compact_v2_profile_merges_large_files_that_refused_under_v1() {
    // 25,000 lines (~400 KiB per version, ~1.2 MiB total across 3 versions)
    // exceeds BOTH v1's 1 MiB byte cap and v1's 16,384 line cap, while fitting
    // comfortably inside v2's 16 MiB / 400,000-line / 8M-cell limits.
    let base = numbered_lines(25_000, None);
    let ours = numbered_lines(25_000, Some((10, "ours-edit")));
    let theirs = numbered_lines(25_000, Some((24_990, "theirs-edit")));
    // Our lines 0..24,990 and their lines from there on. The edited lines have
    // another length, so each version is cut at its own offset.
    let last_ten = b"line-024990-base\n".len() * 10;
    let mut expected = ours[..ours.len() - last_ten].to_vec();
    expected.extend_from_slice(&theirs[base.len() - last_ten..]);

    for format in FORMATS {
        let (source, _base, target, incoming) =
            single_file_repo(format, b"src/large.rs", &base, &ours, &theirs);
        // Legacy builtin-attributes-v1 refuses at its historical 1 MiB cap.
        let legacy_err = prepare_merge_with_options(
            &source,
            format,
            target,
            incoming,
            &metadata(),
            PreparationLimits::default(),
            MergeProfile::BuiltinAttributesV1,
            MergeCommitStyle::TwoParent,
        )
        .unwrap_err();
        assert_limit_message(&legacy_err, "src/large.rs", &["1048576"]);

        // BuiltinAttributesCompactV2 merges cleanly and matches the exact expected merged blob.
        let prepared = prepare_v2(
            &source,
            format,
            target,
            incoming,
            PreparationLimits::default(),
        )
        .unwrap();
        let MergePreparation::Clean(plan) = prepared else {
            panic!("v2 profile must merge 25k-line file cleanly");
        };
        let expected_blob = git_object_id(format, GitObjectKind::Blob, &expected);
        assert!(
            plan.objects
                .iter()
                .any(|obj| obj.id == expected_blob && obj.body == expected)
        );
    }
}

#[test]
fn large_file_conflicts_report_conflicted_path_and_support_explicit_resolution() {
    let base = numbered_lines(25_000, None);
    let ours = numbered_lines(25_000, Some((12_500, "ours-conflict")));
    let theirs = numbered_lines(25_000, Some((12_500, "theirs-conflict")));
    for format in FORMATS {
        let (source, base_commit, target, incoming) =
            single_file_repo(format, b"src/big_conflict.rs", &base, &ours, &theirs);
        // Under v1, users hit a size limit and never saw the conflict.
        assert!(
            prepare_merge_with_options(
                &source,
                format,
                target,
                incoming,
                &metadata(),
                PreparationLimits::default(),
                MergeProfile::BuiltinAttributesV1,
                MergeCommitStyle::TwoParent,
            )
            .unwrap_err()
            .is_resource_limit()
        );

        // Under BuiltinAttributesCompactV2, fg reports the actual conflicted path instead of a limit.
        let outcome = prepare_v2(
            &source,
            format,
            target,
            incoming,
            PreparationLimits::default(),
        )
        .unwrap();
        let MergePreparation::Conflicted { conflicts, .. } = outcome else {
            panic!("expected conflict rather than limit error");
        };
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].path, b"src/big_conflict.rs");
        assert_eq!(conflicts[0].kind, ConflictKind::Content);

        // Explicit resolution supports BuiltinAttributesCompactV2.
        let resolved = prepare_resolved_merge_with_options(
            &source,
            format,
            ResolutionInputs {
                base: base_commit,
                target,
                source: incoming,
            },
            &[ConflictResolution {
                path: b"src/big_conflict.rs".to_vec(),
                choice: ResolutionChoice::Ours,
            }],
            &metadata(),
            PreparationLimits::default(),
            V2,
            MergeCommitStyle::TwoParent,
        )
        .unwrap();
        assert_eq!(resolved.resolutions.len(), 1);
    }
}

#[test]
fn per_file_and_whole_merge_limits_have_exact_permitted_twins_and_readable_refusals() {
    let format = GitHashAlgorithm::Sha256;
    let base = b"alpha\nbeta\ngamma\ndelta\n";
    let ours = b"ALPHA\nbeta\ngamma\ndelta\n";
    let theirs = b"alpha\nbeta\ngamma\nDELTA\n";
    let combined = base.len() + ours.len() + theirs.len();
    let (source, _b, target, incoming) =
        single_file_repo(format, b"src/border.rs", base, ours, theirs);

    // 1. Per-file max_text_bytes border.
    let refused_bytes = prepare_v2(
        &source,
        format,
        target,
        incoming,
        PreparationLimits {
            max_text_bytes: combined - 1,
            ..PreparationLimits::default()
        },
    )
    .unwrap_err();
    assert_limit_message(
        &refused_bytes,
        "src/border.rs",
        &[
            "max_text_bytes",
            &(combined - 1).to_string(),
            &combined.to_string(),
        ],
    );
    assert!(matches!(
        prepare_v2(
            &source,
            format,
            target,
            incoming,
            PreparationLimits {
                max_text_bytes: combined,
                ..PreparationLimits::default()
            },
        ),
        Ok(MergePreparation::Clean(_))
    ));

    // 2. Whole-merge max_total_text_bytes across two files that individually pass.
    let mut multi = Source::new(format);
    let m_base = multi.write_commit(
        &[
            (b"src/first.rs", base, 0o100644),
            (b"src/second.rs", base, 0o100644),
        ],
        &[],
        "base",
    );
    let m_target = multi.write_commit(
        &[
            (b"src/first.rs", ours, 0o100644),
            (b"src/second.rs", ours, 0o100644),
        ],
        &[m_base],
        "target",
    );
    let m_incoming = multi.write_commit(
        &[
            (b"src/first.rs", theirs, 0o100644),
            (b"src/second.rs", theirs, 0o100644),
        ],
        &[m_base],
        "incoming",
    );
    let total_two = combined * 2;
    let total_err = prepare_v2(
        &multi,
        format,
        m_target,
        m_incoming,
        PreparationLimits {
            max_text_bytes: combined,
            max_total_text_bytes: total_two - 1,
            ..PreparationLimits::default()
        },
    )
    .unwrap_err();
    assert!(matches!(
        total_err,
        PreparationError::TotalTextBytesExceeded {
            limit,
            observed,
            ..
        } if limit == total_two - 1 && observed == total_two
    ));
    assert_limit_message(
        &total_err,
        "src/second.rs",
        &[
            "max_total_text_bytes",
            &(total_two - 1).to_string(),
            &total_two.to_string(),
        ],
    );
    assert!(matches!(
        prepare_v2(
            &multi,
            format,
            m_target,
            m_incoming,
            PreparationLimits {
                max_text_bytes: combined,
                max_total_text_bytes: total_two,
                ..PreparationLimits::default()
            },
        ),
        Ok(MergePreparation::Clean(_))
    ));

    // 3. Whole-merge max_total_content_work across two files.
    let work_err = prepare_v2(
        &multi,
        format,
        m_target,
        m_incoming,
        PreparationLimits {
            max_total_content_work: 5,
            ..PreparationLimits::default()
        },
    )
    .unwrap_err();
    assert!(matches!(
        work_err,
        PreparationError::TotalWorkExceeded { limit: 5, .. }
    ));
    assert_limit_message(&work_err, "src/first.rs", &["max_total_content_work", "5"]);
    assert!(matches!(
        prepare_v2(
            &multi,
            format,
            m_target,
            m_incoming,
            PreparationLimits {
                max_total_content_work: 10_000,
                ..PreparationLimits::default()
            },
        ),
        Ok(MergePreparation::Clean(_))
    ));

    // 4. V2 line-unit border: 200,000 lines per version (400,000 across pair)
    // passes; 200,001 lines per version (400,002 across pair) refuses cleanly.
    let rep_base = b"a\n".repeat(200_000);
    let mut rep_ours = rep_base.clone();
    rep_ours[0] = b'o';
    let mut rep_theirs = rep_base.clone();
    let last = rep_theirs.len() - 2;
    rep_theirs[last] = b't';
    let (rep_src, _rb, rep_target, rep_incoming) = single_file_repo(
        format,
        b"src/repeated.txt",
        &rep_base,
        &rep_ours,
        &rep_theirs,
    );
    assert!(matches!(
        prepare_v2(
            &rep_src,
            format,
            rep_target,
            rep_incoming,
            PreparationLimits::default(),
        ),
        Ok(MergePreparation::Clean(_))
    ));

    let mut over_base = rep_base;
    over_base.extend_from_slice(b"a\n");
    let mut over_ours = rep_ours;
    over_ours.extend_from_slice(b"a\n");
    let mut over_theirs = rep_theirs;
    over_theirs.extend_from_slice(b"a\n");
    let (over_src, _ob, over_target, over_incoming) = single_file_repo(
        format,
        b"src/too_many_lines.txt",
        &over_base,
        &over_ours,
        &over_theirs,
    );
    let unit_err = prepare_v2(
        &over_src,
        format,
        over_target,
        over_incoming,
        PreparationLimits::default(),
    )
    .unwrap_err();
    assert!(matches!(
        unit_err,
        PreparationError::Content {
            error: ContentMergeError::Diff(DiffError::UnitsExceeded {
                limit,
                actual: 400_002,
            }),
            ..
        } if limit == V2_MAX_DIFF_UNITS
    ));
    assert_limit_message(
        &unit_err,
        "src/too_many_lines.txt",
        &["max_units", "400000", "400002"],
    );
}

#[test]
fn ten_concurrent_merges_stay_inside_shared_memory_budget_and_cancellation_stops_promptly() {
    let format = GitHashAlgorithm::Sha256;
    let base = numbered_lines(4_000, None);
    let ours = numbered_lines(4_000, Some((10, "ours")));
    let theirs = numbered_lines(4_000, Some((3_990, "theirs")));
    let (source, _b, target, incoming) =
        single_file_repo(format, b"src/concurrent.rs", &base, &ours, &theirs);

    // Tight 40 MiB shared budget forces real queueing across 10 concurrent threads
    // while keeping peak reserved bytes strictly <= limit_bytes.
    let budget = Arc::new(MergeMemoryBudget::new(
        40 * 1024 * 1024,
        Duration::from_secs(10),
    ));
    let mut handles = Vec::new();
    for _ in 0..10 {
        let thread_source = source.clone();
        let budget = Arc::clone(&budget);
        handles.push(std::thread::spawn(move || {
            with_shared_memory_budget(&budget, || {
                prepare_v2(
                    &thread_source,
                    format,
                    target,
                    incoming,
                    PreparationLimits::default(),
                )
                .unwrap()
            })
        }));
    }
    for handle in handles {
        let outcome = handle.join().expect("worker thread must not panic");
        assert!(matches!(outcome, MergePreparation::Clean(_)));
    }
    assert!(
        budget.peak_bytes() <= budget.limit_bytes(),
        "peak reserved {} exceeded limit {}",
        budget.peak_bytes(),
        budget.limit_bytes()
    );
    assert!(budget.peak_bytes() > 0);
    assert_eq!(budget.active_bytes(), 0);

    // Saturated budget refuses cleanly with a readable message when timeout elapses.
    let tiny_budget = Arc::new(MergeMemoryBudget::new(1024, Duration::from_millis(20)));
    let refusal = with_shared_memory_budget(&tiny_budget, || {
        prepare_v2(
            &source,
            format,
            target,
            incoming,
            PreparationLimits::default(),
        )
        .unwrap_err()
    });
    assert!(matches!(
        refusal,
        PreparationError::SharedMemoryBudgetExhausted {
            limit_bytes: 1024,
            ..
        }
    ));
    assert_limit_message(
        &refusal,
        "src/concurrent.rs",
        &["shared merge memory budget", "1024"],
    );

    // Cancellation while waiting on a saturated budget stops in well under 1s
    // and leaves no leaked reservation.
    let wait_budget = Arc::new(MergeMemoryBudget::new(
        DEFAULT_SHARED_MEMORY_BUDGET_BYTES,
        Duration::from_secs(30),
    ));
    let mut ok = || Ok(());
    let held = wait_budget
        .acquire(DEFAULT_SHARED_MEMORY_BUDGET_BYTES, b"holder", &mut ok)
        .unwrap();
    let cancelled = Arc::new(AtomicBool::new(false));
    let trigger = Arc::clone(&cancelled);
    let cancel_thread = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(40));
        trigger.store(true, Ordering::SeqCst);
    });

    struct CancelSource<'a> {
        inner: &'a Source,
        cancelled: &'a AtomicBool,
    }
    impl MergeObjectSource for CancelSource<'_> {
        fn checkpoint(&self) -> Result<(), MergeSourceError> {
            if self.cancelled.load(Ordering::SeqCst) {
                return Err(MergeSourceError::Cancelled);
            }
            self.inner.checkpoint()
        }
        fn commit(&self, id: GitOid) -> Result<CommitInput, MergeSourceError> {
            self.inner.commit(id)
        }
        fn tree(&self, id: GitOid) -> Result<Vec<MergeEntry>, MergeSourceError> {
            self.inner.tree(id)
        }
        fn blob(&self, id: GitOid) -> Result<Vec<u8>, MergeSourceError> {
            self.inner.blob(id)
        }
    }

    let started = Instant::now();
    let cancel_source = CancelSource {
        inner: &source,
        cancelled: &cancelled,
    };
    let cancel_err = with_shared_memory_budget(&wait_budget, || {
        prepare_v2(
            &cancel_source,
            format,
            target,
            incoming,
            PreparationLimits::default(),
        )
        .unwrap_err()
    });
    let elapsed = started.elapsed();
    cancel_thread.join().unwrap();
    assert!(
        cancel_err.is_cancelled(),
        "expected cancellation, got {cancel_err:?}"
    );
    assert!(
        elapsed < Duration::from_secs(1),
        "cancellation took {elapsed:?}, expected < 1s"
    );
    drop(held);
    assert_eq!(wait_budget.active_bytes(), 0);
    assert_eq!(V2_MAX_TEXT_BYTES, 16 * 1024 * 1024);
}
