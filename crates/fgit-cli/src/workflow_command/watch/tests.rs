use super::*;
mod rebase;
fn args() -> Vec<String> {
    [
        "watch",
        "/not-opened",
        &"11".repeat(16),
        &"22".repeat(16),
        "refs/heads/main",
        "--trusted-local",
        "--workflow",
        "ci",
        "--input",
        "ci",
        "--run-parent",
        "/private",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

fn merge_args() -> Vec<String> {
    [
        args(),
        [
            "--pull-request",
            "7",
            "--expected-incarnation",
            &"44".repeat(16),
            "--merge-candidate-ref",
            "refs/heads/ci/pr-7",
            "--merge-principal",
            &"33".repeat(16),
            "--merge-author",
            "CI <ci@example.test>",
            "--merge-committer",
            "CI <ci@example.test>",
            "--merge-timestamp",
            "1700000000",
            "--merge-message",
            "Test the combined tree\n",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect(),
    ]
    .concat()
}

fn queue_args() -> Vec<String> {
    let mut input = merge_args();
    let index = input
        .iter()
        .position(|value| value == "--pull-request")
        .unwrap();
    input[index] = "--merge-queue".into();
    input
}

#[test]
#[cfg(target_os = "linux")]
fn finite_and_continuous_watch_profiles_preserve_inner_budgets_and_outer_deadlines() {
    let mut tag = args();
    tag[4] = "refs/tags/v1".into();
    let mut pull = args();
    pull.extend(["--pull-request".into(), "7".into()]);
    let mut ordered = args();
    ordered.push("--ordered-branch-updates".into());
    for base in [args(), tag, pull, ordered, merge_args(), queue_args()] {
        for continuous in [false, true] {
            let mut input = base.clone();
            if continuous {
                input.extend([
                    "--continuous".into(),
                    "--stop-file".into(),
                    "/private/workflow.stop".into(),
                    "--attempt-timeout-secs".into(),
                    "35".into(),
                ]);
            }
            input.extend([
                "--workflow-step-timeout-secs".into(),
                "900".into(),
                "--workflow-run-timeout-secs".into(),
                "1800".into(),
                "--workflow-stream-bytes".into(),
                "1048576".into(),
                "--workflow-total-output-bytes".into(),
                "8388608".into(),
            ]);
            let parsed = options(&input).unwrap();
            assert_eq!(parsed.execution.limits.step_timeout.as_secs(), 900);
            assert_eq!(parsed.execution.limits.run_timeout.as_secs(), 1800);
            assert_eq!(parsed.execution.limits.stream_bytes, 1024 * 1024);
            assert_eq!(parsed.execution.limits.total_output_bytes, 8 * 1024 * 1024);
            if continuous {
                assert_eq!(parsed.attempt_timeout, Duration::from_secs(35));
            }
            input.extend(["--workflow-stream-bytes".into(), "1048576".into()]);
            assert!(options(&input).is_err());
        }
    }
}

#[test]
fn queue_watch_selects_target_and_current_head_without_implicit_check_publication() {
    let mut input = queue_args();
    let parsed = options(&input).unwrap();
    assert_eq!(parsed.merge_queue, Some(7));
    assert!(parsed.pull_request.is_none());
    assert!(parsed.publisher.is_none());
    assert_eq!(parsed.execution.reference.as_bytes(), b"refs/heads/main");
    assert_eq!(
        parsed.merge_candidate.unwrap().style().unwrap(),
        fgit_forge::preparation::MergeCommitStyle::TwoParent
    );
    input.extend([
        "--publish-checks".into(),
        "--principal-id".into(),
        "55".repeat(16),
        "--merge-profile".into(),
        "exact-renames".into(),
        "--continuous".into(),
        "--stop-file".into(),
        "/private/queue.stop".into(),
        "--attempt-timeout-secs".into(),
        "120".into(),
    ]);
    let parsed = options(&input).unwrap();
    assert_eq!(parsed.merge_queue, Some(7));
    assert_ne!(
        parsed.publisher.unwrap(),
        parsed.merge_candidate.as_ref().unwrap().principal
    );
    assert_eq!(
        parsed.merge_candidate.unwrap().profile(),
        fgit_forge::preparation::MergeProfile::ExactRenamesV1
    );
    assert_eq!(parsed.attempt_timeout, Duration::from_secs(120));
}

#[test]
fn queue_watch_preserves_explicit_squash_for_execution_and_landing() {
    for (mut input, landing) in [(queue_args(), false), (landing_args(), true)] {
        input.extend(["--merge-method".into(), "squash".into()]);
        let parsed = options(&input).unwrap();
        assert_eq!(parsed.merge_queue, Some(7));
        assert!(parsed.pull_request.is_none());
        assert_eq!(parsed.landing_principal.is_some(), landing);
        assert_eq!(parsed.publisher.is_some(), landing);
        assert_eq!(
            parsed.merge_candidate.unwrap().style().unwrap(),
            fgit_forge::preparation::MergeCommitStyle::Squash,
        );
    }
}

#[test]
fn queue_watch_requires_exact_exclusive_selection_and_complete_identity() {
    for flag in [
        "--expected-incarnation",
        "--merge-candidate-ref",
        "--merge-principal",
        "--merge-author",
        "--merge-committer",
        "--merge-timestamp",
        "--merge-message",
    ] {
        let mut input = queue_args();
        let at = input.iter().position(|value| value == flag).unwrap();
        input.drain(at..at + 2);
        assert!(options(&input).is_err(), "{flag}");
    }
    assert!(options(&[args(), vec!["--merge-queue".into(), "7".into()]].concat()).is_err());
    for extra in [
        vec!["--pull-request", "7"],
        vec!["--merge-queue", "7"],
        vec!["--merge-method", "rebase"],
    ] {
        let mut input = queue_args();
        input.extend(extra.into_iter().map(str::to_owned));
        assert!(options(&input).is_err());
    }
    let mut input = queue_args();
    let at = input
        .iter()
        .position(|value| value == "--merge-candidate-ref")
        .unwrap();
    input[at + 1] = input[4].clone();
    assert!(options(&input).is_err());
    for invalid in [
        "0",
        "01",
        "-1",
        "+1",
        "1.0",
        "18446744073709551616",
        "",
        "7\n",
    ] {
        let mut input = queue_args();
        let at = input
            .iter()
            .position(|value| value == "--merge-queue")
            .unwrap();
        input[at + 1] = invalid.into();
        assert!(options(&input).is_err(), "{invalid:?}");
    }
    let mut input = queue_args();
    let at = input
        .iter()
        .position(|value| value == "--merge-queue")
        .unwrap();
    input[at + 1] = u64::MAX.to_string();
    assert_eq!(options(&input).unwrap().merge_queue, Some(u64::MAX));
}

#[test]
fn queue_watch_keeps_raw_target_bytes_and_flag_looking_values_exact() {
    let mut input = queue_args();
    input[4] = "726566732f68656164732fff".into();
    input.push("--ref-hex".into());
    let at = input
        .iter()
        .position(|value| value == "--merge-message")
        .unwrap();
    input[at + 1] = "--merge-queue".into();
    let parsed = options(&input).unwrap();
    assert_eq!(parsed.execution.reference.as_bytes(), b"refs/heads/\xff");
    assert_eq!(parsed.merge_queue, Some(7));
    assert_eq!(
        parsed.merge_candidate.unwrap().metadata().unwrap().message,
        b"--merge-queue"
    );
    let mut input = args();
    input[7] = "--merge-queue".into();
    input[9] = "--merge-queue".into();
    assert!(options(&input).unwrap().merge_queue.is_none());
}

#[test]
fn merge_watch_is_explicit_and_does_not_implicitly_publish_checks() {
    let options = options(&merge_args()).unwrap();
    assert_eq!(options.pull_request, Some(7));
    assert!(options.publisher.is_none());
    let merge = options.merge_candidate.unwrap();
    assert_eq!(merge.reference.as_bytes(), b"refs/heads/ci/pr-7");
    assert_eq!(
        merge.metadata().unwrap().message,
        b"Test the combined tree\n"
    );
    assert_eq!(
        merge.style().unwrap(),
        fgit_forge::preparation::MergeCommitStyle::TwoParent
    );

    let mut input = merge_args();
    input.extend([
        "--publish-checks".into(),
        "--principal-id".into(),
        "55".repeat(16),
        "--merge-method".into(),
        "squash".into(),
        "--merge-profile".into(),
        "exact-renames".into(),
    ]);
    let options = self::options(&input).unwrap();
    assert_eq!(
        options.publisher.unwrap(),
        fgit_types::PrincipalId::from_bytes([0x55; 16])
    );
    assert_eq!(
        options.merge_candidate.unwrap().style().unwrap(),
        fgit_forge::preparation::MergeCommitStyle::Squash
    );
    assert!(self::options(&args()).unwrap().merge_candidate.is_none());
}

#[test]
fn merge_watch_requires_complete_identity_pr_and_incarnation_without_io() {
    for flag in [
        "--pull-request",
        "--expected-incarnation",
        "--merge-candidate-ref",
        "--merge-principal",
        "--merge-author",
        "--merge-committer",
        "--merge-timestamp",
        "--merge-message",
    ] {
        let mut input = merge_args();
        let index = input.iter().position(|v| v == flag).unwrap();
        input.drain(index..index + 2);
        assert!(options(&input).is_err(), "{flag}");
    }
    let mut input = merge_args();
    input.extend(["--merge-principal".into(), "66".repeat(16)]);
    assert!(options(&input).is_err());
    let mut input = merge_args();
    let index = input
        .iter()
        .position(|v| v == "--merge-candidate-ref")
        .unwrap();
    input[index + 1] = input[4].clone();
    assert!(options(&input).is_err());
}

#[test]
fn merge_option_values_cannot_inject_another_option() {
    let mut input = merge_args();
    let index = input.iter().position(|v| v == "--merge-message").unwrap();
    input[index + 1] = "--merge-method".into();
    let options = options(&input).unwrap();
    let merge = options.merge_candidate.unwrap();
    assert_eq!(merge.metadata().unwrap().message, b"--merge-method");
    assert_eq!(
        merge.style().unwrap(),
        fgit_forge::preparation::MergeCommitStyle::TwoParent
    );
}
#[test]
fn defaults_and_finite_polling_options_parse_without_io() {
    let opts = options(&args()).unwrap();
    assert_eq!(opts.polls, 1);
    assert_eq!(opts.interval, Duration::from_secs(1));
    assert!(opts.stop_file.is_none());
    assert_eq!(opts.execution.workflow, b"ci");
    let mut input = args();
    input.extend([
        "--polls".into(),
        "10000".into(),
        "--interval-ms".into(),
        "10".into(),
    ]);
    let opts = options(&input).unwrap();
    assert_eq!(opts.polls, 10000);
    assert_eq!(opts.interval, Duration::from_millis(10));
}

#[test]
fn tag_watch_accepts_explicit_names_for_finite_and_continuous_execution() {
    for continuous in [false, true] {
        let mut input = args();
        input[4] = "refs/tags/releases/v1".into();
        if continuous {
            input.extend([
                "--continuous".into(),
                "--stop-file".into(),
                "/private/tag.stop".into(),
            ]);
        }
        let parsed = options(&input).unwrap();
        assert_eq!(
            parsed.execution.reference.as_bytes(),
            b"refs/tags/releases/v1"
        );
        assert_eq!(parsed.stop_file.is_some(), continuous);
        assert!(parsed.publisher.is_none());
        assert!(parsed.pull_request.is_none());
        assert!(parsed.merge_queue.is_none());
        assert!(parsed.merge_candidate.is_none());
    }
    let mut input = args();
    input[4] = "726566732f746167732fff".into();
    input.push("--ref-hex".into());
    assert_eq!(
        options(&input).unwrap().execution.reference.as_bytes(),
        b"refs/tags/\xff"
    );
}

#[test]
fn tag_watch_refuses_check_publication_and_pr_or_queue_modes_before_io() {
    let mut publication = args();
    publication.extend([
        "--publish-checks".into(),
        "--principal-id".into(),
        "77".repeat(16),
        "--expected-incarnation".into(),
        "88".repeat(16),
    ]);
    let mut pull_request = args();
    pull_request.extend(["--pull-request".into(), "7".into()]);
    for mut input in [publication, pull_request, merge_args(), queue_args()] {
        assert!(options(&input).is_ok(), "branch selection: {input:?}");
        input[4] = "refs/tags/v1".into();
        let error = options(&input).err().unwrap();
        assert!(error.contains("tag watches support ordinary execution only"));
        assert_eq!(run(&input).unwrap_err(), error);
    }
}

#[test]
fn continuous_lifetime_requires_explicit_control_and_preserves_finite_attempts() {
    let input = [
        args(),
        vec![
            "--continuous".into(),
            "--stop-file".into(),
            "watch.stop".into(),
        ],
    ]
    .concat();
    let opts = options(&input).unwrap();
    assert_eq!(opts.stop_file, Some(PathBuf::from("watch.stop")));
    assert!(!opts.drain_current_step);
    let mut draining = input.clone();
    draining.push("--drain-current-step".into());
    assert!(options(&draining).unwrap().drain_current_step);
    draining.push("--drain-current-step".into());
    assert!(options(&draining).unwrap_err().contains("duplicate"));
    assert_eq!(opts.attempt_timeout, Duration::from_secs(300));
    let mut configured = input.clone();
    configured.extend(["--attempt-timeout-secs".into(), "3600".into()]);
    assert_eq!(
        options(&configured).unwrap().attempt_timeout,
        Duration::from_secs(3600)
    );
    for flags in [
        vec!["--continuous"],
        vec!["--drain-current-step"],
        vec!["--stop-file", "watch.stop"],
        vec!["--continuous", "--stop-file", ""],
        vec!["--attempt-timeout-secs", "2"],
    ] {
        let mut bad = args();
        bad.extend(flags.into_iter().map(str::to_owned));
        assert!(options(&bad).is_err(), "{bad:?}");
    }
    for flags in [
        vec!["--polls", "1"],
        vec!["--continuous"],
        vec!["--stop-file", "another.stop"],
        vec!["--attempt-timeout-secs", "0"],
        vec!["--attempt-timeout-secs", "3601"],
        vec!["--attempt-timeout-secs", "01"],
        vec!["--attempt-timeout-secs", "1.5"],
        vec!["--attempt-timeout-secs", "2", "--attempt-timeout-secs", "3"],
    ] {
        let mut bad = input.clone();
        bad.extend(flags.into_iter().map(str::to_owned));
        assert!(options(&bad).is_err(), "{bad:?}");
    }
}

#[test]
fn idle_operator_stop_is_success_but_never_hides_failed_or_unresolved_work() {
    let mut summary = Summary {
        run: RunFlags {
            continuous: true,
            operator_stopped: true,
            ..RunFlags::default()
        },
        outcome: OutcomeFlags {
            stopped: true,
            ..OutcomeFlags::default()
        },
        ..Default::default()
    };
    let mut output = Vec::new();
    assert_eq!(finish(&mut output, &summary, None, None).unwrap(), 0);
    let text = String::from_utf8(output).unwrap();
    assert!(text.contains("\"continuous\":true"));
    assert!(text.contains("\"operator_stopped\":true"));
    summary.outcome.reconcile = true;
    assert_eq!(finish(&mut Vec::new(), &summary, None, None).unwrap(), 1);
    summary.outcome.reconcile = false;
    summary.outcome.non_green = true;
    assert_eq!(finish(&mut Vec::new(), &summary, None, None).unwrap(), 1);
    summary.outcome.non_green = false;
    summary.run.lifetime_expired = true;
    assert_eq!(finish(&mut Vec::new(), &summary, None, None).unwrap(), 1);
    assert_eq!(
        finish(&mut Vec::new(), &summary, Some("stop control lost"), None).unwrap(),
        2
    );
}
#[test]
fn user_supplied_event_and_execution_identity_cannot_override_history() {
    for (flag, value) in [
        ("--run-id", "33".repeat(16)),
        ("--expected-head", format!("alg:2:{}", "aa".repeat(32))),
        ("--expected-commit", "aa".repeat(20)),
        ("--event", "push".into()),
        ("--bundle", "/tmp/bundle".into()),
    ] {
        let mut input = args();
        input.extend([flag.into(), value]);
        assert!(options(&input).is_err(), "{flag}");
    }
    assert!(options(&args()).is_ok());
}
#[test]
fn trust_namespace_count_and_interval_bounds_are_mandatory() {
    let mut input = args();
    input.retain(|a| a != "--trusted-local");
    assert!(options(&input).is_err());
    for reference in [
        "refs/notes/review",
        "refs/remotes/origin/main",
        "refs/heads-other/main",
        "refs/tags-other/v1",
    ] {
        let mut input = args();
        input[4] = reference.into();
        assert!(options(&input).is_err(), "{reference}");
    }
    for (flag, values) in [
        ("--polls", vec!["0", "10001", "01", "-1", "4294967296"]),
        ("--interval-ms", vec!["0", "9", "60001", "NaN", "1.0"]),
    ] {
        for value in values {
            let mut input = args();
            input.extend([flag.into(), value.into()]);
            assert!(options(&input).is_err(), "{flag} {value}");
        }
    }
    let mut duplicate = args();
    duplicate.extend(["--polls".into(), "2".into(), "--polls".into(), "3".into()]);
    assert!(options(&duplicate).is_err());
}
#[test]
fn flag_looking_values_and_byte_names_are_not_reinterpreted() {
    let mut input = args();
    input[7] = "--polls".into();
    input[9] = "--polls".into();
    let opts = options(&input).unwrap();
    assert_eq!(opts.polls, 1);
    assert_eq!(opts.execution.workflow, b"--polls");
    let mut input = args();
    input[4] = "726566732f68656164732fff".into();
    input.push("--ref-hex".into());
    input[6] = "--workflow-hex".into();
    input[7] = "ff".into();
    input[8] = "--input-hex".into();
    input[9] = "ff".into();
    let opts = options(&input).unwrap();
    assert_eq!(opts.execution.reference.as_bytes(), b"refs/heads/\xff");
    assert_eq!(opts.execution.workflow, b"\xff");
}
#[test]
fn idle_wait_obeys_stop_without_waiting_for_interval() {
    let start = Instant::now();
    assert!(!wait_interval(Duration::from_secs(60), &|| false));
    assert!(start.elapsed() < Duration::from_secs(1));
    let count = std::cell::Cell::new(0);
    assert!(!wait_interval(Duration::from_secs(60), &|| {
        count.set(count.get() + 1);
        count.get() < 3
    }));
    assert!(start.elapsed() < Duration::from_secs(1));
    assert!(wait_interval(Duration::from_millis(1), &|| true));
}
#[test]
fn summary_preserves_nonpass_and_both_cleanup_and_operation_errors() {
    for (summary, operation, cleanup, expected) in [
        (Summary::default(), None, None, 0),
        (
            Summary {
                outcome: OutcomeFlags {
                    non_green: true,
                    ..OutcomeFlags::default()
                },
                ..Default::default()
            },
            None,
            None,
            1,
        ),
        (
            Summary {
                outcome: OutcomeFlags {
                    stopped: true,
                    ..OutcomeFlags::default()
                },
                ..Default::default()
            },
            None,
            None,
            1,
        ),
        (
            Summary {
                outcome: OutcomeFlags {
                    reconcile: true,
                    ..OutcomeFlags::default()
                },
                ..Default::default()
            },
            None,
            None,
            1,
        ),
        (
            Summary::default(),
            Some("operation\nerror"),
            Some("close error"),
            2,
        ),
        (Summary::default(), None, Some("close error"), 2),
    ] {
        let mut out = Vec::new();
        assert_eq!(
            finish(&mut out, &summary, operation, cleanup).unwrap(),
            expected
        );
        let text = String::from_utf8(out).unwrap();
        assert!(text.ends_with('\n'));
        if operation.is_some() {
            assert!(text.contains("operation\\nerror") || text.contains("operation\\u000aerror"));
        }
        if cleanup.is_some() {
            assert!(text.contains("close error") && text.contains("\"node_closed\":false"));
        }
    }
}
#[test]
fn broken_receipt_output_never_reports_success() {
    struct Broken;
    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("closed"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    assert!(finish(&mut Broken, &Summary::default(), None, None).is_err());
}

#[test]
fn check_reporting_requires_explicit_opt_in_publisher_and_incarnation_together() {
    let original = args();
    assert!(options(&original).unwrap().publisher.is_none());
    let complete = [
        original,
        vec![
            "--publish-checks".into(),
            "--principal-id".into(),
            "77".repeat(16),
            "--expected-incarnation".into(),
            "88".repeat(16),
        ],
    ]
    .concat();
    let options_with_ordered = [complete.clone(), vec!["--ordered-branch-updates".into()]].concat();
    assert!(options(&complete).unwrap().publisher.is_some());
    let ordered = options(&options_with_ordered).unwrap();
    assert!(ordered.ordered_branch_updates);
    assert_eq!(ordered.publisher, options(&complete).unwrap().publisher);
    for flag in [
        "--publish-checks",
        "--principal-id",
        "--expected-incarnation",
    ] {
        let mut bad = complete.clone();
        let index = bad.iter().position(|s| s == flag).unwrap();
        let count = if flag == "--publish-checks" { 1 } else { 2 };
        bad.drain(index..index + count);
        assert!(options(&bad).is_err(), "{flag}");
        bad.push("--ordered-branch-updates".into());
        assert!(options(&bad).is_err(), "{flag} in ordered mode");
    }
    for extra in [
        vec!["--publish-checks".into()],
        vec!["--principal-id".into(), "77".repeat(16)],
    ] {
        assert!(options(&[complete.clone(), extra].concat()).is_err());
    }
}

#[test]
fn ordered_pull_request_watch_accepts_one_source_head_without_implicit_publication() {
    let mut arguments = args();
    arguments.extend([
        "--ordered-branch-updates".into(),
        "--pull-request".into(),
        "7".into(),
    ]);
    let selected = options(&arguments).unwrap();
    assert_eq!(selected.pull_request, Some(7));
    assert!(selected.ordered_branch_updates);
    assert!(selected.publisher.is_none());
    assert_eq!(
        selected.check_source_policy,
        WorkflowCheckSourcePolicy::CurrentTip
    );
    let mut tag = arguments.clone();
    tag[4] = "refs/tags/release".into();
    assert!(options(&tag).is_err());
    arguments.push("--ordered-branch-updates".into());
    assert!(options(&arguments).is_err());
}

#[test]
fn ancestor_checks_require_ordered_branch_publication_and_preserve_default_policy() {
    assert_eq!(
        options(&args()).unwrap().check_source_policy,
        WorkflowCheckSourcePolicy::CurrentTip
    );
    let mut complete = args();
    complete.extend([
        "--ordered-branch-updates".into(),
        "--publish-checks".into(),
        "--principal-id".into(),
        "77".repeat(16),
        "--expected-incarnation".into(),
        "88".repeat(16),
    ]);
    assert_eq!(
        options(&complete).unwrap().check_source_policy,
        WorkflowCheckSourcePolicy::CurrentTip
    );
    complete.push("--allow-ancestor-checks".into());
    let selected = options(&complete).unwrap();
    assert_eq!(
        selected.check_source_policy,
        WorkflowCheckSourcePolicy::ReachableBranchAncestor
    );
    assert!(selected.ordered_branch_updates && selected.publisher.is_some());
    let mut pull_request = complete.clone();
    pull_request.extend(["--pull-request".into(), "7".into()]);
    let selected = options(&pull_request).unwrap();
    assert_eq!(selected.pull_request, Some(7));
    assert_eq!(
        selected.check_source_policy,
        WorkflowCheckSourcePolicy::ReachableBranchAncestor
    );
    assert!(selected.ordered_branch_updates && selected.publisher.is_some());
    for (flag, count) in [
        ("--ordered-branch-updates", 1),
        ("--publish-checks", 1),
        ("--principal-id", 2),
        ("--expected-incarnation", 2),
    ] {
        let mut invalid = complete.clone();
        let at = invalid.iter().position(|value| value == flag).unwrap();
        invalid.drain(at..at + count);
        assert!(
            options(&invalid).is_err(),
            "accepted ancestor checks without {flag}"
        );
    }
    for suffix in [
        vec!["--allow-ancestor-checks".to_owned()],
        vec!["false".to_owned()],
        vec!["--merge-queue".to_owned(), "7".to_owned()],
    ] {
        assert!(options(&[complete.clone(), suffix].concat()).is_err());
    }
    let mut tag = complete.clone();
    tag[4] = "refs/tags/release".into();
    assert!(options(&tag).is_err());
    let mut candidate = merge_args();
    candidate.extend([
        "--ordered-branch-updates".into(),
        "--publish-checks".into(),
        "--principal-id".into(),
        "77".repeat(16),
        "--allow-ancestor-checks".into(),
    ]);
    assert!(options(&candidate).is_err());
    let mut raw = pull_request;
    raw[4] = "726566732f68656164732f746f7069632dff".into();
    raw.push("--ref-hex".into());
    let selected = options(&raw).unwrap();
    assert_eq!(
        selected.execution.reference.as_bytes(),
        b"refs/heads/topic-\xff"
    );
    assert_eq!(
        selected.check_source_policy,
        WorkflowCheckSourcePolicy::ReachableBranchAncestor
    );
}

#[test]
fn ancestor_check_summary_names_policy_without_implying_automatic_publication() {
    for (enabled, policy, expected) in [
        (false, WorkflowCheckSourcePolicy::CurrentTip, "null"),
        (
            true,
            WorkflowCheckSourcePolicy::CurrentTip,
            "\"current_tip\"",
        ),
        (
            true,
            WorkflowCheckSourcePolicy::ReachableBranchAncestor,
            "\"reachable_branch_ancestor\"",
        ),
    ] {
        let summary = Summary {
            enabled: EnabledFlags {
                publication: enabled,
                ..EnabledFlags::default()
            },
            check_source_policy: policy,
            ..Summary::default()
        };
        let mut output = Vec::new();
        assert_eq!(finish(&mut output, &summary, None, None).unwrap(), 0);
        let output = String::from_utf8(output).unwrap();
        assert!(output.contains(&format!("\"check_source_policy\":{expected}")));
        assert!(output.contains("\"committed_check_decisions\":0"));
    }
}

#[test]
fn publisher_is_not_parsed_from_an_option_value_or_workflow_name() {
    let mut input = args();
    input[7] = "ci/--publish-checks".into();
    assert!(options(&input).unwrap().publisher.is_none());
    let mut full = args();
    full.extend([
        "--publish-checks".into(),
        "--principal-id".into(),
        "ZZ".repeat(16),
        "--expected-incarnation".into(),
        "88".repeat(16),
    ]);
    assert!(options(&full).is_err());
}
#[test]
fn publication_decisions_and_incomplete_admission_survive_the_summary() {
    let mut output = Vec::new();
    let summary = Summary {
        enabled: EnabledFlags {
            publication: true,
            ..EnabledFlags::default()
        },
        checks_committed: 3,
        checks_refused: 1,
        outcome: OutcomeFlags {
            non_green: true,
            reconcile: true,
            ..OutcomeFlags::default()
        },
        ..Summary::default()
    };
    assert_eq!(
        finish(
            &mut output,
            &summary,
            Some("saved result requires reconciliation"),
            None
        )
        .unwrap(),
        2
    );
    let text = String::from_utf8(output).unwrap();
    for expected in [
        "\"committed_check_decisions\":3",
        "\"refused_check_decisions\":1",
        "\"requires_reconciliation\":true",
        "\"node_closed\":true",
    ] {
        assert!(text.contains(expected));
    }
}

#[test]
fn pull_request_selector_is_explicit_exact_and_bounded_before_io() {
    assert!(options(&args()).unwrap().pull_request.is_none());
    for valid in ["1", "7", "18446744073709551615"] {
        let input = [args(), vec!["--pull-request".into(), valid.into()]].concat();
        assert_eq!(
            options(&input).unwrap().pull_request,
            Some(valid.parse().unwrap())
        );
    }
    for invalid in [
        "0",
        "01",
        "-1",
        "+1",
        "1.0",
        "18446744073709551616",
        "",
        "7\n",
    ] {
        assert!(
            options(&[args(), vec!["--pull-request".into(), invalid.into()]].concat()).is_err()
        );
    }
    assert!(options(&[args(), vec!["--pull-request".into()]].concat()).is_err());
    assert!(
        options(
            &[
                args(),
                vec![
                    "--pull-request".into(),
                    "7".into(),
                    "--pull-request".into(),
                    "7".into()
                ]
            ]
            .concat()
        )
        .is_err()
    );
}
#[test]
fn pull_request_flag_looking_paths_remain_values_not_trigger_authority() {
    let mut input = args();
    input[7] = "--pull-request".into();
    input[9] = "--pull-request".into();
    let parsed = options(&input).unwrap();
    assert!(parsed.pull_request.is_none());
    assert_eq!(parsed.execution.workflow, b"--pull-request");
    let mut input = args();
    input.extend([
        "--pull-request".into(),
        "7".into(),
        "--event".into(),
        "pull_request".into(),
    ]);
    assert!(options(&input).is_err());
}
#[test]
fn pull_request_reporting_preserves_the_original_explicit_publisher_contract() {
    let mut input = args();
    input.extend([
        "--pull-request".into(),
        "7".into(),
        "--publish-checks".into(),
        "--principal-id".into(),
        "77".repeat(16),
        "--expected-incarnation".into(),
        "88".repeat(16),
    ]);
    let parsed = options(&input).unwrap();
    assert_eq!(parsed.pull_request, Some(7));
    assert!(parsed.publisher.is_some());
    let index = input
        .iter()
        .position(|s| s == "--expected-incarnation")
        .unwrap();
    input.drain(index..index + 2);
    assert!(options(&input).is_err());
}

#[test]
#[cfg(target_os = "linux")]
fn watch_log_only_capture_preserves_poll_options_and_derived_execution_identity() {
    let mut input = args();
    input.extend([
        "--artifact-logs".into(),
        "--polls".into(),
        "3".into(),
        "--artifact-root".into(),
        "/not-opened-watch-logs".into(),
    ]);
    let parsed = options(&input).unwrap();
    assert_eq!(parsed.polls, 3);
    assert!(parsed.execution.head.is_none());
    assert!(parsed.execution.commit.is_none());
    let config = parsed.execution.artifacts.unwrap().node_config().unwrap();
    assert!(config.capture_logs());
    assert!(config.selections().is_empty());
    input.push("--artifact-logs".into());
    assert!(options(&input).is_err());
}

fn landing_args() -> Vec<String> {
    let mut input = queue_args();
    input.extend([
        "--publish-checks".into(),
        "--principal-id".into(),
        "55".repeat(16),
        "--land-queue-head".into(),
        "--landing-principal".into(),
        "66".repeat(16),
    ]);
    input
}

#[test]
fn queue_landing_requires_its_own_explicit_grant_and_keeps_three_identities() {
    assert!(options(&args()).unwrap().landing_principal.is_none());
    assert!(options(&merge_args()).unwrap().landing_principal.is_none());
    assert!(options(&queue_args()).unwrap().landing_principal.is_none());
    let mut check_only = queue_args();
    check_only.extend([
        "--publish-checks".into(),
        "--principal-id".into(),
        "55".repeat(16),
    ]);
    assert!(options(&check_only).unwrap().landing_principal.is_none());

    let parsed = options(&landing_args()).unwrap();
    assert_eq!(parsed.merge_queue, Some(7));
    assert!(parsed.pull_request.is_none());
    assert_eq!(
        parsed.landing_principal,
        Some(fgit_types::PrincipalId::from_bytes([0x66; 16]))
    );
    assert_eq!(
        parsed.publisher,
        Some(fgit_types::PrincipalId::from_bytes([0x55; 16]))
    );
    assert_eq!(
        parsed.merge_candidate.unwrap().principal,
        fgit_types::PrincipalId::from_bytes([0x33; 16])
    );

    let mut continuous = landing_args();
    continuous.extend([
        "--continuous".into(),
        "--stop-file".into(),
        "/private/queue.stop".into(),
        "--attempt-timeout-secs".into(),
        "120".into(),
    ]);
    let parsed = options(&continuous).unwrap();
    assert_eq!(parsed.attempt_timeout, Duration::from_secs(120));
    assert!(parsed.landing_principal.is_some());
}

#[test]
fn queue_landing_refuses_incomplete_authority_before_opening_storage() {
    for (flag, width) in [
        ("--land-queue-head", 1),
        ("--landing-principal", 2),
        ("--publish-checks", 1),
        ("--principal-id", 2),
        ("--expected-incarnation", 2),
        ("--merge-queue", 2),
        ("--merge-candidate-ref", 2),
        ("--merge-principal", 2),
        ("--merge-author", 2),
        ("--merge-committer", 2),
        ("--merge-timestamp", 2),
        ("--merge-message", 2),
    ] {
        let mut input = landing_args();
        let at = input.iter().position(|value| value == flag).unwrap();
        input.drain(at..at + width);
        let expected = options(&input).expect_err(flag);
        // The public entrypoint must return the same parser refusal; opening
        // /not-opened would instead fail with an infrastructure error.
        assert_eq!(run(&input).unwrap_err(), expected, "{flag}");
    }
    for extra in [
        vec!["--land-queue-head"],
        vec!["--landing-principal", "66666666666666666666666666666666"],
        vec!["--landing-principal"],
        vec!["--pull-request", "7"],
        vec!["--merge-method", "rebase"],
    ] {
        let mut input = landing_args();
        input.extend(extra.into_iter().map(str::to_owned));
        assert!(options(&input).is_err(), "{input:?}");
    }
    for invalid in ["", "66", "not-a-principal", "--publish-checks"] {
        let mut input = landing_args();
        let at = input
            .iter()
            .position(|value| value == "--landing-principal")
            .unwrap();
        input[at + 1] = invalid.into();
        assert!(options(&input).is_err(), "{invalid:?}");
    }
    let mut pr = landing_args();
    let at = pr
        .iter()
        .position(|value| value == "--merge-queue")
        .unwrap();
    pr[at] = "--pull-request".into();
    assert!(options(&pr).is_err());
    let mut tag = landing_args();
    tag[4] = "refs/tags/v1".into();
    assert!(options(&tag).is_err());
}

#[test]
fn landing_flags_inside_workflow_values_never_grant_target_authority() {
    for literal in ["--land-queue-head", "--landing-principal"] {
        let mut input = queue_args();
        let at = input
            .iter()
            .position(|value| value == "--merge-message")
            .unwrap();
        input[at + 1] = literal.into();
        let parsed = options(&input).unwrap();
        assert!(parsed.landing_principal.is_none());
        assert_eq!(
            parsed.merge_candidate.unwrap().metadata().unwrap().message,
            literal.as_bytes()
        );
    }
    let mut input = landing_args();
    input[4] = "726566732f68656164732fff".into();
    input.push("--ref-hex".into());
    let parsed = options(&input).unwrap();
    assert_eq!(parsed.execution.reference.as_bytes(), b"refs/heads/\xff");
    assert!(parsed.landing_principal.is_some());
}

#[test]
fn waiting_or_stale_landing_observations_are_distinct_from_unresolved_publication() {
    let mut summary = Summary {
        enabled: EnabledFlags {
            publication: true,
            queue_landing: true,
            ..EnabledFlags::default()
        },
        landings_committed: 1,
        landings_previously_decided: 2,
        landings_waiting: 3,
        landings_stale: 4,
        ..Default::default()
    };
    let mut output = Vec::new();
    assert_eq!(finish(&mut output, &summary, None, None).unwrap(), 0);
    let text = String::from_utf8(output).unwrap();
    assert!(text.contains("\"queue_landing_enabled\":true"));
    assert!(text.contains("\"landings_committed\":1"));
    assert!(text.contains("\"landings_previously_decided\":2"));
    assert!(text.contains("\"landings_waiting\":3"));
    assert!(text.contains("\"landings_stale\":4"));
    assert!(text.contains("\"requires_reconciliation\":false"));
    summary.outcome.reconcile = true;
    assert_eq!(finish(&mut Vec::new(), &summary, None, None).unwrap(), 1);
    assert_eq!(
        finish(
            &mut Vec::new(),
            &summary,
            Some("landing outcome unknown"),
            None
        )
        .unwrap(),
        2
    );
}

mod refresh;
