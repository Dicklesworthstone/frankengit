//! Operator execution budgets reach the native service without enabling any
//! additional HTTP capability or extending the independently bounded attempt.
use super::*;
use fgit_runner::workflow::WorkflowLimits;

#[test]
fn service_execution_limits_preserve_defaults_and_tighter_attempt_deadlines() {
    let baseline = parse_server(&server_arguments()).unwrap();
    let config = baseline.workflow_service.unwrap();
    assert_eq!(config.limits(), WorkflowLimits::default());
    assert_eq!(config.attempt_timeout(), Duration::from_secs(300));

    let mut arguments = server_arguments();
    arguments.extend(
        [
            "--workflow-step-timeout-secs",
            "120",
            "--workflow-run-timeout-secs",
            "1800",
            "--workflow-stream-bytes",
            "524288",
            "--workflow-total-output-bytes",
            "8388608",
            "--workflow-attempt-timeout-secs",
            "75",
        ]
        .into_iter()
        .map(str::to_owned),
    );
    let options = parse_server(&arguments).unwrap();
    assert!(!options.services.receive());
    assert!(!options.services.issues());
    assert!(!options.services.outcomes());
    assert!(!options.services.pulls());
    assert!(!options.services.source());
    assert!(!options.services.protection());
    assert!(!options.services.queues());
    assert!(!options.services.queue_landings());
    assert!(options.index_maintenance.is_none());
    assert!(options.config.http_lfs_root().is_none());
    assert!(options.config.workflow_artifact_root().is_none());
    let config = options.workflow_service.unwrap();
    assert_eq!(
        config.limits(),
        WorkflowLimits {
            step_timeout: Duration::from_secs(120),
            run_timeout: Duration::from_mins(30),
            stream_bytes: 524288,
            total_output_bytes: 8388608,
        }
    );
    assert_eq!(config.attempt_timeout(), Duration::from_secs(75));
    assert!(config.publisher().is_none());
    assert!(config.landing_principal().is_none());
    assert!(config.queue_refresh_principal().is_none());
    assert!(!config.allows_ancestor_checks());
    assert_eq!(config.reference().as_bytes(), b"refs/heads/main");
    assert_eq!(config.inputs(), &[b"ci".to_vec()]);
}

#[test]
fn each_execution_limit_requires_explicit_workflow_service_configuration() {
    for (name, value) in [
        ("--workflow-step-timeout-secs", "60"),
        ("--workflow-run-timeout-secs", "600"),
        ("--workflow-stream-bytes", "262144"),
        ("--workflow-total-output-bytes", "16777216"),
    ] {
        let mut selected = flags();
        selected.retain(|key, _| !key.starts_with("--workflow-"));
        selected.insert(name, value);
        let error = parse(&selected, Vec::new()).unwrap_err();
        assert!(
            error.contains("requires --workflow-trusted-local"),
            "{name}: {error}"
        );

        selected.insert("--workflow-trusted-local", "");
        assert!(parse(&selected, Vec::new()).is_err(), "{name}");
    }
}

#[test]
fn server_execution_limit_duplicates_and_missing_values_refuse_before_startup() {
    for (name, value) in [
        ("--workflow-step-timeout-secs", "60"),
        ("--workflow-run-timeout-secs", "600"),
        ("--workflow-stream-bytes", "262144"),
        ("--workflow-total-output-bytes", "16777216"),
    ] {
        let mut duplicate = server_arguments();
        duplicate.extend([name.into(), value.into(), name.into(), value.into()]);
        assert!(
            parse_server(&duplicate)
                .err()
                .unwrap()
                .contains("duplicate serve-http option")
        );
        let mut missing = server_arguments();
        missing.push(name.into());
        assert!(
            parse_server(&missing)
                .err()
                .unwrap()
                .contains("missing value")
        );
        missing.push("--workflow-publish-checks".into());
        assert!(
            parse_server(&missing)
                .err()
                .unwrap()
                .contains("missing value")
        );
    }
}

#[test]
fn server_execution_limits_reject_noncanonical_and_unbounded_values() {
    for name in crate::workflow_limits::FLAGS {
        for value in [
            "0",
            "+1",
            "01",
            " 1",
            "1 ",
            "1.0",
            "١",
            "18446744073709551616",
        ] {
            let mut arguments = server_arguments();
            arguments.extend([name.into(), value.into()]);
            assert!(parse_server(&arguments).is_err(), "{name}={value:?}");
        }
    }
    for (name, value) in [
        ("--workflow-step-timeout-secs", "3601"),
        ("--workflow-run-timeout-secs", "3601"),
        ("--workflow-stream-bytes", "2097153"),
        ("--workflow-total-output-bytes", "16777217"),
        ("--workflow-total-output-bytes", "1"),
    ] {
        let mut arguments = server_arguments();
        arguments.extend([name.into(), value.into()]);
        assert!(parse_server(&arguments).is_err(), "{name}={value}");
    }
    let mut inconsistent = server_arguments();
    inconsistent.extend([
        "--workflow-step-timeout-secs".into(),
        "61".into(),
        "--workflow-run-timeout-secs".into(),
        "60".into(),
    ]);
    assert!(parse_server(&inconsistent).is_err());
}

#[test]
fn execution_limit_switches_inside_merge_message_do_not_select_budgets() {
    for literal in crate::workflow_limits::FLAGS {
        let mut arguments = merge_arguments();
        let index = arguments
            .iter()
            .position(|argument| argument == "--workflow-merge-message")
            .unwrap();
        arguments[index + 1] = literal.into();
        let config = parse_server(&arguments).unwrap().workflow_service.unwrap();
        assert_eq!(config.limits(), WorkflowLimits::default());
        assert_eq!(
            config
                .merge_candidate()
                .unwrap()
                .metadata()
                .unwrap()
                .message,
            literal.as_bytes()
        );
    }
}
