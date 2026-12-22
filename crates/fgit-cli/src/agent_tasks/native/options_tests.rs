use super::*;

#[test]
fn workspace_reconciliation_requires_independent_prefix_and_live_receipt_pins() {
    let mut args = recovery("reconcile-patch");
    add(
        &mut args,
        &[
            "--expected-input",
            &"77".repeat(32),
            "--expected-effect-entries",
            "3",
            "--expected-effect-bytes",
            "2048",
            "--expected-effect-digest",
            &"88".repeat(32),
            "--expected-effect-receipt",
            &"99".repeat(32),
        ],
    );
    let parsed = parse(&args).unwrap();
    assert_eq!(parsed.action.name(), "reconcile-patch");
    let Action::ReconcilePatch {
        input,
        tail,
        receipt,
        ..
    } = parsed.action
    else {
        panic!("workspace reconciliation");
    };
    assert_eq!(input, [0x77; 32]);
    assert_eq!(tail.entries, 3);
    assert_eq!(tail.digest, [0x88; 32]);
    assert_eq!(receipt, [0x99; 32]);
    for required in [
        "--trusted-local",
        "--request-file",
        "--expected-request",
        "--expected-run",
        "--expected-input",
        "--expected-effect-entries",
        "--expected-effect-bytes",
        "--expected-effect-digest",
        "--expected-effect-receipt",
    ] {
        assert!(parse(&without(&args, required)).is_err(), "{required}");
    }
    for invalid in ["00".repeat(32), "99".repeat(31), "FF".repeat(32)] {
        assert!(parse(&replace(&args, "--expected-effect-receipt", &invalid)).is_err());
    }
    for (flag, value) in [
        ("--patch-file", "/private/replacement.patch"),
        ("--patch-spec", "/private/new-input.json"),
        ("--effect-journal", "/private/other-history"),
        ("--budget-bytes", "999999999"),
        ("--lease-secs", "999"),
        ("--allow-operations", "publish_ref_transaction"),
        ("--bundle-output", "/private/export.bundle"),
    ] {
        let mut enlarged = args.clone();
        add(&mut enlarged, &[flag, value]);
        assert!(parse(&enlarged).is_err(), "{flag}");
    }
}

#[test]
fn candidate_commands_require_original_pins_and_keep_grants_out_of_recovery() {
    let mut prepare = recovery("prepare-patch");
    add(
        &mut prepare,
        &[
            "--patch-spec",
            "/private/patch.json",
            "--patch-file",
            "/private/change.patch",
        ],
    );
    assert!(matches!(
        parse(&prepare).unwrap().action,
        Action::PreparePatch { .. }
    ));
    for required in [
        "--expected-request",
        "--expected-run",
        "--patch-spec",
        "--patch-file",
    ] {
        assert!(parse(&without(&prepare, required)).is_err());
    }
    let mut recover = recovery("recover-patch");
    add(
        &mut recover,
        &[
            "--expected-input",
            &"77".repeat(32),
            "--expected-effect-entries",
            "4",
            "--expected-effect-bytes",
            "2048",
            "--expected-effect-digest",
            &"88".repeat(32),
            "--bundle-output",
            "/private/recovered.bundle",
        ],
    );
    let Action::RecoverPatch { input, tail, .. } = parse(&recover).unwrap().action else {
        panic!("recovery")
    };
    assert_eq!(input, [0x77; 32]);
    assert_eq!(tail.digest, [0x88; 32]);
    for required in [
        "--expected-input",
        "--expected-effect-entries",
        "--expected-effect-bytes",
        "--expected-effect-digest",
        "--bundle-output",
    ] {
        assert!(parse(&without(&recover, required)).is_err());
    }
    add(&mut recover, &["--patch-spec", "/private/replacement.json"]);
    assert!(parse(&recover).is_err());
    add(&mut prepare, &["--budget-bytes", "999999999"]);
    assert!(parse(&prepare).is_err());
}

const TENANT: &str = "11111111111111111111111111111111";
const REPOSITORY: &str = "22222222222222222222222222222222";
const SPONSOR: &str = "33333333333333333333333333333333";
const INCARNATION: &str = "44444444444444444444444444444444";

fn base(operation: &str) -> Vec<String> {
    [
        operation,
        "/private/node",
        TENANT,
        REPOSITORY,
        "/private/task",
        "--trusted-local",
        "--sponsor",
        SPONSOR,
        "--expected-incarnation",
        INCARNATION,
    ]
    .map(str::to_owned)
    .to_vec()
}
fn add(args: &mut Vec<String>, words: &[&str]) {
    args.extend(words.iter().map(|word| (*word).to_owned()));
}
fn prepare() -> Vec<String> {
    let mut args = base("prepare-claim");
    add(
        &mut args,
        &[
            "--expected-tail-entries",
            "0",
            "--expected-tail-bytes",
            "512",
            "--expected-tail-digest",
            &"11".repeat(32),
            "--expected-generation",
            &"22".repeat(32),
            "--allow-operations",
            "treefs_workspace,submit_evidence,consume_budget",
            "--budget-bytes",
            "4096",
            "--budget-cpu-micros",
            "65536",
            "--lease-secs",
            "60",
            "--approval-root",
            &"33".repeat(32),
            "--request-file",
            "/independent/original-request",
        ],
    );
    args
}
fn recovery(operation: &str) -> Vec<String> {
    let mut args = base(operation);
    add(
        &mut args,
        &[
            "--request-file",
            "/independent/original-request",
            "--expected-request",
            &"44".repeat(32),
            "--expected-run",
            &"55".repeat(32),
        ],
    );
    if matches!(operation, "release" | "recover-release") {
        add(&mut args, &["--disposition", "rework"]);
    }
    args
}
fn without(args: &[String], flag: &str) -> Vec<String> {
    let mut result = args.to_vec();
    let at = result.iter().position(|word| word == flag).unwrap();
    result.drain(at..at + if flag == "--trusted-local" { 1 } else { 2 });
    result
}
fn replace(args: &[String], flag: &str, value: &str) -> Vec<String> {
    let mut result = args.to_vec();
    let at = result.iter().position(|word| word == flag).unwrap();
    result[at + 1] = value.into();
    result
}

#[test]
fn explicit_prepare_preserves_exact_authority_pins_scope_budgets_and_destination() {
    let options = parse(&prepare()).unwrap();
    assert_eq!(options.tenant, TenantId::from_hex(TENANT).unwrap());
    assert_eq!(
        options.repository,
        RepositoryId::from_hex(REPOSITORY).unwrap()
    );
    assert_eq!(
        options.incarnation,
        RepositoryIncarnationId::from_hex(INCARNATION).unwrap()
    );
    assert_eq!(options.sponsor, PrincipalId::from_hex(SPONSOR).unwrap());
    assert_eq!(options.storage, PathBuf::from("/private/node"));
    assert_eq!(options.directory, PathBuf::from("/private/task"));
    assert_eq!(options.format, GitHashAlgorithm::Sha1);
    assert_eq!(options.maximum, 262144);
    let Action::PrepareClaim {
        expected,
        generation,
        scope,
        budget,
        lifetime_secs,
        approval,
        request_file,
        receiver_run,
        context_spec,
    } = options.action
    else {
        panic!("prepare action")
    };
    assert!(receiver_run.is_none());
    assert!(context_spec.is_none());
    assert_eq!(
        expected,
        NativeTaskPosition {
            entries: 0,
            bytes: 512,
            digest: [0x11; 32]
        }
    );
    assert_eq!(generation, [0x22; 32]);
    assert_eq!(
        scope,
        Some(ClassSet::from_classes(&[
            OperationClass::TreeFsWorkspace,
            OperationClass::SubmitEvidence,
            OperationClass::ConsumeBudget
        ]))
    );
    assert_eq!(
        budget,
        Some(ResourceVector::single(Grade::Bytes, 4096).with(Grade::CpuMicros, 65536))
    );
    assert_eq!(lifetime_secs, 60);
    assert_eq!(approval.bytes().as_bytes(), &[0x33; 32]);
    assert_eq!(request_file, PathBuf::from("/independent/original-request"));
}

#[test]
fn original_request_recovery_requires_both_independent_pins_and_cannot_regrant_scope() {
    for operation in ["claim", "release"] {
        let args = recovery(operation);
        let parsed = parse(&args).unwrap();
        let original = match parsed.action {
            Action::Claim(original) => original,
            Action::Release {
                original,
                disposition,
            } => {
                assert_eq!(disposition, TaskReleaseDisposition::RequireRework);
                original
            }
            _ => panic!("recovery action"),
        };
        assert_eq!(original.request_id, [0x44; 32]);
        assert_eq!(original.run, [0x55; 32]);
        for required in [
            "--request-file",
            "--expected-request",
            "--expected-run",
            "--trusted-local",
            "--sponsor",
            "--expected-incarnation",
        ] {
            assert!(
                parse(&without(&args, required)).is_err(),
                "{operation} missing {required}"
            );
        }
        for (flag, value) in [
            ("--allow-operations", "treefs_workspace"),
            ("--budget-bytes", "999"),
            ("--budget-cpu-micros", "999"),
            ("--lease-secs", "86400"),
            ("--approval-root", &"66".repeat(32)),
            ("--expected-generation", &"77".repeat(32)),
            ("--definition", "/substituted/task.json"),
        ] {
            let mut widened = args.clone();
            add(&mut widened, &[flag, value]);
            assert!(
                parse(&widened).is_err(),
                "{operation} accepts fresh grant {flag}"
            );
        }
        for flag in ["--expected-request", "--expected-run"] {
            for invalid in [
                "00".repeat(32),
                "AA".repeat(32),
                "1".repeat(63),
                "x".repeat(64),
            ] {
                assert!(parse(&replace(&args, flag, &invalid)).is_err());
            }
        }
    }
    assert!(parse(&without(&recovery("release"), "--disposition")).is_err());
    for invalid in ["done", "closed", "cancel-all", ""] {
        assert!(parse(&replace(&recovery("release"), "--disposition", invalid)).is_err());
    }
}

#[test]
fn tail_pins_are_optional_only_for_show_and_other_operations_cannot_borrow_flags() {
    assert!(matches!(
        parse(&base("show")).unwrap().action,
        Action::Show { expected: None }
    ));
    let fields = [
        "--expected-tail-entries",
        "--expected-tail-bytes",
        "--expected-tail-digest",
    ];
    let values = ["1".to_owned(), "1024".to_owned(), "88".repeat(32)];
    for mask in 1..8 {
        let mut args = base("show");
        for (index, field) in fields.iter().enumerate() {
            if mask & (1 << index) != 0 {
                add(&mut args, &[field, &values[index]]);
            }
        }
        assert_eq!(parse(&args).is_ok(), mask == 7, "partial tail mask {mask}");
    }
    for field in fields {
        assert!(parse(&without(&prepare(), field)).is_err());
    }
    let mut create = base("create");
    add(
        &mut create,
        &["--definition", "/private/task-definition.json"],
    );
    assert!(matches!(
        parse(&create).unwrap().action,
        Action::Create { .. }
    ));
    for (mut args, flag, value) in [
        (create, "--expected-run", "11".repeat(32)),
        (
            base("show"),
            "--allow-operations",
            "treefs_workspace".into(),
        ),
        (prepare(), "--expected-request", "11".repeat(32)),
        (recovery("claim"), "--disposition", "open".into()),
    ] {
        add(&mut args, &[flag, &value]);
        assert!(parse(&args).is_err());
    }
    for operation in ["run", "execute", "flush", "renew", "close"] {
        assert!(parse(&base(operation)).is_err());
    }
}

#[test]
fn duplicate_flags_malformed_limits_and_host_paths_refuse_before_any_io() {
    let good = prepare();
    for (flag, value) in [
        ("--sponsor", SPONSOR),
        ("--lease-secs", "60"),
        ("--expected-incarnation", INCARNATION),
        ("--request-file", "/another/request"),
    ] {
        let mut args = good.clone();
        add(&mut args, &[flag, value]);
        assert!(parse(&args).is_err(), "duplicate {flag}");
    }
    let mut duplicate_trust = good.clone();
    duplicate_trust.push("--trusted-local".into());
    assert!(parse(&duplicate_trust).is_err());
    for flag in ["--budget-bytes", "--budget-cpu-micros", "--lease-secs"] {
        for value in ["0", "-1", "+1", "01", "1.0", "18446744073709551616"] {
            assert!(
                parse(&replace(&good, flag, value)).is_err(),
                "{flag}={value}"
            );
        }
    }
    for (flag, too_large) in [
        ("--budget-bytes", "1073741825"),
        ("--budget-cpu-micros", "3600000001"),
        ("--lease-secs", "86401"),
        ("--expected-tail-entries", "1025"),
        ("--expected-tail-bytes", "8388609"),
    ] {
        assert!(parse(&replace(&good, flag, too_large)).is_err());
    }
    for value in [
        "",
        "treefs_workspace,",
        "treefs_workspace,treefs_workspace",
        "unknown",
    ] {
        assert!(parse(&replace(&good, "--allow-operations", value)).is_err());
    }
    for path in [
        "relative",
        "/private/./request",
        "/private/../request",
        "/private/line\nrequest",
    ] {
        assert!(parse(&replace(&good, "--request-file", path)).is_err());
        for at in [1, 4] {
            let mut args = good.clone();
            args[at] = path.into();
            assert!(parse(&args).is_err());
        }
    }
    let mut nul = good.clone();
    nul[1].push('\0');
    assert!(parse(&nul).is_err());
    let mut huge = good.clone();
    huge[1] = format!("/{}", "a".repeat(4096));
    assert!(parse(&huge).is_err());
    for maximum in ["65535", "1048577"] {
        let mut args = good.clone();
        add(&mut args, &["--max-output-bytes", maximum]);
        assert!(parse(&args).is_err());
    }
}

fn check_arguments(operation: &str) -> Vec<String> {
    let mut args = recovery(operation);
    add(
        &mut args,
        &[
            "--expected-input",
            &"77".repeat(32),
            "--expected-effect-entries",
            "4",
            "--expected-effect-bytes",
            "2048",
            "--expected-effect-digest",
            &"88".repeat(32),
            "--check-spec",
            "/private/approved-check.json",
            "--expected-check-spec",
            &"99".repeat(32),
            "--check-approval-root",
            &"aa".repeat(32),
        ],
    );
    if operation == "recover-check" {
        add(&mut args, &["--expected-check-receipt", &"bb".repeat(32)]);
    }
    args
}

#[test]
fn candidate_checks_require_separate_approval_and_exact_original_candidate_pins() {
    for operation in ["check-patch", "recover-check"] {
        let args = check_arguments(operation);
        let parsed = parse(&args).unwrap();
        assert_eq!(parsed.action.name(), operation);
        let check = match parsed.action {
            Action::CheckPatch(check) => check,
            Action::RecoverCheck { check, receipt } => {
                assert_eq!(receipt, [0xbb; 32]);
                check
            }
            _ => panic!("candidate check action"),
        };
        assert_eq!(check.original.request_id, [0x44; 32]);
        assert_eq!(check.original.run, [0x55; 32]);
        assert_eq!(check.input, [0x77; 32]);
        assert_eq!(
            check.tail,
            EffectJournalPosition {
                entries: 4,
                bytes: 2048,
                digest: [0x88; 32],
            }
        );
        assert_eq!(check.spec, PathBuf::from("/private/approved-check.json"));
        assert_eq!(check.expected_spec, [0x99; 32]);
        assert_eq!(check.approval, [0xaa; 32]);
        for required in [
            "--trusted-local",
            "--sponsor",
            "--expected-incarnation",
            "--request-file",
            "--expected-request",
            "--expected-run",
            "--expected-input",
            "--expected-effect-entries",
            "--expected-effect-bytes",
            "--expected-effect-digest",
            "--check-spec",
            "--expected-check-spec",
            "--check-approval-root",
        ] {
            assert!(
                parse(&without(&args, required)).is_err(),
                "{operation}: {required}"
            );
        }
        for (flag, value) in [
            ("--allow-operations", "execute_sandboxed_process"),
            ("--budget-bytes", "1073741824"),
            ("--budget-cpu-micros", "3600000000"),
            ("--lease-secs", "86400"),
            ("--approval-root", &"cc".repeat(32)),
            ("--bundle-output", "/private/substituted.bundle"),
            ("--patch-file", "/private/substituted.patch"),
        ] {
            let mut widened = args.clone();
            add(&mut widened, &[flag, value]);
            assert!(parse(&widened).is_err(), "{operation}: {flag}");
        }
    }
    assert!(
        parse(&without(
            &check_arguments("recover-check"),
            "--expected-check-receipt"
        ))
        .is_err()
    );
    let mut execution = check_arguments("check-patch");
    add(
        &mut execution,
        &["--expected-check-receipt", &"bb".repeat(32)],
    );
    assert!(parse(&execution).is_err());
}

#[test]
fn malformed_check_approval_pins_and_execution_selectors_refuse_before_io() {
    let args = check_arguments("recover-check");
    for field in [
        "--expected-input",
        "--expected-effect-digest",
        "--expected-check-spec",
        "--check-approval-root",
        "--expected-check-receipt",
    ] {
        for invalid in ["00".repeat(32), "AA".repeat(32), "1".repeat(63)] {
            assert!(parse(&replace(&args, field, &invalid)).is_err(), "{field}");
        }
        let mut duplicate = args.clone();
        add(&mut duplicate, &[field, &"cc".repeat(32)]);
        assert!(parse(&duplicate).is_err(), "duplicate {field}");
    }
    for field in ["--expected-effect-entries", "--expected-effect-bytes"] {
        for invalid in ["0", "01", "-1", "18446744073709551616"] {
            assert!(parse(&replace(&args, field, invalid)).is_err(), "{field}");
        }
    }
    for path in [
        "relative.json",
        "/private/../check.json",
        "/private/check\n.json",
    ] {
        assert!(parse(&replace(&args, "--check-spec", path)).is_err());
    }
    for operation in ["prepare-patch", "recover-patch", "claim", "release"] {
        let mut borrowed = recovery(operation);
        add(&mut borrowed, &["--check-spec", "/private/check.json"]);
        assert!(
            parse(&borrowed).is_err(),
            "{operation} must not accept a check grant"
        );
    }
}

#[test]
fn check_execution_uses_the_finite_command_limit_without_extending_other_task_commands() {
    use std::time::Duration;
    let check = parse(&check_arguments("check-patch")).unwrap();
    let recover = parse(&check_arguments("recover-check")).unwrap();
    let original = parse(&recovery("claim")).unwrap();
    for (seconds, expected) in [(1, 1), (30, 30), (600, 600), (7200, 3600)] {
        let limit = Duration::from_secs(seconds);
        assert_eq!(
            super::super::command_lifetime(&check.action, limit),
            Duration::from_secs(expected)
        );
        for action in [&recover.action, &original.action] {
            assert_eq!(
                super::super::command_lifetime(action, limit),
                Duration::from_secs(seconds.min(30))
            );
        }
    }
}

fn publication_arguments(operation: &str) -> Vec<String> {
    let mut args = if operation == "publish-patch" {
        let mut checked = check_arguments("recover-check");
        checked[0] = operation.to_owned();
        checked
    } else {
        base(operation)
    };
    add(
        &mut args,
        &[
            "--publication-spec",
            "/private/approved-publication.json",
            "--expected-publication-spec",
            &"cc".repeat(32),
            "--publication-approval-root",
            &"dd".repeat(32),
        ],
    );
    args
}

#[test]
fn publication_requires_independent_approval_and_passive_recovery_needs_no_execution_inputs() {
    let args = publication_arguments("publish-patch");
    let parsed = parse(&args).unwrap();
    assert_eq!(parsed.action.name(), "publish-patch");
    let Action::PublishPatch {
        check,
        receipt,
        publication,
    } = parsed.action
    else {
        panic!("checked publication")
    };
    assert_eq!(check.original.run, [0x55; 32]);
    assert_eq!(receipt, [0xbb; 32]);
    assert_eq!(publication.expected_spec, [0xcc; 32]);
    assert_eq!(publication.approval, [0xdd; 32]);
    assert_eq!(
        publication.spec,
        PathBuf::from("/private/approved-publication.json")
    );
    for required in [
        "--request-file",
        "--expected-request",
        "--expected-run",
        "--expected-input",
        "--expected-effect-entries",
        "--expected-effect-bytes",
        "--expected-effect-digest",
        "--check-spec",
        "--expected-check-spec",
        "--check-approval-root",
        "--expected-check-receipt",
        "--publication-spec",
        "--expected-publication-spec",
        "--publication-approval-root",
    ] {
        assert!(parse(&without(&args, required)).is_err(), "{required}");
    }
    let recovery = publication_arguments("recover-publication");
    let parsed = parse(&recovery).unwrap();
    assert_eq!(parsed.action.name(), "recover-publication");
    let Action::RecoverPublication(publication) = parsed.action else {
        panic!("passive publication recovery")
    };
    assert_eq!(publication.expected_spec, [0xcc; 32]);
    assert_eq!(publication.approval, [0xdd; 32]);
    // The task path is only a syntactic base selector for this read: parsing
    // cannot require the old task directory or execution artifacts to exist.
    let mut unavailable_task = recovery.clone();
    unavailable_task[4] = "/unavailable/task".to_owned();
    assert!(parse(&unavailable_task).is_ok());
    for required in [
        "--publication-spec",
        "--expected-publication-spec",
        "--publication-approval-root",
    ] {
        assert!(parse(&without(&recovery, required)).is_err(), "{required}");
    }
    for (flag, value) in [
        ("--request-file", "/unavailable/request.json"),
        ("--check-spec", "/unavailable/check.json"),
        ("--expected-check-receipt", &"bb".repeat(32)),
        ("--bundle-output", "/unavailable/bundle"),
    ] {
        let mut invalid = recovery.clone();
        add(&mut invalid, &[flag, value]);
        assert!(parse(&invalid).is_err(), "{flag}");
    }
}

#[test]
fn publication_flags_refuse_ambiguous_pins_retargeting_force_and_original_grant_changes() {
    for operation in ["publish-patch", "recover-publication"] {
        let args = publication_arguments(operation);
        for field in ["--expected-publication-spec", "--publication-approval-root"] {
            for invalid in ["00".repeat(32), "AA".repeat(32), "1".repeat(63)] {
                assert!(parse(&replace(&args, field, &invalid)).is_err(), "{field}");
            }
            let mut duplicate = args.clone();
            add(&mut duplicate, &[field, &"ee".repeat(32)]);
            assert!(parse(&duplicate).is_err(), "duplicate {field}");
        }
        for path in [
            "relative.json",
            "/private/../grant.json",
            "/private/grant\n.json",
        ] {
            assert!(parse(&replace(&args, "--publication-spec", path)).is_err());
        }
        for (flag, value) in [
            ("--force", "true"),
            ("--ref", "refs/heads/other"),
            ("--principal", SPONSOR),
            ("--idempotency-key", "replacement"),
            ("--budget-bytes", "1073741824"),
            ("--lease-secs", "86400"),
            ("--allow-operations", "publish_repository"),
        ] {
            let mut invalid = args.clone();
            add(&mut invalid, &[flag, value]);
            assert!(parse(&invalid).is_err(), "{operation}: {flag}");
        }
        assert_eq!(
            super::super::command_lifetime(
                &parse(&args).unwrap().action,
                std::time::Duration::from_secs(600)
            ),
            std::time::Duration::from_secs(30),
        );
    }
    for operation in ["check-patch", "recover-check"] {
        let mut args = check_arguments(operation);
        add(&mut args, &["--publication-spec", "/private/grant.json"]);
        assert!(parse(&args).is_err(), "{operation}");
    }
}

#[test]
fn passive_task_recovery_requires_original_pins_and_cannot_change_the_grant() {
    for operation in ["recover-claim", "recover-release"] {
        let args = recovery(operation);
        let options = parse(&args).unwrap();
        assert_eq!(options.action.name(), operation);
        match options.action {
            Action::RecoverClaim(original) => {
                assert_eq!(original.request_id, [0x44; 32]);
                assert_eq!(original.run, [0x55; 32]);
            }
            Action::RecoverRelease {
                original,
                disposition,
            } => {
                assert_eq!(original.request_id, [0x44; 32]);
                assert_eq!(original.run, [0x55; 32]);
                assert_eq!(disposition, TaskReleaseDisposition::RequireRework);
            }
            _ => panic!("recovery must never select a mutation"),
        }
        for required in ["--request-file", "--expected-request", "--expected-run"] {
            assert!(
                parse(&without(&args, required)).is_err(),
                "{operation}: {required}"
            );
        }
        for (flag, value) in [
            ("--allow-operations", "consume_budget"),
            ("--budget-bytes", "1000"),
            ("--lease-secs", "60"),
            ("--approval-root", &"66".repeat(32)),
        ] {
            let mut widened = args.clone();
            add(&mut widened, &[flag, value]);
            assert!(parse(&widened).is_err(), "{operation}: {flag}");
        }
    }
    let release = recovery("recover-release");
    assert!(parse(&without(&release, "--disposition")).is_err());
    assert!(parse(&replace(&release, "--disposition", "closed")).is_err());
    let mut claim = recovery("recover-claim");
    add(&mut claim, &["--disposition", "open"]);
    assert!(parse(&claim).is_err());
}

#[test]
fn situation_requires_original_pins_and_treats_omitted_inventory_as_unknown() {
    let args = recovery("situation");
    let Action::Situation {
        original,
        journal,
        target_ref,
        disclosure_mode,
    } = parse(&args).unwrap().action
    else {
        panic!("situation")
    };
    assert!(target_ref.is_none());
    assert!(disclosure_mode.is_none());
    assert_eq!(original.request_id, [0x44; 32]);
    assert_eq!(original.run, [0x55; 32]);
    assert!(journal.is_none());
    for required in [
        "--trusted-local",
        "--expected-incarnation",
        "--sponsor",
        "--request-file",
        "--expected-request",
        "--expected-run",
    ] {
        assert!(parse(&without(&args, required)).is_err(), "{required}");
    }
    for flag in [
        "--budget-bytes",
        "--allow-operations",
        "--approval-root",
        "--disposition",
    ] {
        let mut widened = args.clone();
        add(&mut widened, &[flag, "unused"]);
        assert!(parse(&widened).is_err(), "{flag}");
    }
}

#[test]
fn situation_effect_inventory_requires_all_independent_pins_and_accepts_anchored_empty() {
    let mut args = recovery("situation");
    add(
        &mut args,
        &[
            "--effect-journal",
            "/private/node/patch-00000000000000000000000000000001",
            "--expected-effect-entries",
            "0",
            "--expected-effect-bytes",
            "128",
            "--expected-effect-digest",
            &"77".repeat(32),
        ],
    );
    let Action::Situation {
        journal: Some(journal),
        ..
    } = parse(&args).unwrap().action
    else {
        panic!("anchored situation")
    };
    assert_eq!(journal.tail.entries, 0);
    assert_eq!(journal.tail.bytes, 128);
    assert_eq!(journal.tail.digest, [0x77; 32]);
    for required in [
        "--effect-journal",
        "--expected-effect-entries",
        "--expected-effect-bytes",
        "--expected-effect-digest",
    ] {
        assert!(parse(&without(&args, required)).is_err(), "{required}");
    }
    for (flag, value) in [
        ("--effect-journal", "relative".to_owned()),
        ("--expected-effect-entries", "01".to_owned()),
        (
            "--expected-effect-entries",
            (MAX_EFFECT_JOURNAL_ENTRIES + 1).to_string(),
        ),
        ("--expected-effect-bytes", "0".to_owned()),
        (
            "--expected-effect-bytes",
            (MAX_EFFECT_JOURNAL_BYTES + 1).to_string(),
        ),
        ("--expected-effect-digest", "00".repeat(32)),
    ] {
        assert!(
            parse(&replace(&args, flag, &value)).is_err(),
            "{flag}={value}"
        );
    }
    let mut duplicate = args.clone();
    add(&mut duplicate, &["--expected-effect-entries", "0"]);
    assert!(parse(&duplicate).is_err());

    // The older candidate recovery contract still requires a nonempty journal.
    let mut recover = recovery("recover-patch");
    add(
        &mut recover,
        &[
            "--expected-input",
            &"66".repeat(32),
            "--expected-effect-entries",
            "0",
            "--expected-effect-bytes",
            "128",
            "--expected-effect-digest",
            &"77".repeat(32),
            "--bundle-output",
            "/private/exported.bundle",
        ],
    );
    assert!(parse(&recover).is_err());
}

#[test]
fn history_transfer_recover_transfer_and_receiver_prepare_claim_options_parse_and_refuse_conflicts()
{
    let hist = parse(&base("history")).unwrap();
    assert!(matches!(hist.action, Action::History { expected: None }));

    let mut xfer = recovery("transfer");
    add(
        &mut xfer,
        &[
            "--allow-operations",
            "treefs_workspace",
            "--budget-bytes",
            "8192",
            "--budget-cpu-micros",
            "10000",
            "--lease-secs",
            "120",
            "--receiver-run-file",
            "/private/recv.run",
            "--max-ancestry-hops",
            "16",
        ],
    );
    let parsed_xfer = parse(&xfer).unwrap();
    assert!(matches!(
        parsed_xfer.action,
        Action::Transfer { max_hops: 16, .. }
    ));

    let mut rec_xfer = base("recover-transfer");
    add(&mut rec_xfer, &["--expected-envelope", &"ab".repeat(32)]);
    assert!(matches!(
        parse(&rec_xfer).unwrap().action,
        Action::RecoverTransfer { .. }
    ));
    // All-zero envelope refuses.
    assert!(parse(&replace(&rec_xfer, "--expected-envelope", &"00".repeat(32))).is_err());

    // Receiver prepare-claim with --receiver-run-file + --expected-run succeeds.
    let mut recv_prep = base("prepare-claim");
    add(
        &mut recv_prep,
        &[
            "--expected-tail-entries",
            "2",
            "--expected-tail-bytes",
            "1024",
            "--expected-tail-digest",
            &"11".repeat(32),
            "--expected-generation",
            &"22".repeat(32),
            "--receiver-run-file",
            "/private/recv.run",
            "--expected-run",
            &"33".repeat(32),
            "--lease-secs",
            "60",
            "--approval-root",
            &"44".repeat(32),
            "--request-file",
            "/private/recv-claim.req",
        ],
    );
    let parsed_recv = parse(&recv_prep).unwrap();
    assert!(matches!(
        parsed_recv.action,
        Action::PrepareClaim {
            scope: None,
            budget: None,
            receiver_run: Some(_),
            ..
        }
    ));

    // Refusal twin: mixing --receiver-run-file with --allow-operations refuses.
    let mut mixed = recv_prep.clone();
    add(&mut mixed, &["--allow-operations", "treefs_workspace"]);
    assert!(parse(&mixed).is_err());

    // Refusal twin: a transferred claim does not also take a context spec.
    let mut with_context = recv_prep.clone();
    add(
        &mut with_context,
        &["--context-spec", "/private/context.json"],
    );
    assert!(parse(&with_context).is_err());

    // Refusal twin: --receiver-run-file without --expected-run refuses.
    let mut missing_pin = base("prepare-claim");
    add(
        &mut missing_pin,
        &[
            "--expected-tail-entries",
            "2",
            "--expected-tail-bytes",
            "1024",
            "--expected-tail-digest",
            &"11".repeat(32),
            "--expected-generation",
            &"22".repeat(32),
            "--receiver-run-file",
            "/private/recv.run",
            "--lease-secs",
            "60",
            "--approval-root",
            &"44".repeat(32),
            "--request-file",
            "/private/recv-claim.req",
        ],
    );
    assert!(parse(&missing_pin).is_err());
}

#[test]
fn source_context_is_explicit_at_preparation_and_read_only_at_recovery() {
    let mut args = prepare();
    add(&mut args, &["--context-spec", "/private/context.json"]);
    let Action::PrepareClaim { context_spec, .. } = parse(&args).unwrap().action else {
        panic!("preparation")
    };
    assert_eq!(
        context_spec.unwrap(),
        PathBuf::from("/private/context.json")
    );
    assert!(parse(&replace(&args, "--context-spec", "relative.json")).is_err());
    let context = recovery("context");
    assert!(matches!(
        parse(&context).unwrap().action,
        Action::Context(_)
    ));
    for required in [
        "--trusted-local",
        "--request-file",
        "--expected-request",
        "--expected-run",
    ] {
        assert!(parse(&without(&context, required)).is_err(), "{required}");
    }
    for (flag, value) in [
        ("--context-spec", "/private/replacement.json"),
        ("--allow-operations", "publish_ref_transaction"),
        ("--budget-bytes", "1000000000"),
        ("--lease-secs", "1000"),
    ] {
        let mut changed = context.clone();
        add(&mut changed, &[flag, value]);
        assert!(parse(&changed).is_err(), "{flag}");
    }
}

#[test]
fn execute_ecc_asymmetric_capability_options_parse_and_refuse_incomplete_pairs() {
    let mut args = base("execute-ecc");
    add(
        &mut args,
        &[
            "--execution-spec",
            "/private/spec.json",
            "--patch-file",
            "/private/change.patch",
            "--journal-dir",
            "/private/journal",
            "--verifier-attestation",
            "/private/verifier.json",
            "--capability-submission",
            "/private/cap.sub",
            "--issuer-pubkey",
            &"aa".repeat(32),
            "--capability-revocation-proof",
            "/private/rev.proof",
            "--capability-request-binding",
            &"bb".repeat(32),
            "--capability-current-epoch",
            "42",
            "--capability-ecc-commitment",
            &"cc".repeat(32),
        ],
    );
    let Action::ExecuteEcc {
        asymmetric_capability: Some(cap),
        ..
    } = parse(&args).unwrap().action
    else {
        panic!("expected ExecuteEcc with asymmetric capability options");
    };
    assert_eq!(cap.submission, PathBuf::from("/private/cap.sub"));
    assert_eq!(cap.issuer_pubkey, [0xaa; 32]);
    assert_eq!(
        cap.revocation_proof,
        Some(PathBuf::from("/private/rev.proof"))
    );
    assert_eq!(cap.request_binding, Some([0xbb; 32]));
    assert_eq!(cap.current_epoch, Some(42));
    assert_eq!(cap.ecc_commitment, Some([0xcc; 32]));

    // Minimal asymmetric pair without optional proof/binding/epoch/ecc succeeds.
    let mut minimal = base("execute-ecc");
    add(
        &mut minimal,
        &[
            "--execution-spec",
            "/private/spec.json",
            "--patch-file",
            "/private/change.patch",
            "--journal-dir",
            "/private/journal",
            "--capability-submission",
            "/private/cap.sub",
            "--issuer-pubkey",
            &"aa".repeat(32),
        ],
    );
    assert!(matches!(
        parse(&minimal).unwrap().action,
        Action::ExecuteEcc {
            asymmetric_capability: Some(_),
            ..
        }
    ));

    // Refusal twins: --capability-submission without --issuer-pubkey, or auxiliary
    // flags without --capability-submission, or invalid paths/zero keys.
    assert!(parse(&without(&minimal, "--issuer-pubkey")).is_err());
    assert!(parse(&without(&minimal, "--capability-submission")).is_err());
    assert!(
        parse(&replace(
            &minimal,
            "--capability-submission",
            "relative.sub"
        ))
        .is_err()
    );
    assert!(parse(&replace(&minimal, "--issuer-pubkey", &"00".repeat(32))).is_err());
    assert!(parse(&replace(&args, "--capability-current-epoch", "0")).is_err());
    for aux in [
        ("--capability-revocation-proof", "/private/rev.proof"),
        ("--capability-request-binding", &"bb".repeat(32)),
        ("--capability-current-epoch", "42"),
        ("--capability-ecc-commitment", &"cc".repeat(32)),
    ] {
        let mut dangling = without(&minimal, "--capability-submission");
        dangling = without(&dangling, "--issuer-pubkey");
        add(&mut dangling, &[aux.0, aux.1]);
        assert!(parse(&dangling).is_err(), "{}", aux.0);
    }
}
