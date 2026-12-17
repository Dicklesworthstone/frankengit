use super::options::{ReadOptions, head_token, parse, parse_head};
use super::*;
use fgit_forge::aggregate::{AggregateVersion, ExpectedVersion, IssueNumber};
use fgit_forge::event::issue::{IssueAction, IssueCommand, IssueEdit, apply_event};
use fgit_types::hash::{DigestAlgorithmId, DigestBytes};
use fgit_types::{
    CANONICAL_CODEC_VERSION, DecisionSequence, GitHashAlgorithm, PrincipalId, RefusalCode,
    RefusalRecordId, RepositoryAuthorityHeadId, RepositoryCommitId,
};
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};
fn input(action: &str) -> Vec<String> {
    let mut args = vec![
        action.into(),
        "unopened-node".into(),
        "11".repeat(16),
        "22".repeat(16),
    ];
    if action != "list" {
        args.push("7".into());
    }
    args.push("--trusted-local".into());
    if !matches!(action, "list" | "show") {
        args.extend([
            "--principal".into(),
            "33".repeat(16),
            "--idempotency-key".into(),
            "private-issue-key".into(),
            "--expected-version".into(),
            if action == "open" {
                "0".into()
            } else {
                "1".into()
            },
        ]);
    }
    match action {
        "open" => args
            .extend(["--title", "A precise issue", "--body", "line\r\né 🦀\n"].map(str::to_owned)),
        "edit" => args.extend(["--title", "Changed title"].map(str::to_owned)),
        "comment" => args.extend(["--body", "Exact comment\n"].map(str::to_owned)),
        _ => {}
    }
    args
}
fn replace(args: &mut [String], key: &str, value: &str) {
    let at = args.iter().position(|arg| arg == key).unwrap();
    args[at + 1] = value.into();
}
fn mutation(options: &Options) -> &Mutation {
    let Operation::Mutate(mutation) = &options.operation else {
        panic!("mutation fixture");
    };
    mutation
}
fn read(options: &Options) -> &ReadOptions {
    let Operation::Read(read) = &options.operation else {
        panic!("read fixture");
    };
    read
}
fn head(seed: u8) -> RepositoryAuthorityHeadId {
    RepositoryAuthorityHeadId::from_digest(
        DigestAlgorithmId::try_new(1).unwrap(),
        CANONICAL_CODEC_VERSION,
        DigestBytes::try_new(&[seed; 32]).unwrap(),
    )
}
fn terminal(committed: bool) -> (TxId, TerminalOutcome) {
    let algorithm = DigestAlgorithmId::try_new(1).unwrap();
    let digest = |seed| DigestBytes::try_new(&[seed; 32]).unwrap();
    let tx = TxId::from_digest(algorithm, CANONICAL_CODEC_VERSION, digest(1));
    let outcome = if committed {
        DecisionOutcome::Committed {
            repository_commit_id: RepositoryCommitId::from_digest(
                algorithm,
                CANONICAL_CODEC_VERSION,
                digest(2),
            ),
        }
    } else {
        DecisionOutcome::Refused {
            code: RefusalCode::EvidenceStale,
            refusal_record_id: RefusalRecordId::from_digest(
                algorithm,
                CANONICAL_CODEC_VERSION,
                digest(3),
            ),
        }
    };
    (
        tx,
        TerminalOutcome {
            decision_sequence: DecisionSequence::FIRST,
            outcome,
        },
    )
}

#[test]
fn every_mutation_retains_its_exact_action_and_both_repository_hash_formats() {
    for format in ["sha1", "sha256"] {
        for action in [
            "open", "edit", "close", "reopen", "lock", "unlock", "comment",
        ] {
            let mut args = input(action);
            args.extend(["--object-format", format].map(str::to_owned));
            let parsed = parse(&args).unwrap();
            assert_eq!(
                parsed.format,
                if format == "sha1" {
                    GitHashAlgorithm::Sha1
                } else {
                    GitHashAlgorithm::Sha256
                }
            );
            let value = mutation(&parsed);
            assert_eq!(value.command.action.name(), action);
            assert_eq!(value.key, b"private-issue-key");
            value.command.proposed_event(value.principal).unwrap();
            if let IssueAction::Open { body, .. } = &value.command.action {
                assert_eq!(body, "line\r\né 🦀\n");
            }
            if let IssueAction::Edit(edit) = &value.command.action {
                assert_eq!(edit.body, None);
                assert_eq!(edit.labels, None);
            }
        }
    }
}
#[test]
fn lock_commands_require_an_exact_predecessor_and_reject_payload_or_authority_fields() {
    for verb in ["lock", "unlock"] {
        let parsed = parse(&input(verb)).unwrap();
        assert_eq!(mutation(&parsed).command.action.name(), verb);
        assert_eq!(
            mutation(&parsed).command.expected_version,
            ExpectedVersion::Exactly(AggregateVersion::FIRST)
        );
        for version in [
            "0",
            "01",
            "-1",
            "18446744073709551615",
            "18446744073709551616",
        ] {
            let mut args = input(verb);
            replace(&mut args, "--expected-version", version);
            assert!(parse(&args).is_err(), "{verb}: version {version}");
        }
        for required in ["--principal", "--idempotency-key", "--expected-version"] {
            let mut args = input(verb);
            let at = args.iter().position(|arg| arg == required).unwrap();
            args.drain(at..at + 2);
            assert!(parse(&args).is_err(), "{verb}: missing {required}");
        }
        for forbidden in [
            "--title",
            "--body",
            "--body-file",
            "--label",
            "--assignee",
            "--expected-head",
        ] {
            let mut args = input(verb);
            args.extend([forbidden, "untrusted"].map(str::to_owned));
            assert!(parse(&args).is_err(), "{verb}: {forbidden}");
        }
        let mut args = input(verb);
        args.push("--clear-labels".into());
        assert!(parse(&args).is_err());
    }
}
#[test]
fn label_order_is_canonical_but_omitted_and_cleared_edit_fields_remain_distinct() {
    let mut args = input("open");
    args.extend(["--label", "zeta", "--label", "alpha"].map(str::to_owned));
    let mut ordered = input("open");
    ordered.extend(["--label", "alpha", "--label", "zeta"].map(str::to_owned));
    assert_eq!(
        mutation(&parse(&args).unwrap()).command,
        mutation(&parse(&ordered).unwrap()).command
    );
    args.extend(["--label", "alpha"].map(str::to_owned));
    assert!(parse(&args).is_err());
    let mut args = input("edit");
    args.extend(["--body", "", "--clear-labels"].map(str::to_owned));
    let parsed = parse(&args).unwrap();
    let IssueAction::Edit(edit) = &mutation(&parsed).command.action else {
        panic!("edit");
    };
    assert_eq!(edit.body.as_deref(), Some(""));
    assert_eq!(edit.labels, Some(Vec::new()));
    args.extend(["--label", "alpha"].map(str::to_owned));
    assert!(parse(&args).is_err());
}

#[test]
fn assignment_arguments_are_bounded_canonical_metadata_with_an_exact_version() {
    let a = "11".repeat(16);
    let b = "22".repeat(16);
    for verb in ["assign", "unassign"] {
        for format in ["sha1", "sha256"] {
            let mut args = input(verb);
            assert!(parse(&args).is_err(), "explicit assignee required");
            args.extend(
                [
                    "--object-format",
                    format,
                    "--assignee",
                    &b,
                    "--assignee",
                    &a,
                ]
                .map(str::to_owned),
            );
            let parsed = parse(&args).unwrap();
            let action = &mutation(&parsed).command.action;
            assert_eq!(action.name(), verb);
            let (IssueAction::Assign { assignees } | IssueAction::Unassign { assignees }) = action
            else {
                panic!("assignment");
            };
            assert_eq!(
                assignees,
                &[
                    PrincipalId::from_hex(&a).unwrap(),
                    PrincipalId::from_hex(&b).unwrap()
                ]
            );
            mutation(&parsed)
                .command
                .proposed_event(mutation(&parsed).principal)
                .unwrap();
            let mut duplicate = args.clone();
            duplicate.extend(["--assignee", &a].map(str::to_owned));
            assert!(parse(&duplicate).is_err());
            for forbidden in ["--title", "--body", "--label", "--grant"] {
                let mut bad = args.clone();
                bad.extend([forbidden, "bad"].map(str::to_owned));
                assert!(parse(&bad).is_err());
            }
            for invalid in ["", "user", "ABCDEF0123456789ABCDEF0123456789", "11"] {
                let mut bad = args.clone();
                replace(&mut bad, "--assignee", invalid);
                assert!(parse(&bad).is_err());
            }
            let mut bad = args.clone();
            replace(&mut bad, "--expected-version", "0");
            assert!(parse(&bad).is_err());
        }
        let mut args = input(verb);
        for seed in 1..=16u8 {
            args.extend(["--assignee".into(), format!("{seed:02x}").repeat(16)]);
        }
        assert!(parse(&args).is_ok());
        args.extend(["--assignee".into(), "ff".repeat(16)]);
        assert!(parse(&args).is_err());
    }
    let mut open = input("open");
    open.extend(["--assignee", &a].map(str::to_owned));
    assert!(
        parse(&open).is_err(),
        "assignment is its own versioned delta"
    );
}

#[test]
fn milestone_membership_seals_both_selected_predecessors_and_never_infers_them() {
    use fgit_forge::MilestoneNumber;
    let mut set = input("set-milestone");
    assert!(parse(&set).is_err());
    set.extend(["--milestone", "9"].map(str::to_owned));
    assert!(parse(&set).is_err());
    set.extend(["--expected-milestone-version", "3"].map(str::to_owned));
    let parsed = parse(&set).unwrap();
    assert_eq!(
        mutation(&parsed).command.action,
        IssueAction::SetMilestone {
            milestone: MilestoneNumber::try_new(9).unwrap(),
            expected_milestone_version: AggregateVersion::try_new(3).unwrap(),
        }
    );
    assert_eq!(
        mutation(&parsed).command.expected_version,
        ExpectedVersion::Exactly(AggregateVersion::FIRST)
    );
    let (tx, terminal) = terminal(true);
    let receipt = output::mutation(&parsed, mutation(&parsed), tx, &terminal, None);
    assert!(receipt.contains(
        "\"action\":{\"name\":\"set-milestone\",\"milestone\":9,\"expected_milestone_version\":3}"
    ));
    for flag in [
        "--milestone",
        "--expected-milestone-version",
        "--expected-version",
    ] {
        for value in ["0", "01", "-1", "18446744073709551616"] {
            let mut invalid = set.clone();
            replace(&mut invalid, flag, value);
            assert!(parse(&invalid).is_err(), "{flag}={value}");
        }
    }
    for flag in ["--body", "--title", "--assignee", "--label"] {
        let mut invalid = set.clone();
        invalid.extend([flag, "unexpected"].map(str::to_owned));
        assert!(parse(&invalid).is_err());
    }
    let clear = parse(&input("clear-milestone")).unwrap();
    assert_eq!(mutation(&clear).command.action, IssueAction::ClearMilestone);
    let mut invalid = input("clear-milestone");
    invalid.extend(["--milestone", "9"].map(str::to_owned));
    assert!(parse(&invalid).is_err());
}
#[test]
fn trust_required_fields_and_inapplicable_or_duplicate_arguments_refuse() {
    for action in [
        "open", "edit", "close", "reopen", "lock", "unlock", "comment", "list", "show",
    ] {
        let mut args = input(action);
        args.retain(|arg| arg != "--trusted-local");
        assert!(parse(&args).is_err());
    }
    for flag in [
        "--principal",
        "--idempotency-key",
        "--expected-version",
        "--title",
        "--body",
    ] {
        let mut args = input("open");
        let i = args.iter().position(|arg| arg == flag).unwrap();
        args.drain(i..i + 2);
        assert!(parse(&args).is_err(), "missing {flag}");
    }
    for action in ["open", "edit", "close", "reopen", "comment", "list", "show"] {
        let mut args = input(action);
        args.extend(["--force", "true"].map(str::to_owned));
        assert!(parse(&args).is_err());
        let mut args = input(action);
        args.push("--trusted-local".into());
        assert!(parse(&args).is_err());
    }
    for action in ["close", "reopen", "list", "show"] {
        let mut args = input(action);
        args.extend(["--body", "unused"].map(str::to_owned));
        assert!(parse(&args).is_err());
    }
    let mut args = input("edit");
    let at = args.iter().position(|arg| arg == "--title").unwrap();
    args.drain(at..at + 2);
    assert!(parse(&args).is_err());
}
#[test]
fn versions_text_bounds_and_file_shape_are_validated_before_node_io() {
    for version in [
        "0",
        "01",
        "-1",
        "18446744073709551615",
        "18446744073709551616",
    ] {
        let mut args = input("close");
        replace(&mut args, "--expected-version", version);
        assert!(parse(&args).is_err());
    }
    let mut args = input("open");
    replace(&mut args, "--body", &"x".repeat(MAX_BODY_BYTES));
    assert!(parse(&args).is_ok());
    replace(&mut args, "--body", &"x".repeat(MAX_BODY_BYTES + 1));
    assert!(parse(&args).is_err());
    for value in ["", "\n", "bad\0body"] {
        let mut args = input("comment");
        replace(&mut args, "--body", value);
        assert!(parse(&args).is_err());
    }
    let mut args = input("comment");
    let at = args.iter().position(|arg| arg == "--body").unwrap();
    args[at] = "--body-file".into();
    args[at + 1] = "/does-not-exist/content".into();
    assert!(parse(&args).is_ok(), "the parser does not read files");
    args.extend(["--body", "conflict"].map(str::to_owned));
    assert!(parse(&args).is_err());
}
#[test]
fn head_tokens_and_both_read_cursors_require_snapshot_pins() {
    assert_eq!(parse_head(&head_token(head(1))).unwrap(), head(1));
    for token in ["alg:01:ab", "alg:1:", "alg:1:AA", "alg:1:0", "wrong"] {
        assert!(parse_head(token).is_err());
    }
    for (verb, cursor) in [("list", "--after"), ("show", "--after-version")] {
        let mut args = input(verb);
        args.extend([cursor, "1"].map(str::to_owned));
        assert!(parse(&args).is_err());
        args.extend(["--expected-head".into(), head_token(head(1))]);
        let parsed = parse(&args).unwrap();
        assert_eq!(read(&parsed).after, 1);
        assert_eq!(read(&parsed).expected_head, Some(head(1)));
    }
}
#[test]
fn read_responses_refuse_moved_heads_wrong_numbers_gaps_and_false_cursors() {
    let parsed = parse(&input("open")).unwrap();
    let change = mutation(&parsed);
    let event = change.command.proposed_event(change.principal).unwrap();
    let state = apply_event(None, &event).unwrap();
    let listed = parse(&input("list")).unwrap();
    let shown = parse(&input("show")).unwrap();
    assert!(
        output::list(
            &listed,
            read(&listed),
            head(1),
            &[state.clone(), state.clone()],
            None
        )
        .is_err()
    );
    assert!(
        output::list(
            &listed,
            read(&listed),
            head(1),
            std::slice::from_ref(&state),
            Some(7)
        )
        .is_err()
    );
    assert!(output::history(&shown, read(&shown), head(1), Some(&state), &[], None).is_err());
    assert!(
        output::history(
            &shown,
            read(&shown),
            head(1),
            Some(&state),
            std::slice::from_ref(&event),
            Some(1)
        )
        .is_err()
    );
    let mut wrong = state.clone();
    wrong.number = IssueNumber::try_new(8).unwrap();
    assert!(
        output::history(
            &shown,
            read(&shown),
            head(1),
            Some(&wrong),
            std::slice::from_ref(&event),
            None
        )
        .is_err()
    );
    let (missing, exit) = output::history(&shown, read(&shown), head(1), None, &[], None).unwrap();
    assert_eq!(exit, 4);
    assert!(missing.contains("\"found\":false"));
    let mut args = input("show");
    args.extend(["--expected-head".into(), head_token(head(1))]);
    let pinned = parse(&args).unwrap();
    assert!(
        output::history(
            &pinned,
            read(&pinned),
            head(2),
            Some(&state),
            &[event],
            None
        )
        .is_err()
    );
}
#[test]
fn lock_state_and_exact_actions_are_exposed_by_list_history_and_publication_receipts() {
    let parsed = parse(&input("open")).unwrap();
    let opened = mutation(&parsed);
    let first = opened.command.proposed_event(opened.principal).unwrap();
    let mut state = apply_event(None, &first).unwrap();
    let mut events = vec![first];
    let listed = parse(&input("list")).unwrap();
    let shown = parse(&input("show")).unwrap();
    let (before, _) =
        output::list(&listed, read(&listed), head(1), &[state.clone()], None).unwrap();
    assert!(before.contains("\"locked\":false"));
    for (verb, locked) in [("lock", true), ("close", true), ("unlock", false)] {
        let mut args = input(verb);
        replace(
            &mut args,
            "--expected-version",
            &state.version.get().to_string(),
        );
        let parsed = parse(&args).unwrap();
        let change = mutation(&parsed);
        let event = change.command.proposed_event(change.principal).unwrap();
        state = apply_event(Some(&state), &event).unwrap();
        events.push(event);
        let (list, _) =
            output::list(&listed, read(&listed), head(1), &[state.clone()], None).unwrap();
        let (history, _) =
            output::history(&shown, read(&shown), head(1), Some(&state), &events, None).unwrap();
        for json in [list, history] {
            assert!(json.contains(&format!("\"locked\":{locked}")));
            assert!(!json.contains(&format!("\"locked\":\"{locked}\"")));
        }
        for committed in [true, false] {
            let (tx, terminal) = terminal(committed);
            let receipt = output::mutation(&parsed, change, tx, &terminal, None);
            assert!(receipt.contains(&format!("\"action\":{{\"name\":\"{verb}\"}}")));
            assert!(!receipt.contains("private-issue-key"));
        }
    }
    let (json, _) =
        output::history(&shown, read(&shown), head(1), Some(&state), &events, None).unwrap();
    assert!(json.contains("\"state\":\"closed\""));
    assert!(json.contains("\"action\":{\"name\":\"lock\"}"));
    assert!(json.contains("\"action\":{\"name\":\"unlock\"}"));
}
#[test]
fn history_keeps_comment_bytes_and_does_not_invent_unchanged_edit_fields() {
    let parsed = parse(&input("open")).unwrap();
    let opened = mutation(&parsed);
    let first = opened.command.proposed_event(opened.principal).unwrap();
    let initial = apply_event(None, &first).unwrap();
    let comment = "quote\"\r\n\u{1b}\u{202e} é";
    let command = IssueCommand {
        number: opened.command.number,
        expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
        action: IssueAction::Comment {
            body: comment.into(),
        },
    };
    let second = command
        .proposed_event(PrincipalId::from_bytes([0x44; 16]))
        .unwrap();
    let state = apply_event(Some(&initial), &second).unwrap();
    let shown = parse(&input("show")).unwrap();
    let (json, exit) = output::history(
        &shown,
        read(&shown),
        head(1),
        Some(&state),
        &[first, second],
        None,
    )
    .unwrap();
    assert_eq!(exit, 0);
    assert!(!json.chars().any(char::is_control));
    assert!(json.contains("\\u001b") && json.contains("\\u202e"));
    assert_eq!(state.comments, 1);
    assert_eq!(state.body, initial.body);
    let edit = IssueAction::Edit(IssueEdit {
        title: Some("next".into()),
        ..IssueEdit::default()
    });
    assert_eq!(edit.name(), "edit");
}
#[test]
fn terminal_output_and_shutdown_errors_preserve_committed_and_refused_identities() {
    struct Broken {
        write: bool,
    }
    impl Write for Broken {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.write {
                Err(std::io::ErrorKind::BrokenPipe.into())
            } else {
                Ok(bytes.len())
            }
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
    }
    let parsed = parse(&input("open")).unwrap();
    for committed in [true, false] {
        let (tx, terminal) = terminal(committed);
        let json = output::mutation(&parsed, mutation(&parsed), tx, &terminal, None);
        assert!(!json.contains("private-issue-key"));
        assert!(json.contains("\"refs_changed\":false"));
        for write in [true, false] {
            let error = finish_mutation(
                &mut Broken { write },
                &parsed,
                mutation(&parsed),
                tx,
                &terminal,
                Some("shutdown-marker"),
            )
            .unwrap_err();
            assert!(error.contains(&tx.to_string()) && error.contains("shutdown-marker"));
            assert!(error.contains(if committed {
                "is committed"
            } else {
                "canonical refusal"
            }));
        }
    }
}
#[test]
fn body_files_preserve_utf8_and_empty_content_and_refuse_overflow_or_symlinks() {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let root = std::env::temp_dir().join(format!(
        "fg-issue-body-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&root).unwrap();
    let body = root.join("body");
    for bytes in [b"".as_slice(), "line\r\né 🦀".as_bytes()] {
        fs::write(&body, bytes).unwrap();
        assert_eq!(read_body_file(&body).unwrap().as_bytes(), bytes);
    }
    fs::write(&body, vec![b'x'; MAX_BODY_BYTES]).unwrap();
    assert_eq!(read_body_file(&body).unwrap().len(), MAX_BODY_BYTES);
    fs::write(&body, vec![b'x'; MAX_BODY_BYTES + 1]).unwrap();
    assert!(read_body_file(&body).is_err());
    fs::write(&body, [0xff]).unwrap();
    assert!(read_body_file(&body).is_err());
    fs::write(&body, [0]).unwrap();
    assert!(read_body_file(&body).is_err());
    #[cfg(unix)]
    {
        let link = root.join("link");
        std::os::unix::fs::symlink(&body, &link).unwrap();
        assert!(read_body_file(&link).is_err());
    }
    assert!(read_body_file(&root).is_err());
    fs::remove_dir_all(root).unwrap();
}

fn append_input() -> Vec<String> {
    let mut args = input("comment");
    args[0] = "append-comment".into();
    let version = args
        .iter()
        .position(|arg| arg == "--expected-version")
        .unwrap();
    args.drain(version..version + 2);
    args
}
fn append_mutation(options: &Options) -> &Mutation<IssueCommentIntent> {
    let Operation::AppendComment(mutation) = &options.operation else {
        panic!("append-comment fixture");
    };
    mutation
}
#[test]
fn append_comment_is_an_explicit_version_independent_intent_in_both_formats() {
    for format in ["sha1", "sha256"] {
        let mut args = append_input();
        let body = "literal {\"method\":\"shell\"}\r\né 🦀\n";
        replace(&mut args, "--body", body);
        args.extend(["--object-format", format].map(str::to_owned));
        let parsed = parse(&args).unwrap();
        let mutation = append_mutation(&parsed);
        assert_eq!(mutation.command.number.get(), 7);
        assert_eq!(mutation.command.body, body);
        assert_eq!(mutation.key, b"private-issue-key");
        assert_eq!(mutation.principal, PrincipalId::from_bytes([0x33; 16]));
        assert_eq!(parsed.format.as_str(), format);
        mutation.command.validate().unwrap();
    }
    let mut old = input("comment");
    let at = old
        .iter()
        .position(|arg| arg == "--expected-version")
        .unwrap();
    old.drain(at..at + 2);
    assert!(
        parse(&old).is_err(),
        "existing comment still requires its predecessor"
    );
}
#[test]
fn append_comment_refuses_predecessors_and_unrelated_mutation_fields() {
    for (flag, value) in [
        ("--expected-version", "0"),
        ("--expected-version", "1"),
        ("--title", "not a title edit"),
        ("--label", "bug"),
        ("--assignee", "44444444444444444444444444444444"),
        ("--expected-head", "not a caller-selected snapshot"),
    ] {
        let mut args = append_input();
        args.extend([flag, value].map(str::to_owned));
        assert!(parse(&args).is_err(), "{flag}");
    }
    let mut args = append_input();
    args.push("--clear-labels".into());
    assert!(parse(&args).is_err());
    for flag in ["--principal", "--idempotency-key", "--body"] {
        let mut args = append_input();
        let at = args.iter().position(|arg| arg == flag).unwrap();
        args.drain(at..at + 2);
        assert!(parse(&args).is_err(), "{flag}");
    }
    let mut args = append_input();
    args.retain(|arg| arg != "--trusted-local");
    assert!(parse(&args).is_err());
}
#[test]
fn append_comment_bounds_literal_text_and_validates_body_files_before_opening_node() {
    for body in ["", " \r\n\t", "a\0b"] {
        let mut args = append_input();
        replace(&mut args, "--body", body);
        assert!(parse(&args).is_err());
    }
    let mut args = append_input();
    replace(&mut args, "--body", &"x".repeat(MAX_BODY_BYTES));
    assert!(parse(&args).is_ok());
    replace(&mut args, "--body", &"x".repeat(MAX_BODY_BYTES + 1));
    assert!(parse(&args).is_err());
    let mut args = append_input();
    args.extend(["--body-file", "unread-append-body"].map(str::to_owned));
    assert!(parse(&args).is_err());
    let at = args.iter().position(|arg| arg == "--body").unwrap();
    args.drain(at..at + 2);
    let parsed = parse(&args).unwrap();
    assert_eq!(append_mutation(&parsed).command.body, "");
    assert_eq!(
        append_mutation(&parsed).body_file.as_deref(),
        Some(Path::new("unread-append-body"))
    );

    static NEXT: AtomicU64 = AtomicU64::new(0);
    let root = std::env::temp_dir().join(format!(
        "fg-append-comment-body-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&root).unwrap();
    let body = root.join("body");
    fs::write(&body, " \r\n\t").unwrap();
    replace(&mut args, "--body-file", body.to_str().unwrap());
    args[1] = root.join("must-not-open").to_str().unwrap().into();
    assert_eq!(
        run(&args).unwrap_err(),
        "invalid issue comment or file contents"
    );
    assert!(!root.join("must-not-open").exists());
    fs::remove_dir_all(root).unwrap();
}
#[test]
fn append_receipts_keep_intent_identity_and_known_terminal_outcomes_on_output_failure() {
    struct Broken;
    impl Write for Broken {
        fn write(&mut self, _bytes: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let parsed = parse(&append_input()).unwrap();
    let mutation = append_mutation(&parsed);
    for committed in [true, false] {
        let (tx, terminal) = terminal(committed);
        let receipt = output::append_comment(&parsed, mutation, tx, &terminal, None);
        assert!(receipt.contains("\"expected_version\":null"));
        assert!(receipt.contains("\"name\":\"append-comment\""));
        assert!(receipt.contains("\"body\":\"Exact comment\\u000a\""));
        assert!(!receipt.contains("private-issue-key"));
        let mut bytes = Vec::new();
        assert_eq!(
            finish_append_comment(&mut bytes, &parsed, mutation, tx, &terminal, None).unwrap(),
            if committed { 0 } else { 3 }
        );
        let error = finish_append_comment(
            &mut Broken,
            &parsed,
            mutation,
            tx,
            &terminal,
            Some("shutdown-marker"),
        )
        .unwrap_err();
        assert!(error.contains(&tx.to_string()) && error.contains("shutdown-marker"));
        assert!(error.contains(if committed {
            "is committed"
        } else {
            "canonical refusal"
        }));
    }
    let old = parse(&input("comment")).unwrap();
    let (tx, terminal) = terminal(true);
    let receipt = output::mutation(&old, self::mutation(&old), tx, &terminal, None);
    assert!(receipt.contains("\"expected_version\":1"));
    assert!(receipt.contains("\"name\":\"comment\""));
}

fn add_assignees_input() -> Vec<String> {
    let mut args = input("assign");
    args[0] = "add-assignees".into();
    let version = args
        .iter()
        .position(|arg| arg == "--expected-version")
        .unwrap();
    args.drain(version..version + 2);
    args.extend(["--assignee".into(), "44".repeat(16)]);
    args
}

fn add_labels_input() -> Vec<String> {
    let mut args = input("add-labels");
    let version = args
        .iter()
        .position(|arg| arg == "--expected-version")
        .unwrap();
    args.drain(version..version + 2);
    args.extend(["--label", "triage"].map(str::to_owned));
    args
}
fn add_labels_mutation(options: &Options) -> &Mutation<IssueLabelsIntent> {
    let Operation::AddLabels(mutation) = &options.operation else {
        panic!("add-labels fixture");
    };
    mutation
}
#[test]
fn additive_label_commands_are_canonical_bounded_and_preserve_strict_edit_semantics() {
    for format in ["sha1", "sha256"] {
        let mut args = add_labels_input();
        args.extend(["--label", "bug", "--object-format", format].map(str::to_owned));
        let parsed = parse(&args).unwrap();
        let addition = add_labels_mutation(&parsed);
        assert_eq!(addition.command.number.get(), 7);
        assert_eq!(addition.command.labels, ["bug", "triage"]);
        assert_eq!(addition.principal, PrincipalId::from_bytes([0x33; 16]));
        assert_eq!(addition.key, b"private-issue-key");
        assert!(addition.body_file.is_none());
        assert_eq!(parsed.format.as_str(), format);
        addition.command.validate().unwrap();
        args[0] = "edit".into();
        assert!(
            parse(&args).is_err(),
            "replacement still needs an exact predecessor"
        );
        args.extend(["--expected-version", "1"].map(str::to_owned));
        let parsed = parse(&args).unwrap();
        let IssueAction::Edit(edit) = &mutation(&parsed).command.action else {
            panic!("strict edit");
        };
        assert_eq!(
            edit.labels.as_deref(),
            Some(["bug".to_owned(), "triage".to_owned()].as_slice())
        );
    }
}
#[test]
fn additive_label_commands_reject_predecessors_authority_fields_and_invalid_sets_before_io() {
    for (flag, value) in [
        ("--expected-version", "0"),
        ("--expected-version", "1"),
        ("--expected-head", "unselected"),
        ("--title", "unrelated"),
        ("--body", "unrelated"),
        ("--body-file", "must-not-read"),
        ("--assignee", "44"),
        ("--grant", "authority"),
    ] {
        let mut args = add_labels_input();
        args.extend([flag, value].map(str::to_owned));
        assert!(parse(&args).is_err(), "{flag}");
    }
    let mut args = add_labels_input();
    args.push("--clear-labels".into());
    assert!(parse(&args).is_err());
    for flag in ["--principal", "--idempotency-key", "--label"] {
        let mut args = add_labels_input();
        let at = args.iter().position(|arg| arg == flag).unwrap();
        args.drain(at..at + 2);
        assert!(parse(&args).is_err(), "{flag}");
    }
    for value in [
        String::new(),
        " ".into(),
        "x\0y".into(),
        "x\ny".into(),
        "x\u{85}y".into(),
        "x".repeat(65),
        "é".repeat(33),
    ] {
        let mut args = add_labels_input();
        replace(&mut args, "--label", &value);
        assert!(parse(&args).is_err(), "{value:?}");
    }
    let mut args = add_labels_input();
    replace(&mut args, "--label", &"é".repeat(32));
    assert!(
        parse(&args).is_ok(),
        "the exact UTF-8 byte bound is permitted"
    );
    let mut args = add_labels_input();
    args.extend(["--label", "triage"].map(str::to_owned));
    assert!(
        parse(&args).is_err(),
        "duplicates are rejected, not silently removed"
    );
    let mut args = add_labels_input();
    for value in 1..32 {
        args.extend(["--label".into(), format!("label-{value:02}")]);
    }
    assert!(parse(&args).is_ok());
    args.extend(["--label", "overflow"].map(str::to_owned));
    assert!(parse(&args).is_err());
}
#[test]
fn additive_label_receipts_keep_original_terminal_identity_and_output_ambiguity() {
    struct Broken;
    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let parsed = parse(&add_labels_input()).unwrap();
    let mutation = add_labels_mutation(&parsed);
    for committed in [true, false] {
        let (tx, terminal) = terminal(committed);
        let receipt = output::add_labels(&parsed, mutation, tx, &terminal, None);
        assert!(receipt.contains("\"command_profile\":\"issue.add-labels.v1\""));
        assert!(receipt.contains("\"expected_version\":null"));
        assert!(receipt.contains("\"name\":\"add-labels\",\"labels\":[\"triage\"]"));
        assert!(!receipt.contains("private-issue-key"));
        assert_eq!(
            finish_add_labels(&mut Vec::new(), &parsed, mutation, tx, &terminal, None).unwrap(),
            if committed { 0 } else { 3 }
        );
        let error = finish_add_labels(
            &mut Broken,
            &parsed,
            mutation,
            tx,
            &terminal,
            Some("shutdown-marker"),
        )
        .unwrap_err();
        assert!(error.contains(&tx.to_string()) && error.contains("shutdown-marker"));
        assert!(error.contains(if committed {
            "is committed"
        } else {
            "canonical refusal"
        }));
    }
}
fn add_assignees_mutation(options: &Options) -> &Mutation<IssueAssigneesIntent> {
    let Operation::AddAssignees(mutation) = &options.operation else {
        panic!("add-assignees fixture");
    };
    mutation
}
#[test]
fn add_assignees_is_explicit_and_version_independent_while_strict_assignment_is_preserved() {
    for format in ["sha1", "sha256"] {
        let mut args = add_assignees_input();
        args.extend(["--assignee".into(), "22".repeat(16)]);
        args.extend(["--object-format", format].map(str::to_owned));
        let parsed = parse(&args).unwrap();
        let mutation = add_assignees_mutation(&parsed);
        assert_eq!(mutation.command.number.get(), 7);
        assert_eq!(
            mutation.command.assignees,
            vec![
                PrincipalId::from_bytes([0x22; 16]),
                PrincipalId::from_bytes([0x44; 16]),
            ]
        );
        assert_eq!(mutation.principal, PrincipalId::from_bytes([0x33; 16]));
        assert_eq!(mutation.key, b"private-issue-key");
        assert!(mutation.body_file.is_none());
        assert_eq!(parsed.format.as_str(), format);
        mutation.command.validate().unwrap();
        for verb in ["assign", "unassign"] {
            args[0] = verb.into();
            assert!(
                parse(&args).is_err(),
                "strict assignment still needs its predecessor"
            );
        }
    }
}
#[test]
fn add_assignees_refuses_predecessors_authority_fields_and_invalid_or_unbounded_sets() {
    for (flag, value) in [
        ("--expected-version", "0"),
        ("--expected-version", "1"),
        ("--expected-head", "unselected"),
        ("--title", "unrelated"),
        ("--body", "unrelated"),
        ("--body-file", "must-not-read"),
        ("--label", "bug"),
        ("--grant", "authority"),
    ] {
        let mut args = add_assignees_input();
        args.extend([flag, value].map(str::to_owned));
        assert!(parse(&args).is_err(), "{flag}");
    }
    for flag in ["--principal", "--idempotency-key", "--assignee"] {
        let mut args = add_assignees_input();
        let at = args.iter().position(|arg| arg == flag).unwrap();
        args.drain(at..at + 2);
        assert!(parse(&args).is_err(), "{flag}");
    }
    let mut args = add_assignees_input();
    args.retain(|arg| arg != "--trusted-local");
    assert!(parse(&args).is_err());
    for value in ["", "user", "ABCDEF0123456789ABCDEF0123456789", "44"] {
        let mut args = add_assignees_input();
        replace(&mut args, "--assignee", value);
        assert!(parse(&args).is_err());
    }
    let mut args = add_assignees_input();
    args.extend(["--assignee".into(), "44".repeat(16)]);
    assert!(
        parse(&args).is_err(),
        "duplicates must not be silently removed"
    );
    let mut args = add_assignees_input();
    for value in 1..=15u8 {
        args.extend(["--assignee".into(), format!("{value:02x}").repeat(16)]);
    }
    assert!(parse(&args).is_ok());
    args.extend(["--assignee".into(), "ff".repeat(16)]);
    assert!(parse(&args).is_err());
}
#[test]
fn add_assignees_receipts_preserve_terminal_identity_even_when_output_fails() {
    struct Broken;
    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let parsed = parse(&add_assignees_input()).unwrap();
    let mutation = add_assignees_mutation(&parsed);
    for committed in [true, false] {
        let (tx, terminal) = terminal(committed);
        let receipt = output::add_assignees(&parsed, mutation, tx, &terminal, None);
        assert!(receipt.contains("\"command_profile\":\"issue.add-assignees.v1\""));
        assert!(receipt.contains("\"expected_version\":null"));
        assert!(receipt.contains("\"name\":\"add-assignees\""));
        assert!(receipt.contains(&format!("\"assignees\":[\"{}\"]", "44".repeat(16))));
        assert!(!receipt.contains("private-issue-key"));
        assert_eq!(
            finish_add_assignees(&mut Vec::new(), &parsed, mutation, tx, &terminal, None).unwrap(),
            if committed { 0 } else { 3 }
        );
        let error = finish_add_assignees(
            &mut Broken,
            &parsed,
            mutation,
            tx,
            &terminal,
            Some("shutdown-marker"),
        )
        .unwrap_err();
        assert!(error.contains(&tx.to_string()) && error.contains("shutdown-marker"));
        assert!(error.contains(if committed {
            "is committed"
        } else {
            "canonical refusal"
        }));
    }
}

#[test]
fn link_unlink_and_anchored_comment_parsing_enforce_bounds_and_hash_domains() {
    use fgit_forge::event::issue::CrossReferenceTarget;
    use fgit_forge::{DiscussionNumber, PullRequestNumber};
    use fgit_types::{GitOid, GitOidSha1, GitOidSha256};

    let mut link_pr = input("link");
    link_pr.extend(["--pr", "4", "--note", "fixes regression"].map(str::to_owned));
    let parsed = parse(&link_pr).unwrap();
    assert_eq!(
        mutation(&parsed).command.action,
        IssueAction::AddCrossReference {
            target: CrossReferenceTarget::PullRequest(PullRequestNumber::try_new(4).unwrap()),
            note: "fixes regression".into(),
        }
    );

    let mut link_disc = input("link");
    link_disc.extend(["--discussion", "9"].map(str::to_owned));
    assert_eq!(
        mutation(&parse(&link_disc).unwrap()).command.action,
        IssueAction::AddCrossReference {
            target: CrossReferenceTarget::Discussion(DiscussionNumber::try_new(9).unwrap()),
            note: String::new(),
        }
    );

    let sha1_hex = "ab".repeat(20);
    let sha256_hex = "cd".repeat(32);
    let mut link_sha1 = input("link");
    link_sha1.extend(["--commit", &sha1_hex].map(str::to_owned));
    assert_eq!(
        mutation(&parse(&link_sha1).unwrap()).command.action,
        IssueAction::AddCrossReference {
            target: CrossReferenceTarget::Commit(GitOid::Sha1(
                GitOidSha1::from_hex(&sha1_hex).unwrap()
            )),
            note: String::new(),
        }
    );
    let mut link_sha256 = input("link");
    link_sha256.extend(["--object-format", "sha256", "--commit", &sha256_hex].map(str::to_owned));
    assert_eq!(
        mutation(&parse(&link_sha256).unwrap()).command.action,
        IssueAction::AddCrossReference {
            target: CrossReferenceTarget::Commit(GitOid::Sha256(
                GitOidSha256::from_hex(&sha256_hex).unwrap()
            )),
            note: String::new(),
        }
    );
    // Cross-domain commit OID is refused before node I/O.
    let mut mismatch = input("link");
    mismatch.extend(["--object-format", "sha1", "--commit", &sha256_hex].map(str::to_owned));
    assert!(parse(&mismatch).is_err());

    // Multiple or zero targets are refused.
    let mut none = input("link");
    assert!(parse(&none).is_err());
    none.extend(["--pr", "1", "--issue", "2"].map(str::to_owned));
    assert!(parse(&none).is_err());

    // Unlink rejects --note.
    let mut unlink = input("unlink");
    unlink.extend(["--pr", "4"].map(str::to_owned));
    assert!(parse(&unlink).is_ok());
    unlink.extend(["--note", "not-allowed"].map(str::to_owned));
    assert!(parse(&unlink).is_err());

    // Anchored comment requires all three anchor flags together and bounded spans.
    let mut anchored = input("comment");
    anchored.extend(
        [
            "--anchor-version",
            "1",
            "--anchor-start",
            "0",
            "--anchor-end",
            "5",
        ]
        .map(str::to_owned),
    );
    let Operation::AnchoredComment(parsed_anchor) = parse(&anchored).unwrap().operation else {
        panic!("expected anchored comment operation");
    };
    assert_eq!(parsed_anchor.target_version, AggregateVersion::FIRST);
    assert_eq!(parsed_anchor.byte_start, 0);
    assert_eq!(parsed_anchor.byte_end, 5);

    // Partial anchor flags, reversed spans, or future target_version fail closed.
    for bad in [
        vec!["--anchor-version", "1"],
        vec!["--anchor-version", "1", "--anchor-start", "0"],
        vec![
            "--anchor-version",
            "2",
            "--anchor-start",
            "0",
            "--anchor-end",
            "5",
        ],
        vec![
            "--anchor-version",
            "1",
            "--anchor-start",
            "5",
            "--anchor-end",
            "5",
        ],
    ] {
        let mut args = input("comment");
        args.extend(bad.into_iter().map(str::to_owned));
        assert!(parse(&args).is_err());
    }

    // Pre-submission anchor derivation failure must NOT claim uncertain commit status,
    // while post-submission transport/admission error preserves non-evidence-of-non-commit.
    let pre = format_execution_error(
        &parse(&anchored).unwrap().operation,
        ExecutionError::PreSubmission("anchor_span_not_within_node".to_owned()),
        None,
    );
    assert!(pre.contains("refused before submission"));
    assert!(!pre.contains("not evidence of non-commit"));
    let post = format_execution_error(
        &parse(&anchored).unwrap().operation,
        ExecutionError::Submission("io interrupted".to_owned()),
        None,
    );
    assert!(post.contains("this is not evidence of non-commit"));
}
