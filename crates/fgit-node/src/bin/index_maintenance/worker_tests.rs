use super::*;
fn args(tail: &[&str]) -> Vec<OsString> {
    let mut out: Vec<_> = [
        "/node",
        "01010101010101010101010101010101",
        "02020202020202020202020202020202",
        "sha1",
        "/private-progress",
    ]
    .into_iter()
    .map(OsString::from)
    .collect();
    out.extend(tail.iter().map(|value| OsString::from(*value)));
    out
}
#[test]
fn token_profile_is_explicit_and_independent_of_the_storage_allowance() {
    let base = args(&[
        "init",
        "1",
        "0",
        "refs/heads/main",
        "--pack-max-blob-mib",
        "64",
    ]);
    assert_eq!(parse_foreground(&base).unwrap().0.token_profile, None);
    let unicode = LexicalTokenProfile::UnicodeWordV1;
    for profile in [LexicalTokenProfile::AsciiWordV1, unicode] {
        let mut input = vec![OsString::from("--token-profile"), profile.as_str().into()];
        input.extend(base.clone());
        let (options, limit) = parse_foreground(&input).unwrap();
        assert_eq!(options.profile, IndexKind::Lexical);
        assert_eq!(options.token_profile, Some(profile));
        assert_eq!(limit, Some(64 << 20));
    }
    for flags in [
        &["--token-profile"][..],
        &["--token-profile", "other"],
        &["--symbols", "--token-profile", unicode.as_str()],
        &["--token-profile", unicode.as_str(), "--symbols"],
        &[
            "--token-profile",
            unicode.as_str(),
            "--token-profile",
            unicode.as_str(),
        ],
    ] {
        let mut input: Vec<_> = flags.iter().map(OsString::from).collect();
        input.extend(base.clone());
        assert!(parse_foreground(&input).is_err(), "{flags:?}");
    }
}

#[test]
fn foreground_blob_profile_preserves_reference_and_schedule_bounds() {
    let key = "--pack-max-blob-mib";
    for symbols in [false, true] {
        let mut input = args(&["resume", "1", "0"]);
        if symbols {
            input.insert(0, "--symbols".into());
        }
        input
            .extend((0..state::MAX_REFS).map(|n| OsString::from(format!("refs/heads/branch-{n}"))));
        input.extend([key.into(), "64".into()]);
        let (options, bytes) = parse_foreground(&input).unwrap();
        assert_eq!(bytes, Some(64 << 20));
        assert_eq!(options.refs.len(), state::MAX_REFS);
        assert_eq!(options.profile == IndexKind::Symbols, symbols);
        input.insert(input.len() - 2, "refs/heads/extra".into());
        assert!(parse_foreground(&input).is_err());
    }
    for value in ["0", "257", "0001", "-1", "64MiB"] {
        assert!(
            parse_foreground(&args(&["init", "1", "0", "refs/heads/main", key, value])).is_err()
        );
    }
}

#[test]
fn scope_mode_and_work_horizon_are_explicit_and_bounded() {
    let one = parse(&args(&["init", "1", "0", "refs/heads/main"])).unwrap();
    assert!(one.initialize);
    assert_eq!(one.passes, 1);
    let multiple = parse(&args(&[
        "resume",
        "100",
        "10",
        "refs/heads/z",
        "refs/heads/a",
    ]))
    .unwrap();
    assert_eq!(multiple.refs[0].as_bytes(), b"refs/heads/a");
    for tail in [
        &["auto", "1", "0", "refs/heads/main"][..],
        &["resume", "0", "1", "refs/heads/main"],
        &["resume", "2", "0", "refs/heads/main"],
        &["resume", "3601", "1", "refs/heads/main"],
        &["resume", "100", "3600", "refs/heads/main"],
        &["resume", "1", "0", "refs/heads/main", "refs/heads/main"],
        &["resume", "1", "0"],
        &["resume", "1", "0", "HEAD"],
    ] {
        assert!(parse(&args(tail)).is_err());
    }
}
#[test]
fn tokens_keep_generation_identity_and_position_separate() {
    let pin = IndexPin {
        digest: [4; 32],
        number: 17,
    };
    assert_eq!(checkpoint(&activation(&pin).unwrap()).unwrap(), pin);
    assert_eq!(activation(&pin).unwrap().authority_generation.get(), 17);
}
#[test]
fn only_definite_precondition_races_allow_a_later_new_attempt() {
    assert!(definite_race(&IndexError::Generation(
        GenerationAuthorityError::ConcurrentActivation
    )));
    assert!(definite_race(&IndexError::Generation(
        GenerationAuthorityError::HeadAlreadyInitialized
    )));
    assert!(!definite_race(&IndexError::Generation(
        GenerationAuthorityError::InvalidActivationReceipt
    )));
    assert!(!definite_race(&IndexError::Generation(
        GenerationAuthorityError::Authority(fgit_authority::AuthorityFailure::Ambiguous(
            fgit_authority::AmbiguityReason::NoResponse
        ))
    )));
    assert!(!definite_race(&IndexError::Uninitialized));
}
#[test]
fn invalid_identity_format_and_unbounded_arguments_refuse_before_node_open() {
    for index in [1, 2, 3] {
        let mut values = args(&["init", "1", "0", "refs/heads/main"]);
        values[index] = OsString::from("bad");
        assert!(parse(&values).is_err());
    }
    let mut values = args(&["init", "1", "0", "refs/heads/main"]);
    values[0] = OsString::from("x".repeat(4097));
    assert!(parse(&values).is_err());
    let mut values = args(&["init", "1", "0"]);
    values.extend((0..33).map(|n| OsString::from(format!("refs/heads/{n}"))));
    assert!(parse(&values).is_err());
}

#[test]
fn transient_backoff_is_bounded_monotone_and_overflow_safe() {
    let base = Duration::from_secs(2);
    let cap = Duration::from_secs(300);
    assert_eq!(
        transient_backoff_duration(base, 0, cap),
        Duration::from_secs(2)
    );
    assert_eq!(
        transient_backoff_duration(base, 1, cap),
        Duration::from_secs(4)
    );
    assert_eq!(
        transient_backoff_duration(base, 2, cap),
        Duration::from_secs(8)
    );
    assert_eq!(
        transient_backoff_duration(base, 3, cap),
        Duration::from_secs(16)
    );
    assert_eq!(
        transient_backoff_duration(base, 7, cap),
        Duration::from_secs(256)
    );
    assert_eq!(
        transient_backoff_duration(base, 8, cap),
        Duration::from_secs(300)
    );
    assert_eq!(
        transient_backoff_duration(base, u32::MAX, cap),
        Duration::from_secs(300)
    );
    // Never shrinks below an operator-configured interval larger than cap.
    assert_eq!(
        transient_backoff_duration(Duration::from_secs(600), 1, cap),
        Duration::from_secs(600)
    );
}
