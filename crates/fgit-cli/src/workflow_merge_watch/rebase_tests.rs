use super::*;

fn fields(upstream: &str) -> BTreeMap<&str, &str> {
    BTreeMap::from([
        ("--merge-candidate-ref", "refs/heads/ci/queue-7"),
        ("--merge-principal", "33333333333333333333333333333333"),
        ("--merge-method", "rebase"),
        ("--merge-upstream", upstream),
        ("--merge-committer", "Integrator <integrator@example.test>"),
        ("--merge-timestamp", "1700000000"),
        ("--merge-empty", "stop"),
    ])
}

#[test]
fn complete_rebase_configuration_preserves_every_replay_parameter() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let upstream = "ab".repeat(format.digest_len());
        for (profile_name, expected_profile) in [
            ("path", ReplayProfile::PathMergeV1),
            ("builtin-attributes-v1", ReplayProfile::BuiltinAttributesV1),
            ("exact-renames", ReplayProfile::ExactRenamesV1),
        ] {
            for (empty_name, expected_empty) in [
                ("stop", EmptyCommitPolicy::Stop),
                ("drop", EmptyCommitPolicy::Drop),
                ("keep", EmptyCommitPolicy::Keep),
            ] {
                let mut input = fields(&upstream);
                input.insert("--merge-profile", profile_name);
                input.insert("--merge-empty", empty_name);
                let parsed = parse(&input).unwrap().unwrap();
                assert!(parsed.is_rebase());
                assert!(parsed.metadata().is_none());
                assert!(parsed.style().is_none());
                assert!(parsed.validate_format(format).is_ok());
                let Preparation::Rebase {
                    upstream: selected,
                    committer,
                    profile,
                    empty_policy,
                } = &parsed.preparation
                else {
                    panic!("rebase must retain its typed preparation")
                };
                assert_eq!(*selected, GitOid::from_hex(format, &upstream).unwrap());
                assert_eq!(committer.identity, "Integrator <integrator@example.test>");
                assert_eq!(committer.timestamp, 1_700_000_000);
                assert_eq!(*profile, expected_profile);
                assert_eq!(*empty_policy, expected_empty);
                #[cfg(target_os = "linux")]
                {
                    let native = parsed.node_config().unwrap();
                    assert_eq!(
                        native.method(),
                        fgit_admission::merge::native::NativeMergeMethod::Rebase
                    );
                    assert!(native.metadata().is_none());
                    assert!(native.style().is_none());
                    let replay = native.rebase().unwrap();
                    assert_eq!(replay.upstream, *selected);
                    assert_eq!(replay.committer, *committer);
                    assert_eq!(replay.profile, expected_profile);
                    assert_eq!(replay.empty_policy, expected_empty);
                }
            }
        }
    }
}

#[test]
fn rebase_requires_explicit_parameters_and_rejects_ignored_merge_inputs() {
    let upstream = "ab".repeat(20);
    let original = fields(&upstream);
    for name in original.keys() {
        let mut missing = original.clone();
        missing.remove(name);
        assert!(parse(&missing).is_err(), "missing {name}");
    }
    for (name, value) in [
        ("--merge-author", "Author <author@example.test>"),
        ("--merge-message", "Replacement message"),
        ("--merge-empty", "automatic"),
        ("--merge-profile", "builtin-attributes-v2"),
        ("--merge-profile", "recursive-path-merge-v1"),
        ("--merge-profile", "compact-path-merge-v1"),
        ("--merge-committer", "invalid"),
        ("--merge-timestamp", "0"),
        ("--merge-timestamp", "01700000000"),
        ("--merge-timestamp", "9223372036854775808"),
        ("--merge-upstream", "ab"),
        (
            "--merge-upstream",
            "0000000000000000000000000000000000000000",
        ),
        (
            "--merge-upstream",
            "ABABABABABABABABABABABABABABABABABABABAB",
        ),
        (
            "--merge-upstream",
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
        ),
        ("--force", "true"),
        ("--required-reviewers", "none"),
    ] {
        let mut invalid = original.clone();
        invalid.insert(name, value);
        assert!(parse(&invalid).is_err(), "{name}={value}");
    }
    let parsed = parse(&original).unwrap().unwrap();
    assert!(parsed.validate_format(GitHashAlgorithm::Sha256).is_err());
    for method in ["merge-commit", "squash"] {
        let mut changed = original.clone();
        changed.insert("--merge-method", method);
        changed.insert("--merge-author", "Author <author@example.test>");
        changed.insert("--merge-message", "Merge only");
        assert!(
            parse(&changed).is_err(),
            "replay arguments accepted by {method}"
        );
    }
}

#[test]
fn rebase_is_queue_scoped_and_keeps_existing_identity_requirements() {
    let upstream = "ab".repeat(20);
    let parsed = parse(&fields(&upstream)).unwrap().unwrap();
    let target = RefName::try_new(b"refs/heads/main").unwrap();
    assert!(parsed.validate_queue_selection(&target, true).is_ok());
    assert!(parsed.validate_queue_selection(&target, false).is_err());
    assert!(
        parsed
            .validate_queue_selection(&parsed.reference, true)
            .is_err()
    );
    assert!(parsed.validate_selection(&target, Some(7), true).is_err());
    assert!(parsed.validate_selection(&target, None, true).is_err());
    for (server, normalized) in [
        ("--workflow-merge-upstream", "--merge-upstream"),
        ("--workflow-merge-empty", "--merge-empty"),
    ] {
        assert_eq!(server_option(server), Some(normalized));
        assert!(is_option(normalized));
    }
}
