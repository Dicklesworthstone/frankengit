use super::*;

fn arguments(extra: &[String]) -> Vec<String> {
    [
        "node",
        "11111111111111111111111111111111",
        "22222222222222222222222222222222",
        "33333333333333333333333333333333",
        "private-retry-key",
        "source",
    ]
    .into_iter()
    .map(str::to_owned)
    .chain(extra.iter().cloned())
    .collect()
}

#[test]
fn mapped_import_retains_original_scope_and_sorts_independent_destination_leases() {
    let old = "a".repeat(40);
    let options = parse(&arguments(&[
        "--json".into(),
        "--map".into(),
        "refs/heads/topic".into(),
        "refs/remotes/origin/topic".into(),
        old.clone(),
        "--timeout-secs".into(),
        "60".into(),
        "--map".into(),
        "refs/tags/v1".into(),
        "refs/tags/v1".into(),
        "absent".into(),
        "--max-expanded-mib".into(),
        "2048".into(),
    ]))
    .unwrap();
    assert_eq!(options.key, b"private-retry-key");
    assert_eq!(options.source, PathBuf::from("source"));
    assert_eq!(options.maximum_bytes, Some(2048 * 1024 * 1024));
    assert_eq!(options.timeout.unwrap().duration(), Duration::from_secs(60));
    assert!(options.json);
    assert_eq!(options.mappings.len(), 2);
    assert_eq!(
        options.mappings[0].destination.as_bytes(),
        b"refs/remotes/origin/topic"
    );
    assert_eq!(options.mappings[0].expected_old.unwrap().to_string(), old);
    assert_eq!(options.mappings[1].expected_old, None);
    let original = parse(&arguments(&[])).unwrap();
    assert!(original.mappings.is_empty());
    assert!(!original.force);
    assert!(!options.force);
}

#[test]
fn incomplete_mappings_and_implicit_mutation_options_fail_the_real_command_parser() {
    for extra in [
        vec!["--map"],
        vec!["--map", "refs/heads/main", "refs/remotes/origin/main"],
        vec!["--force"],
        vec!["--prune"],
        vec![
            "--map",
            "refs/heads/main",
            "refs/heads/a",
            "absent",
            "--map",
            "refs/heads/other",
            "refs/heads/a",
            "absent",
        ],
    ] {
        assert!(
            parse(&arguments(
                &extra.into_iter().map(str::to_owned).collect::<Vec<_>>()
            ))
            .is_err()
        );
    }
}

#[test]
fn force_is_an_explicit_mapped_policy_and_never_supplies_an_old_tip() {
    let old = "a".repeat(40);
    let extra = [
        "--force".to_owned(),
        "--map".into(),
        "refs/heads/main".into(),
        "refs/remotes/origin/main".into(),
        old.clone(),
    ];
    let options = parse(&arguments(&extra)).unwrap();
    assert!(options.force);
    assert_eq!(options.mappings[0].expected_old.unwrap().to_string(), old);
    let mut duplicate = extra.to_vec();
    duplicate.push("--force".into());
    assert!(
        parse(&arguments(&duplicate))
            .unwrap_err()
            .contains("duplicate --force")
    );
    let mut missing_old = extra.to_vec();
    missing_old.pop();
    assert!(parse(&arguments(&missing_old)).is_err());
}

#[test]
fn prune_requires_mappings_and_uses_the_fast_forward_update_policy() {
    let args = arguments(&[
        "--map".into(),
        "refs/heads/topic".into(),
        "refs/remotes/origin/topic".into(),
        "a".repeat(40),
        "--prune".into(),
    ]);
    let options = parse(&args).unwrap();
    assert!(options.prune);
    assert!(!options.force);
    let mut duplicate = args.clone();
    duplicate.push("--prune".into());
    assert!(parse(&duplicate).is_err());

    let mut combined = args;
    combined.push("--force".into());
    let options = parse(&combined).unwrap();
    assert!(options.prune && options.force);
    assert_eq!(
        options.mappings[0].expected_old.unwrap().to_string(),
        "a".repeat(40)
    );
}
