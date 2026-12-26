use super::*;

fn args(extra: &[&str]) -> Vec<String> {
    [
        "/unused-node",
        "11111111111111111111111111111111",
        "22222222222222222222222222222222",
        "--trusted-local",
        "--lfs-root",
        "/unused-lfs",
    ]
    .into_iter()
    .chain(extra.iter().copied())
    .map(str::to_owned)
    .collect()
}

#[test]
fn lfs_scrub_requires_explicit_authorization_and_custody_without_native_paging_options() {
    let defaults = parse(&args(&[])).unwrap();
    assert_eq!(defaults.query.max_lfs_objects, 4096);
    assert_eq!(defaults.query.max_lfs_object_bytes, 512 * MIB);
    assert_eq!(defaults.object_bytes, 32 * MIB);
    assert_eq!(defaults.query.max_native_payload_bytes, 4 * 1024 * MIB);
    let mut untrusted = args(&[]);
    untrusted.retain(|argument| argument != "--trusted-local");
    assert!(parse(&untrusted).unwrap_err().contains("--trusted-local"));
    let mut no_custody = args(&[]);
    no_custody.truncate(4);
    assert!(parse(&no_custody).is_err());
    for flags in [
        vec!["--all"],
        vec!["--resume-after", "a"],
        vec!["--max-page-objects", "1"],
        vec!["--repair", "yes"],
        vec!["--lfs-root", ""],
    ] {
        assert!(parse(&args(&flags)).is_err(), "{flags:?}");
    }
}

#[test]
fn lfs_scrub_preserves_snapshot_fences_and_independent_limits() {
    let head = format!("alg:1:{}", "ab".repeat(32));
    let options = parse(&args(&[
        "--object-format",
        "sha256",
        "--expected-head",
        &head,
        "--expected-generation",
        "7",
        "--max-selected-objects",
        "4",
        "--max-lfs-objects",
        "3",
        "--max-findings",
        "2",
        "--max-native-bytes",
        "2048",
        "--max-object-bytes",
        "1024",
        "--max-lfs-object-bytes",
        "128",
        "--max-lfs-bytes",
        "256",
        "--timeout-secs",
        "9",
    ]))
    .unwrap();
    assert_eq!(options.format, GitHashAlgorithm::Sha256);
    assert_eq!(head_token(options.query.expected_head.unwrap()), head);
    assert_eq!(options.query.expected_generation.unwrap().get(), 7);
    assert_eq!(options.query.max_selected_objects, 4);
    assert_eq!(options.query.max_lfs_objects, 3);
    assert_eq!(options.query.max_findings, 2);
    assert_eq!(options.query.max_native_payload_bytes, 2048);
    assert_eq!(options.object_bytes, 1024);
    assert_eq!(options.query.max_lfs_object_bytes, 128);
    assert_eq!(options.query.max_lfs_payload_bytes, 256);
    assert_eq!(options.query.timeout, Duration::from_secs(9));
}

#[test]
fn lfs_scrub_refuses_unbounded_duplicate_and_malformed_inputs() {
    for (flag, maximum) in [
        ("--max-selected-objects", 1_000_000),
        ("--max-lfs-objects", 1_000_000),
        ("--max-findings", 1000),
        ("--max-native-bytes", MAX_BYTES),
        ("--max-object-bytes", MAX_BYTES),
        ("--max-lfs-object-bytes", MAX_OBJECT_BYTES),
        ("--max-lfs-bytes", MAX_BYTES),
        ("--timeout-secs", 86_400),
    ] {
        for value in [
            "0".to_owned(),
            "-1".into(),
            "1.5".into(),
            (maximum + 1).to_string(),
            "18446744073709551616".into(),
        ] {
            assert!(parse(&args(&[flag, &value])).is_err(), "{flag} {value}");
        }
    }
    for flags in [
        vec!["--trusted-local"],
        vec!["--lfs-root", "/other"],
        vec!["--timeout-secs"],
        vec!["--object-format", "sha512"],
        vec!["--expected-head", "unqualified"],
    ] {
        assert!(parse(&args(&flags)).is_err(), "{flags:?}");
    }
    let mut long = args(&[]);
    long[0] = "x".repeat(8193);
    assert!(parse(&long).is_err());
    assert!(parse(&[]).is_err());
}
