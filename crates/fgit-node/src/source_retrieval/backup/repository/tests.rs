use super::*;
use fgit_authority::{AuthorityVersionToken, HeadGeneration, HeadKey};
use fgit_authority_fsqlite::{ExportedHead, ExportedIssuance, SCHEMA_VERSION};

fn args(extra: &[&str]) -> Vec<String> {
    [
        "export",
        "/unused",
        "/unused.backup",
        "11111111111111111111111111111111",
        "22222222222222222222222222222222",
        "--trusted-local",
    ]
    .into_iter()
    .chain(extra.iter().copied())
    .map(str::to_owned)
    .collect()
}
#[test]
fn export_requires_explicit_authorization_and_unambiguous_bounded_options() {
    assert_eq!(parse(&args(&[])).unwrap().format, GitHashAlgorithm::Sha1);
    assert_eq!(
        parse(&args(&["--object-format", "sha256"])).unwrap().format,
        GitHashAlgorithm::Sha256
    );
    let mut untrusted = args(&[]);
    untrusted.pop();
    assert!(parse(&untrusted).is_err());
    for extra in [
        vec!["--trusted-local"],
        vec!["--object-format"],
        vec!["--object-format", "md5"],
        vec!["--unknown", "x"],
        vec!["--object-format", "sha1", "--object-format", "sha256"],
    ] {
        assert!(parse(&args(&extra)).is_err());
    }
    let mut invalid = args(&[]);
    invalid[1] = "x".repeat(8193);
    assert!(parse(&invalid).is_err());
    assert!(parse(&[]).is_err());
}

#[test]
fn export_lfs_pair_is_explicit_and_donor_separation_is_not_bypassed() {
    assert!(parse(&args(&[])).unwrap().lfs.is_none());
    let options = parse(&args(&[
        "--lfs-root",
        "/custody",
        "--lfs-output",
        "/companion.fglf",
    ]))
    .unwrap();
    let companion = options.lfs.unwrap();
    assert_eq!(companion.root, PathBuf::from("/custody"));
    assert_eq!(companion.output, PathBuf::from("/companion.fglf"));
    for extra in [
        vec!["--lfs-root", "/custody"],
        vec!["--lfs-output", "/companion.fglf"],
        vec!["--lfs-root", "", "--lfs-output", "/companion.fglf"],
        vec!["--lfs-root", "/custody", "--lfs-output", "/"],
        vec![
            "--lfs-root",
            "/custody",
            "--lfs-output",
            "/companion.fglf",
            "--lfs-root",
            "/other",
        ],
    ] {
        assert!(parse(&args(&extra)).is_err(), "{extra:?}");
    }
    // Paired donor-assisted + LFS companion export is permitted when both flag
    // families are complete, and rejected when either side is partial.
    let combined = parse(&args(&[
        "--lfs-root",
        "/custody",
        "--lfs-output",
        "/companion.fglf",
        "--donor-backup",
        "/donor.fg",
        "--donor-sha256",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "--donor-scratch",
        "/donor-check",
        "--donor-verification-instance",
        "993",
    ]))
    .expect("complete donor + LFS export options parse cleanly");
    let combined_lfs = combined.lfs.expect("paired LFS options");
    assert_eq!(combined_lfs.root, PathBuf::from("/custody"));
    assert_eq!(combined_lfs.output, PathBuf::from("/companion.fglf"));
    let combined_donor = combined.donor.expect("paired donor options");
    let donor_debug = format!("{combined_donor:?}");
    assert!(donor_debug.contains("/donor.fg"), "{donor_debug}");
    assert!(donor_debug.contains("993"), "{donor_debug}");
    assert!(
        parse(&args(&[
            "--lfs-root",
            "/custody",
            "--donor-backup",
            "/donor.fg",
            "--donor-sha256",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--donor-scratch",
            "/donor-check",
            "--donor-verification-instance",
            "993",
        ]))
        .is_err()
    );
}
#[test]
fn snapshot_join_checks_key_token_generation_and_exact_bytes_separately() {
    let token = AuthorityVersionToken::from_opaque_bytes([7; 16]);
    let receipt = HeadReadReceipt::new(
        HeadKey::new(b"key".to_vec()).unwrap(),
        token,
        HeadGeneration::FIRST,
        b"original".to_vec(),
    );
    let head = ExportedHead {
        key: b"key".to_vec(),
        token: token.to_opaque_bytes().to_vec(),
        generation: 1,
        body: b"original".to_vec(),
    };
    let bundle = ExportBundle {
        schema_version: SCHEMA_VERSION,
        instance: 1,
        bodies: vec![],
        head: Some(head.clone()),
        issuance: vec![ExportedIssuance {
            token: head.token.clone(),
            sequence: 1,
            head_key: head.key.clone(),
            generation: 1,
            body: head.body,
        }],
    };
    assert!(matches_head(&bundle, &receipt));
    for field in 0..4 {
        let mut changed = bundle.clone();
        let head = changed.head.as_mut().unwrap();
        match field {
            0 => head.key.push(0),
            1 => head.token[0] ^= 1,
            2 => head.generation += 1,
            _ => head.body.push(0),
        }
        assert!(!matches_head(&changed, &receipt), "field {field}");
    }
    let mut missing = bundle;
    missing.head = None;
    assert!(!matches_head(&missing, &receipt));
}
#[test]
fn export_profile_controls_total_bytes_without_widening_per_object_or_graph_limits() {
    let options = parse(&args(&[
        "--object-format",
        "sha256",
        "--max-archive-bytes",
        "2147483648",
        "--timeout-secs",
        "900",
    ]))
    .unwrap();
    assert_eq!(options.profile.transfer.max_archive_bytes, 2 << 30);
    assert_eq!(options.profile.timeout.as_secs(), 900);
    let graph = limits(options.profile.transfer);
    assert_eq!(graph.max_payload_bytes, 2 << 30);
    assert_eq!(graph.max_object_bytes, 32 * 1024 * 1024);
    assert_eq!(graph.max_objects, 100_000);
    assert_eq!(graph.max_edges, fgit_git_object::MAX_GRAPH_EDGES);
    assert!(
        parse(&args(&[
            "--max-archive-bytes",
            "1",
            "--max-archive-bytes",
            "2"
        ]))
        .is_err()
    );
}

#[test]
fn export_profile_accepts_explicit_independent_blob_and_inventory_budgets() {
    let defaults = parse(&args(&[])).unwrap();
    assert_eq!(defaults.profile.transfer.max_blob_bytes, 32 * 1024 * 1024);
    assert_eq!(defaults.profile.transfer.max_objects, 100_000);
    let options = parse(&args(&[
        "--object-format",
        "sha256",
        "--max-archive-bytes",
        "2147483648",
        "--max-blob-bytes",
        "536870912",
        "--max-objects",
        "1000000",
        "--timeout-secs",
        "900",
    ]))
    .unwrap();
    assert_eq!(options.format, GitHashAlgorithm::Sha256);
    assert_eq!(options.profile.transfer.max_blob_bytes, 512 * 1024 * 1024);
    assert_eq!(options.profile.transfer.max_archive_bytes, 2 << 30);
    assert_eq!(options.profile.transfer.max_objects, 1_000_000);
    assert_eq!(options.profile.timeout.as_secs(), 900);
    let graph = limits(options.profile.transfer);
    assert_eq!(graph.max_object_bytes, 32 * 1024 * 1024);
    assert_eq!(graph.max_objects, 1_000_000);
    assert_eq!(graph.max_references, 100_000);
    assert_eq!(graph.max_edges, fgit_git_object::MAX_GRAPH_EDGES);
    assert_eq!(graph.max_payload_bytes, 2 << 30);
    for extra in [
        vec!["--max-blob-bytes"],
        vec!["--max-blob-bytes", "0"],
        vec!["--max-blob-bytes", "033554432"],
        vec!["--max-blob-bytes", "1099511627777"],
        vec!["--max-objects"],
        vec!["--max-objects", "0"],
        vec!["--max-objects", "0100000"],
        vec!["--max-objects", "1000001"],
        vec!["--max-objects", "100000", "--max-objects", "200000"],
        vec![
            "--max-blob-bytes",
            "33554432",
            "--max-blob-bytes",
            "67108864",
        ],
    ] {
        assert!(parse(&args(&extra)).is_err(), "{extra:?}");
    }
    assert_eq!(
        parse(&args(&["--max-blob-bytes", "1"]))
            .unwrap()
            .profile
            .transfer
            .max_blob_bytes,
        1
    );
}
