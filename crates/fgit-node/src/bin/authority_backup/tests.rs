use super::*;

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let id = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("fg-authority-command-{}-{id}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn args(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|part| (*part).to_owned()).collect()
}

#[test]
fn strict_command_grammar_requires_local_authority_and_independent_restore_pins() {
    assert!(matches!(
        parse(&args(&["export", "source", "backup", "--trusted-local"]))
            .unwrap()
            .mode,
        Mode::Export
    ));
    let hash = "ab".repeat(32);
    let restore = args(&[
        "restore",
        "backup",
        "new",
        "--destination-instance",
        "52",
        "--expected-sha256",
        &hash,
        "--trusted-local",
    ]);
    assert!(
        matches!(parse(&restore).unwrap().mode, Mode::Restore { instance, .. } if instance.raw() == 52)
    );
    for bad in [
        vec![],
        vec!["export", "source", "backup"],
        vec!["restore", "source", "backup", "--trusted-local"],
        vec![
            "export",
            "source",
            "backup",
            "--trusted-local",
            "--trusted-local",
        ],
        vec![
            "export",
            "source",
            "backup",
            "--trusted-local",
            "--destination-instance",
            "52",
        ],
        vec!["export", "", "backup", "--trusted-local"],
        vec!["export", "source", "/", "--trusted-local"],
    ] {
        assert!(parse(&args(&bad)).is_err(), "{bad:?}");
    }
    for number in ["0", "01", "-1", "+1", "1 ", "9223372036854775808"] {
        let mut bad = restore.clone();
        bad[4] = number.into();
        assert!(parse(&bad).is_err(), "{number}");
    }
}

#[test]
fn sha256_uses_the_existing_crypto_implementation_and_strict_hex_pins() {
    assert_eq!(
        hex(&sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        hex(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(digest(&hex(&sha256(b"abc"))).unwrap(), sha256(b"abc"));
    for bad in [
        String::new(),
        "a".repeat(63),
        "a".repeat(65),
        "AB".repeat(32),
        "gg".repeat(32),
    ] {
        assert!(digest(&bad).is_err());
    }
}

#[test]
fn complete_output_is_atomic_private_and_never_replaces_an_existing_file() {
    let scratch = Scratch::new();
    let destination = scratch.0.join("backup");
    publish_new(&destination, b"complete\0binary\xff").unwrap();
    assert_eq!(fs::read(&destination).unwrap(), b"complete\0binary\xff");
    assert!(publish_new(&destination, b"replacement").is_err());
    assert_eq!(fs::read(&destination).unwrap(), b"complete\0binary\xff");
    assert_eq!(
        fs::read_dir(&scratch.0).unwrap().count(),
        1,
        "no staging link leaked"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(destination).unwrap().permissions().mode() & 0o077,
            0
        );
    }
}

#[test]
fn checksum_codec_and_same_instance_refusals_precede_destination_creation() {
    let scratch = Scratch::new();
    let input = scratch.0.join("input");
    let target = scratch.0.join("new");
    fs::write(&input, b"invalid portable bytes").unwrap();
    assert!(
        restore(&input, &target, [0; 32], StoreInstanceId::from_raw(52))
            .unwrap_err()
            .contains("checksum")
    );
    assert!(!target.exists());
    assert!(
        restore(
            &input,
            &target,
            sha256(b"invalid portable bytes"),
            StoreInstanceId::from_raw(52)
        )
        .is_err()
    );
    assert!(!target.exists());
    let bundle = ExportBundle {
        schema_version: 1,
        instance: 52,
        bodies: Vec::new(),
        head: None,
        issuance: Vec::new(),
    };
    let encoded = export_bundle(&bundle).unwrap();
    fs::write(&input, &encoded).unwrap();
    assert!(
        restore(
            &input,
            &target,
            sha256(&encoded),
            StoreInstanceId::from_raw(52)
        )
        .unwrap_err()
        .contains("instance")
    );
    assert!(!target.exists());
}

#[test]
fn missing_empty_oversized_and_symlink_inputs_are_not_read_as_backups() {
    let scratch = Scratch::new();
    let input = scratch.0.join("input");
    assert!(read_backup(&input).is_err());
    let file = File::create(&input).unwrap();
    assert!(read_backup(&input).is_err());
    file.set_len(MAX_BYTES as u64 + 1).unwrap();
    assert!(read_backup(&input).unwrap_err().contains("limit"));
    drop(file);
    fs::write(&input, b"x").unwrap();
    assert_eq!(read_backup(&input).unwrap(), b"x");
    #[cfg(unix)]
    {
        let link = scratch.0.join("link");
        std::os::unix::fs::symlink(&input, &link).unwrap();
        assert!(read_backup(&link).is_err());
        assert!(publish_new(&link, b"overwrite").is_err());
        assert_eq!(fs::read(&input).unwrap(), b"x");
    }
}

#[test]
fn diagnostic_strings_escape_terminal_controls_and_receipt_failure_is_not_success() {
    assert_eq!(quote("x\n\u{202e}\"\\"), "\"x\\u000a\\u202e\\\"\\\\\"");
    struct Broken;
    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
    }
    assert!(run(&args(&["--help"]), &mut Broken).is_err());
    assert!(USAGE.contains("NOT backed up or restored"));
    assert!(USAGE.contains("not evidence of success or non-commit"));
}

#[test]
fn operator_deadline_refuses_expired_exports_and_restores_without_partial_output_and_permits_bounded_twins()
 {
    let scratch = Scratch::new();
    let source_db = scratch.0.join("source-authority.fsqlite");
    with_store(
        &source_db,
        StoreInstanceId::from_raw(17),
        false,
        |_runtime, _store, _cx| Ok(()),
    )
    .unwrap();
    let source = source_db.to_string_lossy().into_owned();

    // 1. Single-head export: 0 ns and 1 ns fail before creating destination; 60 s twin succeeds.
    let expired_v1 = scratch.0.join("expired-v1.bak");
    let expired_v1_str = expired_v1.to_string_lossy().into_owned();
    let export_v1_args = args(&["export", &source, &expired_v1_str, "--trusted-local"]);
    let mut out = Vec::new();
    assert!(run_with_timeout(&export_v1_args, &mut out, Some(Duration::ZERO)).is_err());
    assert!(!expired_v1.exists());
    let err = run_with_timeout(&export_v1_args, &mut out, Some(Duration::from_nanos(1)))
        .expect_err("1 ns operator deadline must refuse single-head authority export");
    assert!(
        err.contains("ResourceBudgetExceeded"),
        "unexpected error: {err}"
    );
    assert!(
        !expired_v1.exists(),
        "expired export must not create destination file"
    );

    let good_v1 = scratch.0.join("good-v1.bak");
    let good_v1_str = good_v1.to_string_lossy().into_owned();
    let mut receipt_v1 = Vec::new();
    run_with_timeout(
        &args(&["export", &source, &good_v1_str, "--trusted-local"]),
        &mut receipt_v1,
        Some(Duration::from_secs(60)),
    )
    .expect("generous 60s operator deadline must permit single-head export");
    assert!(good_v1.is_file());
    let receipt_v1_text = String::from_utf8(receipt_v1).unwrap();
    assert!(receipt_v1_text.contains("\"type\":\"authority_backup_export\""));
    let v1_hash = hex(&sha256(&fs::read(&good_v1).unwrap()));

    // 2. Single-head restore: 1 ns fails before creating destination directory; 60 s twin succeeds.
    let expired_restore_v1 = scratch.0.join("expired-restore-v1");
    let expired_restore_v1_str = expired_restore_v1.to_string_lossy().into_owned();
    let err = run_with_timeout(
        &args(&[
            "restore",
            &good_v1_str,
            &expired_restore_v1_str,
            "--trusted-local",
            "--expected-sha256",
            &v1_hash,
            "--destination-instance",
            "18",
        ]),
        &mut Vec::new(),
        Some(Duration::from_nanos(1)),
    )
    .expect_err("1 ns operator deadline must refuse single-head restore");
    assert!(
        err.contains("ResourceBudgetExceeded"),
        "unexpected error: {err}"
    );
    assert!(
        !expired_restore_v1.exists(),
        "expired restore must not create destination directory"
    );

    let good_restore_v1 = scratch.0.join("good-restore-v1");
    let good_restore_v1_str = good_restore_v1.to_string_lossy().into_owned();
    let mut restore_v1_receipt = Vec::new();
    run_with_timeout(
        &args(&[
            "restore",
            &good_v1_str,
            &good_restore_v1_str,
            "--trusted-local",
            "--expected-sha256",
            &v1_hash,
            "--destination-instance",
            "18",
        ]),
        &mut restore_v1_receipt,
        Some(Duration::from_secs(60)),
    )
    .expect("generous 60s operator deadline must permit single-head restore");
    assert!(good_restore_v1.join("authority.fsqlite").is_file());

    // 3. All-heads export & restore: 1 ns fails with zero partial artifacts; 60 s twin succeeds.
    let expired_v2 = scratch.0.join("expired-v2.bak");
    let expired_v2_str = expired_v2.to_string_lossy().into_owned();
    let err = run_with_timeout(
        &args(&[
            "export",
            &source,
            &expired_v2_str,
            "--trusted-local",
            "--all-heads",
        ]),
        &mut Vec::new(),
        Some(Duration::from_nanos(1)),
    )
    .expect_err("1 ns operator deadline must refuse --all-heads export");
    assert!(
        err.contains("ResourceBudgetExceeded"),
        "unexpected error: {err}"
    );
    assert!(!expired_v2.exists());

    let good_v2 = scratch.0.join("good-v2.bak");
    let good_v2_str = good_v2.to_string_lossy().into_owned();
    let mut receipt_v2 = Vec::new();
    run_with_timeout(
        &args(&[
            "export",
            &source,
            &good_v2_str,
            "--trusted-local",
            "--all-heads",
        ]),
        &mut receipt_v2,
        Some(Duration::from_secs(60)),
    )
    .expect("generous 60s operator deadline must permit --all-heads export");
    assert!(good_v2.is_file());
    let v2_hash = hex(&sha256(&fs::read(&good_v2).unwrap()));

    let expired_restore_v2 = scratch.0.join("expired-restore-v2");
    let expired_restore_v2_str = expired_restore_v2.to_string_lossy().into_owned();
    let err = run_with_timeout(
        &args(&[
            "restore",
            &good_v2_str,
            &expired_restore_v2_str,
            "--trusted-local",
            "--expected-sha256",
            &v2_hash,
            "--destination-instance",
            "19",
            "--all-heads",
        ]),
        &mut Vec::new(),
        Some(Duration::from_nanos(1)),
    )
    .expect_err("1 ns operator deadline must refuse --all-heads restore");
    assert!(
        err.contains("ResourceBudgetExceeded"),
        "unexpected error: {err}"
    );
    assert!(
        !expired_restore_v2.exists(),
        "expired --all-heads restore must not create destination directory"
    );

    let good_restore_v2 = scratch.0.join("good-restore-v2");
    let good_restore_v2_str = good_restore_v2.to_string_lossy().into_owned();
    let mut restore_v2_receipt = Vec::new();
    run_with_timeout(
        &args(&[
            "restore",
            &good_v2_str,
            &good_restore_v2_str,
            "--trusted-local",
            "--expected-sha256",
            &v2_hash,
            "--destination-instance",
            "19",
            "--all-heads",
        ]),
        &mut restore_v2_receipt,
        Some(Duration::from_secs(60)),
    )
    .expect("generous 60s operator deadline must permit --all-heads restore");
    assert!(good_restore_v2.join("authority.fsqlite").is_file());
}
