use super::*;
fn args(operation: &str) -> Vec<String> {
    [
        operation,
        "/unopened/artifacts",
        &"1".repeat(32),
        &"2".repeat(32),
        &"3".repeat(32),
        "--trusted-local",
        "--trust-domain",
        "build",
    ]
    .iter()
    .map(|s| (*s).into())
    .collect()
}
fn put() -> Vec<String> {
    let mut values = args("put");
    values.extend(
        [
            "--source",
            "/unopened/input",
            "--payload-sha256",
            &"a".repeat(64),
            "--payload-bytes",
            "0",
            "--kind",
            "ci_artifact",
            "--media-type",
            "application/octet-stream",
        ]
        .iter()
        .map(|s| (*s).into()),
    );
    values
}
#[test]
fn artifact_options_bind_exact_identity_before_storage() {
    let values = put();
    let parsed = options::parse(&values).unwrap();
    let options::Selection::Put { identity, .. } = parsed.selection else {
        panic!()
    };
    let mut pinned = values.clone();
    pinned.extend(["--expected-id".into(), output::hash(identity.artifact_id())]);
    assert!(options::parse(&pinned).is_ok());
    *pinned.last_mut().unwrap() = "b".repeat(64);
    assert!(options::parse(&pinned).is_err());
    for kind in [
        "ci_artifact",
        "build_log",
        "release_asset",
        "sbom",
        "signature",
        "provenance",
        "git_lfs",
    ] {
        let mut variant = values.clone();
        let index = variant.iter().position(|s| s == "--kind").unwrap() + 1;
        variant[index] = kind.into();
        assert!(options::parse(&variant).is_ok());
    }
}
#[test]
fn artifact_options_refuse_ambiguous_unbounded_and_cross_operation_inputs() {
    let values = put();
    for (flag, value) in [
        ("--payload-bytes", "01"),
        ("--payload-bytes", "67108865"),
        ("--source", "/a/../b"),
        ("--source", "/a//b"),
        ("--source", "/a/./b"),
        ("--source", "relative"),
        ("--kind", "unknown"),
        ("--trust-domain", "../other"),
        ("--payload-sha256", "ABC"),
        ("--media-type", "bad\nheader"),
    ] {
        let mut invalid = values.clone();
        let index = invalid.iter().position(|s| s == flag).unwrap() + 1;
        invalid[index] = value.into();
        assert!(options::parse(&invalid).is_err(), "{flag} {value}");
    }
    let mut missing = values.clone();
    missing.retain(|s| s != "--trusted-local");
    assert!(options::parse(&missing).is_err());
    for suffix in [
        vec!["--trusted-local"],
        vec!["--id", "bad"],
        vec!["--ttl-secs", "0"],
        vec!["--max-payload-mib", "513"],
    ] {
        let mut invalid = values.clone();
        invalid.extend(suffix.into_iter().map(String::from));
        assert!(options::parse(&invalid).is_err());
    }
    let mut read = args("inspect");
    read.extend(["--id".into(), "a".repeat(64)]);
    assert!(options::parse(&read).is_ok());
    read.extend(["--source".into(), "/input".into()]);
    assert!(options::parse(&read).is_err());
    let mut export = args("export");
    export.extend(["--id".into(), "a".repeat(64)]);
    assert!(options::parse(&export).is_err());
    export.extend(["--output".into(), "/new/file".into()]);
    assert!(options::parse(&export).is_ok());
    let mut quarantine = args("quarantine-output-store");
    let parsed = options::parse(&quarantine).unwrap();
    assert!(matches!(
        parsed.selection,
        options::Selection::QuarantineOutputStore
    ));
    for extra in [
        vec!["--id", &"a".repeat(64)],
        vec!["--max-payload-mib", "16"],
    ] {
        let mut invalid = quarantine.clone();
        invalid.extend(extra.into_iter().map(str::to_owned));
        assert!(options::parse(&invalid).is_err());
    }
    quarantine.retain(|s| s != "--trusted-local");
    assert!(options::parse(&quarantine).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn artifact_cli_quarantine_output_store_moves_damaged_dir_aside_without_deleting() {
    use std::os::unix::fs::DirBuilderExt;
    let base = std::env::temp_dir().join(format!(
        "fg-cli-quarantine-output-store-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&base)
        .unwrap();
    let mut values = args("quarantine-output-store");
    values[1] = base.to_string_lossy().into_owned();
    let parsed = options::parse(&values).unwrap();
    let scope = fgit_node::output_store_scope(
        parsed.tenant,
        parsed.repository,
        parsed.incarnation,
        &parsed.trust,
    );
    let store_dir = fgit_node::output_store_directory(&base, scope);

    // Absent store reports disposition=absent cleanly.
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = execute::run(
        &parsed,
        std::time::Duration::from_secs(30),
        &|| true,
        &mut out,
        &mut err,
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    let absent_json = String::from_utf8(out).unwrap();
    assert!(absent_json.contains("\"disposition\":\"absent\""));
    assert!(absent_json.contains("\"quarantined_directory_hex\":null"));

    // Populated damaged store is renamed aside intact without deleting any file.
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&store_dir)
        .unwrap();
    std::fs::write(store_dir.join("custody.fgos"), b"corrupt-bytes").unwrap();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = execute::run(
        &parsed,
        std::time::Duration::from_secs(30),
        &|| true,
        &mut out,
        &mut err,
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    let moved_json = String::from_utf8(out).unwrap();
    assert!(moved_json.contains("\"disposition\":\"quarantined\""));
    assert!(moved_json.contains("\"evidence_deleted\":false"));
    assert!(!store_dir.exists());
    let moved: Vec<_> = std::fs::read_dir(&base)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.contains(".quarantined-"))
        })
        .collect();
    assert_eq!(moved.len(), 1);
    assert_eq!(
        std::fs::read(moved[0].join("custody.fgos")).unwrap(),
        b"corrupt-bytes"
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(target_os = "linux")]
#[test]
fn output_store_busy_lock_is_reported_distinctly_from_corrupt_encoding() {
    use fgit_object_fabric::artifact::storage::ArtifactStorageError;
    use fgit_runner::output_store::OutputStoreRefusal;
    assert!(matches!(
        execute::map_output_store_refusal(OutputStoreRefusal::LockUnavailable),
        ArtifactStorageError::Io {
            kind: std::io::ErrorKind::WouldBlock,
            ..
        }
    ));
    assert!(matches!(
        execute::map_output_store_refusal(OutputStoreRefusal::CorruptJournal),
        ArtifactStorageError::InvalidEncoding
    ));
    assert!(matches!(
        execute::map_output_store_refusal(OutputStoreRefusal::Cancelled),
        ArtifactStorageError::Cancelled
    ));
}
#[test]
fn artifact_output_failure_keeps_completed_receipt() {
    struct Broken(bool);
    impl std::io::Write for Broken {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.0 {
                Ok(bytes.len())
            } else {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
    }
    for flush in [false, true] {
        let mut errors = Vec::new();
        assert_eq!(
            output::completed(
                &mut Broken(flush),
                &mut errors,
                "{\"artifact_id\":\"original\"}"
            ),
            4
        );
        let text = String::from_utf8(errors).unwrap();
        assert!(text.contains("\"retained_result\":{\"artifact_id\":\"original\"}"));
    }
}

#[cfg(unix)]
mod storage;
