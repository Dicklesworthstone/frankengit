//! Attest the same two external payloads used by the native scrub fixture.
use super::*;
use std::os::unix::fs::PermissionsExt;

// Public RFC 8032 test vector, also used by the native signed-recovery tests.
const PRIVATE: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIJ1hsZ3v/VpguoRK9JLsLMREScVpezJpGXA7rAMcrn9g\n-----END PRIVATE KEY-----\n";
const PUBLIC: &str = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=\n-----END PUBLIC KEY-----\n";

#[test]
fn paired_attestation_requires_the_exact_companion_before_signing_in_both_formats() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let fixture = Fixture::new(format);
        fixture.retain_payloads();
        let custody = fixture.root.join("lfs");
        let companion = fixture.root.join("source.fglf");
        let exported = json::parse(&checked(
            fixture.fg(&[
                "backup",
                "export",
                "node",
                "source.fgit",
                TENANT,
                REPOSITORY,
                "--trusted-local",
                "--object-format",
                format.as_str(),
                "--lfs-root",
                custody.to_str().unwrap(),
                "--lfs-output",
                companion.to_str().unwrap(),
            ]),
            0,
        ))
        .unwrap();
        let exported = exported.object().unwrap();
        let pin = exported["lfs_companion"].object().unwrap()["sha256"]
            .text()
            .unwrap();
        let source_pin = exported["sha256"].text().unwrap();
        let incarnation = exported["incarnation_id"].text().unwrap();
        let generation = exported["head_generation"].unsigned().unwrap().to_string();
        fs::remove_dir_all(&custody).unwrap();
        fs::remove_dir_all(fixture.root.join("source.git")).unwrap();
        fs::remove_dir_all(fixture.root.join("node")).unwrap();

        let mut args = vec![
            "backup",
            "attest",
            "source.fgit",
            "approval.json",
            "scratch",
            "--trusted-local",
            "--expected-sha256",
            source_pin,
            "--private-key",
            "private.pem",
            "--tenant-id",
            TENANT,
            "--repository-id",
            REPOSITORY,
            "--incarnation-id",
            incarnation,
            "--object-format",
            format.as_str(),
            "--head-generation",
            &generation,
            "--verification-instance",
            "990",
            "--lfs-archive",
            companion.to_str().unwrap(),
            "--expected-lfs-sha256",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ];
        // The signing key does not exist. The failure must be the companion check.
        let refused = fixture.fg(&args);
        assert_eq!(refused.status.code(), Some(2));
        assert!(refused.stdout.is_empty());
        let error = json::parse(&refused.stderr).unwrap();
        let reason = error.object().unwrap()["error"].text().unwrap();
        assert!(
            reason.contains("Digest") || reason.contains("digest") || reason.contains("checksum"),
            "{reason}"
        );
        assert!(!fixture.root.join("approval.json").exists());
        assert!(!fixture.root.join("scratch").exists());

        *args.last_mut().unwrap() = pin;
        let key = fixture.root.join("private.pem");
        fs::write(&key, PRIVATE).unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(fixture.root.join("public.pem"), PUBLIC).unwrap();
        let created = json::parse(&checked(fixture.fg(&args), 0)).unwrap();
        let created = created.object().unwrap();
        assert_eq!(created["lfs_payloads_verified"], Value::Bool(true));
        assert_eq!(created["lfs_companion_signed"], Value::Bool(false));
        assert_eq!(created["lfs_companion"], exported["lfs_companion"]);
        assert_eq!(
            created["lfs_companion"].object().unwrap()["objects"].unsigned(),
            Some(2)
        );
        assert!(
            !created["statement"]
                .object()
                .unwrap()
                .contains_key("lfs_companion")
        );
        assert!(!fixture.root.join("scratch").exists());

        let verified = json::parse(&checked(
            fixture.fg(&[
                "backup",
                "verify",
                "source.fgit",
                "verify",
                "--trusted-local",
                "--expected-sha256",
                source_pin,
                "--verification-instance",
                "991",
                "--approval",
                "approval.json",
                "--trust-key",
                "public.pem",
                "--tenant-id",
                TENANT,
                "--repository-id",
                REPOSITORY,
                "--incarnation-id",
                incarnation,
                "--object-format",
                format.as_str(),
                "--minimum-head-generation",
                &generation,
                "--lfs-archive",
                companion.to_str().unwrap(),
                "--expected-lfs-sha256",
                pin,
            ]),
            0,
        ))
        .unwrap();
        let verified = verified.object().unwrap();
        assert_eq!(verified["signature_verified"], Value::Bool(true));
        assert_eq!(verified["lfs_companion"], exported["lfs_companion"]);
    }
}
