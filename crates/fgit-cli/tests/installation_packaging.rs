#![forbid(unsafe_code)]

//! Paired passing/failing tests for single-node packaging (`frankengit-epic-zy8q.57`):
//! - Signed release-candidate manifest verification via `fgit-release` (AC2)
//! - First-run one-time setup token lifecycle: first claim, reuse, expiry, tampering (AC3)
//! - All 7 operational `fg doctor --installation` checks with passing & failing twins (AC4)
//! - Shipping config template validation via the real HTTP catalog parser.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_cli::entitlement::{inspect_installation_dir, run_installation_doctor};
use fgit_cli::http_catalog::parse_http_catalog;
use fgit_cli::installation_doctor::DoctorCheckStatus;
use fgit_cli::release_rc_commands::{run_release, verify_binary_against_signed_manifest};
use fgit_cli::setup_commands::{SetupInitOptions, setup_claim, setup_init};
use fgit_identity::entitlement::SupportEntitlementVerifier;
use fgit_node::{NodeConfig, OneNode};
use fgit_types::{GitHashAlgorithm, PrincipalId};

static SEQ: AtomicU64 = AtomicU64::new(0);

const BASE_NOW: u64 = 1_800_000_000;
const TEST_COMMIT_SHA1: &str = "5e9959f2ad60cba83b1c67dc65db19c34dda83e8";

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "fg-install-pkg-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn write_file(&self, rel: &str, bytes: &[u8], mode: u32) -> PathBuf {
        let path = self.0.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        }
        #[cfg(not(unix))]
        let _ = mode;
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_test_release_key(scratch: &Scratch, name: &str, seed_hex: &str) -> PathBuf {
    let body =
        format!("FGIT_RELEASE_KEY_V1\npurpose=package-release\nepoch=1\nroot-secret={seed_hex}\n");
    scratch.write_file(name, body.as_bytes(), 0o600)
}

fn sign_test_binary(scratch: &Scratch, binary_bytes: &[u8]) -> (PathBuf, PathBuf, PathBuf) {
    let key_file = write_test_release_key(scratch, "rc-test.key", &"42".repeat(32));
    let bin_file = scratch.write_file("bin/fg", binary_bytes, 0o755);
    let manifest_file = scratch.0.join("release/manifest.signed");
    let pubkey_file = scratch.0.join("release/rc-test.pub");
    let code = run_release(&[
        "rc-manifest".into(),
        "sign".into(),
        "--key-file".into(),
        key_file.display().to_string(),
        "--source-commit".into(),
        TEST_COMMIT_SHA1.into(),
        "--target".into(),
        "x86_64-unknown-linux-gnu".into(),
        "--toolchain".into(),
        "nightly-2026-08-31".into(),
        "--output".into(),
        manifest_file.display().to_string(),
        "--pubkey-output".into(),
        pubkey_file.display().to_string(),
        "--asset".into(),
        format!("fg={}", bin_file.display()),
    ])
    .unwrap();
    assert_eq!(code, 0);
    (bin_file, manifest_file, pubkey_file)
}

fn build_healthy_installation(scratch: &Scratch) -> (PathBuf, PathBuf, PathBuf, PathBuf, PathBuf) {
    let (bin_file, manifest_file, pubkey_file) = sign_test_binary(scratch, b"fg-test-binary-v1");
    let data_dir = scratch.0.join("var-lib-frankengit");
    let config_dir = scratch.0.join("etc-frankengit");
    let backup_receipt = scratch.0.join("backups/latest-receipt.json");
    let init = setup_init(&SetupInitOptions {
        storage_root: data_dir.clone(),
        config_dir: config_dir.clone(),
        tenant: None,
        repository: None,
        route: "/acme/primary.git".into(),
        object_format: GitHashAlgorithm::Sha1,
        ttl_secs: 3600,
        listen_address: "127.0.0.1:8080".parse::<SocketAddr>().unwrap(),
        stop_file: scratch.0.join("run/stop"),
        backup_receipt_file: backup_receipt.clone(),
        min_free_bytes: 1024,
        max_backup_age_secs: 90_000,
        artifact_manifest_file: Some(manifest_file),
        artifact_manifest_pubkey: Some(pubkey_file),
        binary_path: Some(bin_file.clone()),
        now_unix: BASE_NOW,
    })
    .unwrap();
    let receipt_json = format!(
        "{{\"type\":\"single_node_backup_receipt\",\"schema_version\":2,\"created_at_unix\":{},\"complete\":true,\"last_complete_created_at_unix\":{},\"omitted\":[],\"repositories\":[]}}\n",
        BASE_NOW - 60,
        BASE_NOW - 60
    );
    scratch.write_file(
        "backups/latest-receipt.json",
        receipt_json.as_bytes(),
        0o600,
    );
    (
        config_dir,
        data_dir,
        bin_file,
        init.credentials_file,
        backup_receipt,
    )
}

#[test]
fn signed_release_manifest_accepts_untampered_and_refuses_tampered_binary_or_wrong_key() {
    let scratch = Scratch::new("manifest");
    let (bin_file, manifest_file, pubkey_file) =
        sign_test_binary(&scratch, b"fake-fg-elf-payload-0001");

    // Passing twin: CLI verify + library verify both accept exact untampered binary.
    let verified =
        verify_binary_against_signed_manifest(&manifest_file, &pubkey_file, &bin_file, Some("fg"))
            .unwrap();
    assert_eq!(verified.source_commit, TEST_COMMIT_SHA1);
    assert_eq!(verified.manifest_asset_path, "fg");

    let ok_code = run_release(&[
        "rc-manifest".into(),
        "verify".into(),
        "--manifest".into(),
        manifest_file.display().to_string(),
        "--pubkey-file".into(),
        pubkey_file.display().to_string(),
        "--asset".into(),
        format!("fg={}", bin_file.display()),
    ])
    .unwrap();
    assert_eq!(ok_code, 0);

    // Failing twin 1: wrong verifying key refused.
    let other_key = write_test_release_key(&scratch, "other.key", &"99".repeat(32));
    let other_manifest = scratch.0.join("release/other.signed");
    let other_pubkey = scratch.0.join("release/other.pub");
    assert_eq!(
        run_release(&[
            "rc-manifest".into(),
            "sign".into(),
            "--key-file".into(),
            other_key.display().to_string(),
            "--source-commit".into(),
            TEST_COMMIT_SHA1.into(),
            "--output".into(),
            other_manifest.display().to_string(),
            "--pubkey-output".into(),
            other_pubkey.display().to_string(),
            "--asset".into(),
            format!("fg={}", bin_file.display()),
        ])
        .unwrap(),
        0
    );
    let wrong_key =
        verify_binary_against_signed_manifest(&manifest_file, &other_pubkey, &bin_file, Some("fg"))
            .unwrap_err();
    assert_eq!(wrong_key.cause, "artifact_manifest_signature_invalid");

    // Failing twin 2: tampered binary (1 byte changed) refused by both library and CLI.
    let tampered_bin = scratch.write_file("bin/fg-tampered", b"fake-fg-elf-payload-0002", 0o755);
    let mismatch = verify_binary_against_signed_manifest(
        &manifest_file,
        &pubkey_file,
        &tampered_bin,
        Some("fg"),
    )
    .unwrap_err();
    assert_eq!(mismatch.cause, "binary_checksum_mismatch");

    let fail_code = run_release(&[
        "rc-manifest".into(),
        "verify".into(),
        "--manifest".into(),
        manifest_file.display().to_string(),
        "--pubkey-file".into(),
        pubkey_file.display().to_string(),
        "--asset".into(),
        format!("fg={}", tampered_bin.display()),
    ])
    .unwrap();
    assert_eq!(fail_code, 3);
}

#[test]
fn setup_token_claims_once_and_refuses_reuse_expiry_and_tampering() {
    let scratch = Scratch::new("setup");
    let init = setup_init(&SetupInitOptions {
        storage_root: scratch.0.join("data"),
        config_dir: scratch.0.join("etc"),
        tenant: None,
        repository: None,
        route: "/org/demo.git".into(),
        object_format: GitHashAlgorithm::Sha1,
        ttl_secs: 600,
        listen_address: "127.0.0.1:8080".parse().unwrap(),
        stop_file: scratch.0.join("run/stop"),
        backup_receipt_file: scratch.0.join("backups/latest.json"),
        min_free_bytes: 1024,
        max_backup_age_secs: 90_000,
        artifact_manifest_file: None,
        artifact_manifest_pubkey: None,
        binary_path: None,
        now_unix: BASE_NOW,
    })
    .unwrap();

    // The backup script reads this file. Without the folder it would archive `/etc/frankengit`.
    let environment = fs::read_to_string(&init.env_file).unwrap();
    let folder = format!("FG_CONFIG_DIR={}", init.config_dir.display());
    assert!(environment.lines().any(|line| line == folder));

    // Tampered token string refused before claiming.
    let mut bad_token = init.setup_token.clone();
    let replacement = if bad_token.ends_with('0') { '1' } else { '0' };
    bad_token.pop();
    bad_token.push(replacement);
    let bad = setup_claim(
        &init.config_dir,
        &bad_token,
        "claim-bad",
        None,
        "op",
        BASE_NOW + 10,
    )
    .unwrap_err();
    assert_eq!(bad.cause, "setup_token_tampered");

    // Expired clock refused while the un-expired twin still succeeds.
    let expired = setup_claim(
        &init.config_dir,
        &init.setup_token,
        "claim-expired",
        None,
        "op",
        BASE_NOW + 600,
    )
    .unwrap_err();
    assert_eq!(expired.cause, "setup_token_expired");

    // Permitted first claim succeeds and mints a live canonical fg_pat_ token.
    let operator = PrincipalId::from_bytes([0x77; 16]);
    let claimed = setup_claim(
        &init.config_dir,
        &init.setup_token,
        "claim-first",
        Some(operator),
        "first-operator",
        BASE_NOW + 599,
    )
    .unwrap();
    assert_eq!(claimed.principal_id, operator);
    assert!(claimed.setup_token_revoked);
    assert!(claimed.operator_token.starts_with("fg_pat_"));

    // Confirm the minted canonical token authenticates live against the repository.
    let mut node = OneNode::open_existing(
        NodeConfig::new(init.repo_root.clone(), init.tenant_id, init.repository_id)
            .with_object_format(GitHashAlgorithm::Sha1)
            .with_expected_repository_incarnation(init.incarnation_id),
    )
    .unwrap();
    node.bring_into_service_at_current_head().unwrap();
    let req = node.request_context();
    let auth = node
        .runtime()
        .block_on(node.authenticate_principal_token_in(
            &req,
            claimed.operator_token.as_bytes(),
            BASE_NOW + 601,
        ))
        .unwrap();
    assert_eq!(auth.principal, operator);
    assert!(auth.scopes.iter().any(|s| s == "protection-write"));
    node.shutdown().unwrap();

    // Reuse of the exact same setup token is refused with setup_token_reused.
    let reused = setup_claim(
        &init.config_dir,
        &init.setup_token,
        "claim-second",
        None,
        "op",
        BASE_NOW + 601,
    )
    .unwrap_err();
    assert_eq!(reused.cause, "setup_token_reused");

    // Tampering with setup-token.json on disk (flipping "claimed" back to "pending")
    // is caught by the integrity MAC and refused with setup_token_tampered.
    let raw_file = fs::read_to_string(&init.setup_token_file).unwrap();
    let forged = raw_file.replace("\"claimed\"", "\"pending\"");
    fs::write(&init.setup_token_file, forged).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&init.setup_token_file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let tampered_disk = setup_claim(
        &init.config_dir,
        &init.setup_token,
        "claim-forged",
        None,
        "op",
        BASE_NOW + 10,
    )
    .unwrap_err();
    assert_eq!(tampered_disk.cause, "setup_token_tampered");
}

#[test]
fn doctor_installation_every_check_has_passing_and_failing_twin() {
    let verifier = SupportEntitlementVerifier::pinned();

    // Baseline: all 7 operational checks pass (exit 0 even with absent entitlement).
    let scratch = Scratch::new("doctor-pass");
    let (config_dir, data_dir, bin_file, creds_file, backup_receipt) =
        build_healthy_installation(&scratch);
    let healthy = inspect_installation_dir(&config_dir, &verifier, BASE_NOW).unwrap();
    assert!(!healthy.has_operational_failures(), "{}", healthy.to_json());
    for id in [
        "binary_manifest_checksum",
        "storage_root_permissions",
        "credential_file_modes",
        "catalog_validity",
        "listener_bind_profile",
        "data_volume_free_space",
        "latest_backup_receipt_age",
    ] {
        let check = healthy.operational_check(id).unwrap();
        assert_eq!(check.status, DoctorCheckStatus::Pass, "{id}: {:?}", check);
    }
    assert_eq!(
        healthy
            .operational_check("latest_backup_receipt_age")
            .unwrap()
            .backup_age_secs,
        Some(60)
    );
    assert!(
        healthy
            .operational_check("data_volume_free_space")
            .unwrap()
            .available_free_bytes
            .is_some_and(|free| free >= 1024)
    );
    // CLI exit code is 0 when healthy.
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let healthy_now_receipt = format!(
        "{{\"type\":\"single_node_backup_receipt\",\"schema_version\":2,\"created_at_unix\":{now_secs},\"complete\":true,\"last_complete_created_at_unix\":{now_secs},\"omitted\":[],\"repositories\":[]}}\n"
    );
    fs::write(&backup_receipt, healthy_now_receipt).unwrap();
    assert_eq!(
        run_installation_doctor(&[
            "--installation".into(),
            config_dir.display().to_string(),
            "--json".into(),
        ])
        .unwrap(),
        0
    );

    // Failing twin 1: binary_manifest_checksum (tampered binary)
    {
        fs::write(&bin_file, b"tampered-binary-bytes").unwrap();
        let report = inspect_installation_dir(&config_dir, &verifier, BASE_NOW).unwrap();
        let check = report
            .operational_check("binary_manifest_checksum")
            .unwrap();
        assert_eq!(check.status, DoctorCheckStatus::Fail);
        assert_eq!(check.refusal_cause, Some("binary_checksum_mismatch"));
        assert_eq!(
            run_installation_doctor(&[
                "--installation".into(),
                config_dir.display().to_string(),
                "--json".into(),
            ])
            .unwrap(),
            1
        );
        fs::write(&bin_file, b"fg-test-binary-v1").unwrap();
    }

    // Failing twin 2: storage_root_permissions (world-readable 0755)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let report = inspect_installation_dir(&config_dir, &verifier, BASE_NOW).unwrap();
        let check = report
            .operational_check("storage_root_permissions")
            .unwrap();
        assert_eq!(check.status, DoctorCheckStatus::Fail);
        assert_eq!(check.refusal_cause, Some("storage_root_unsafe_mode"));
        fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

    // Failing twin 3: credential_file_modes (mode 0644)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&creds_file, fs::Permissions::from_mode(0o644)).unwrap();
        let report = inspect_installation_dir(&config_dir, &verifier, BASE_NOW).unwrap();
        let check = report.operational_check("credential_file_modes").unwrap();
        assert_eq!(check.status, DoctorCheckStatus::Fail);
        assert_eq!(check.refusal_cause, Some("credential_file_unsafe_mode"));
        fs::set_permissions(&creds_file, fs::Permissions::from_mode(0o600)).unwrap();

        // Failing twin 3b: dangling symlink at setup-token.json is still caught (not skipped by exists()).
        let setup_path = config_dir.join("setup-token.json");
        let setup_backup = fs::read(&setup_path).unwrap();
        fs::remove_file(&setup_path).unwrap();
        std::os::unix::fs::symlink(scratch.0.join("nonexistent-target"), &setup_path).unwrap();
        let sym_report = inspect_installation_dir(&config_dir, &verifier, BASE_NOW).unwrap();
        let sym_check = sym_report
            .operational_check("credential_file_modes")
            .unwrap();
        assert_eq!(sym_check.status, DoctorCheckStatus::Fail);
        assert_eq!(sym_check.refusal_cause, Some("credential_file_symlink"));
        fs::remove_file(&setup_path).unwrap();
        fs::write(&setup_path, setup_backup).unwrap();
        fs::set_permissions(&setup_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    // Failing twin 4: catalog_validity (malformed header)
    {
        let catalog_path = config_dir.join("repositories.table");
        let original = fs::read(&catalog_path).unwrap();
        fs::write(&catalog_path, b"not-a-valid-header\n").unwrap();
        let report = inspect_installation_dir(&config_dir, &verifier, BASE_NOW).unwrap();
        let check = report.operational_check("catalog_validity").unwrap();
        assert_eq!(check.status, DoctorCheckStatus::Fail);
        assert_eq!(check.refusal_cause, Some("catalog_invalid"));
        fs::write(&catalog_path, original).unwrap();
    }

    // Failing twin 5: listener_bind_profile (non-loopback 0.0.0.0 without trusted proxy)
    {
        let env_path = config_dir.join("frankengit.env");
        let original = fs::read_to_string(&env_path).unwrap();
        fs::write(
            &env_path,
            original.replace("127.0.0.1:8080", "0.0.0.0:8080"),
        )
        .unwrap();
        let report = inspect_installation_dir(&config_dir, &verifier, BASE_NOW).unwrap();
        let check = report.operational_check("listener_bind_profile").unwrap();
        assert_eq!(check.status, DoctorCheckStatus::Fail);
        assert_eq!(
            check.refusal_cause,
            Some("listener_non_loopback_without_trusted_proxy")
        );
        // Failing twin 5b: pairing with malformed trusted proxy profile (`v1`) must fail via real
        // HttpTrustedProxyProfile::load rather than accepting arbitrary mode-0600 bytes.
        let bad_proxy_file =
            scratch.write_file("etc-frankengit/bad-trusted-proxy.conf", b"v1\n", 0o600);
        fs::write(
            &env_path,
            format!(
                "{}\nFG_TRUSTED_PROXY_PROFILE={}\n",
                original.replace("127.0.0.1:8080", "10.1.2.3:8080"),
                bad_proxy_file.display()
            ),
        )
        .unwrap();
        let bad_proxy_report = inspect_installation_dir(&config_dir, &verifier, BASE_NOW).unwrap();
        let bad_proxy_check = bad_proxy_report
            .operational_check("listener_bind_profile")
            .unwrap();
        assert_eq!(bad_proxy_check.status, DoctorCheckStatus::Fail);
        assert_eq!(
            bad_proxy_check.refusal_cause,
            Some("trusted_proxy_profile_invalid")
        );

        // Failing twin 5c: valid trusted proxy profile whose `bind=` differs from listen address
        // must fail with trusted_proxy_bind_mismatch (same check as fg serve-http).
        let proxy_file = scratch.write_file(
            "etc-frankengit/trusted-proxy.conf",
            b"frankengit-trusted-proxy-profile-v1\n\
              mode=isolation_only\n\
              bind=10.1.2.3:8080\n\
              allow_cidr=10.1.0.0/16\n\
              forwarded_headers=proto_and_host\n",
            0o600,
        );
        fs::write(
            &env_path,
            format!(
                "{}\nFG_TRUSTED_PROXY_PROFILE={}\n",
                original.replace("127.0.0.1:8080", "10.1.2.4:8080"),
                proxy_file.display()
            ),
        )
        .unwrap();
        let mismatch_report = inspect_installation_dir(&config_dir, &verifier, BASE_NOW).unwrap();
        let mismatch_check = mismatch_report
            .operational_check("listener_bind_profile")
            .unwrap();
        assert_eq!(mismatch_check.status, DoctorCheckStatus::Fail);
        assert_eq!(
            mismatch_check.refusal_cause,
            Some("trusted_proxy_bind_mismatch")
        );

        // Passing sub-twin: private bind matching a real validated mode-0600 trusted proxy profile passes.
        fs::write(
            &env_path,
            format!(
                "{}\nFG_TRUSTED_PROXY_PROFILE={}\n",
                original.replace("127.0.0.1:8080", "10.1.2.3:8080"),
                proxy_file.display()
            ),
        )
        .unwrap();
        let paired = inspect_installation_dir(&config_dir, &verifier, BASE_NOW).unwrap();
        assert_eq!(
            paired
                .operational_check("listener_bind_profile")
                .unwrap()
                .status,
            DoctorCheckStatus::Pass
        );
        fs::write(&env_path, original).unwrap();
    }

    // Failing twin 6: data_volume_free_space (threshold exceeding volume free bytes)
    {
        let conf_path = config_dir.join("installation.conf");
        let original = fs::read_to_string(&conf_path).unwrap();
        fs::write(
            &conf_path,
            original.replace(
                "min_free_bytes = 1024",
                &format!("min_free_bytes = {}", u64::MAX),
            ),
        )
        .unwrap();
        let report = inspect_installation_dir(&config_dir, &verifier, BASE_NOW).unwrap();
        let check = report.operational_check("data_volume_free_space").unwrap();
        assert_eq!(check.status, DoctorCheckStatus::Fail);
        assert_eq!(check.refusal_cause, Some("data_volume_low_space"));
        fs::write(&conf_path, original).unwrap();
    }

    // Failing twin 7: latest_backup_receipt_age (stale backup receipt > max_backup_age_secs)
    {
        fs::write(
            &backup_receipt,
            format!("{{\"created_at_unix\":{}}}\n", BASE_NOW - 100_000),
        )
        .unwrap();
        let report = inspect_installation_dir(&config_dir, &verifier, BASE_NOW).unwrap();
        let check = report
            .operational_check("latest_backup_receipt_age")
            .unwrap();
        assert_eq!(check.status, DoctorCheckStatus::Fail);
        assert_eq!(check.refusal_cause, Some("backup_receipt_stale"));
        assert_eq!(check.backup_age_secs, Some(100_000));

        // Failing twin 7b: forged future-dated backup receipt is refused.
        fs::write(
            &backup_receipt,
            format!("{{\"created_at_unix\":{}}}\n", BASE_NOW + 3_600),
        )
        .unwrap();
        let future_report = inspect_installation_dir(&config_dir, &verifier, BASE_NOW).unwrap();
        let future_check = future_report
            .operational_check("latest_backup_receipt_age")
            .unwrap();
        assert_eq!(future_check.status, DoctorCheckStatus::Fail);
        assert_eq!(
            future_check.refusal_cause,
            Some("backup_receipt_future_timestamp")
        );
    }
}

#[test]
fn shipping_single_node_catalog_template_parses_through_real_validator() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let template = manifest_dir.join("../../ops/packaging/single-node/repositories.table.example");
    let bytes = fs::read(&template).expect("repositories.table.example must exist");
    let records = parse_http_catalog(&bytes).expect("template must pass real HTTP catalog parser");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].route, "/default/initial.git");
    assert!(records[0].services.receive());
}

#[test]
fn doctor_and_setup_reject_malformed_json_special_mode_bits_symlinks_and_conf_injection() {
    let verifier = SupportEntitlementVerifier::pinned();
    let scratch = Scratch::new("hardening");
    let (config_dir, data_dir, _bin_file, creds_file, backup_receipt) =
        build_healthy_installation(&scratch);

    // 1. Trailing JSON garbage on backup receipt must refuse as backup_receipt_malformed.
    fs::write(
        &backup_receipt,
        format!(
            "{{\"created_at_unix\":{}}} trailing-garbage\n",
            BASE_NOW - 10
        ),
    )
    .unwrap();
    let malformed = inspect_installation_dir(&config_dir, &verifier, BASE_NOW).unwrap();
    let malformed_check = malformed
        .operational_check("latest_backup_receipt_age")
        .unwrap();
    assert_eq!(malformed_check.status, DoctorCheckStatus::Fail);
    assert_eq!(
        malformed_check.refusal_cause,
        Some("backup_receipt_malformed")
    );

    // 2. Spoofed embedded JSON key inside a string value must NOT mask a stale real timestamp.
    fs::write(
        &backup_receipt,
        format!(
            "{{\"note\":\"fake \\\"created_at_unix\\\": {}\",\"created_at_unix\":{}}}\n",
            BASE_NOW - 5,
            BASE_NOW - 100_000
        ),
    )
    .unwrap();
    let spoofed = inspect_installation_dir(&config_dir, &verifier, BASE_NOW).unwrap();
    let spoofed_check = spoofed
        .operational_check("latest_backup_receipt_age")
        .unwrap();
    assert_eq!(spoofed_check.status, DoctorCheckStatus::Fail);
    assert_eq!(spoofed_check.refusal_cause, Some("backup_receipt_stale"));
    assert_eq!(spoofed_check.backup_age_secs, Some(100_000));

    // Permitted twin: valid RFC 8259 JSON with timestamp_unix + complete=true passes;
    // legacy receipt without `complete` is reported as "completeness unknown" and never complete.
    fs::write(
        &backup_receipt,
        format!("{{\"timestamp_unix\":{}}}\n", BASE_NOW - 30),
    )
    .unwrap();
    let unknown_receipt = inspect_installation_dir(&config_dir, &verifier, BASE_NOW).unwrap();
    let unknown_check = unknown_receipt
        .operational_check("latest_backup_receipt_age")
        .unwrap();
    assert_eq!(unknown_check.status, DoctorCheckStatus::Fail);
    assert_eq!(
        unknown_check.refusal_cause,
        Some("backup_completeness_unknown")
    );
    assert!(
        unknown_check.detail.contains("completeness unknown"),
        "{}",
        unknown_check.detail
    );
    assert_eq!(unknown_check.backup_completeness, Some("unknown"));

    // Incomplete receipt fails and preserves last_complete_age_secs.
    fs::write(
        &backup_receipt,
        format!(
            "{{\"schema_version\":2,\"created_at_unix\":{},\"complete\":false,\"last_complete_created_at_unix\":{},\"omitted\":[{{\"scope\":\"/acme/primary.git\",\"item\":\"custody_payloads\",\"reason\":\"forge-custody unreadable\"}}]}}\n",
            BASE_NOW - 30,
            BASE_NOW - 5000,
        ),
    )
    .unwrap();
    let inc_receipt = inspect_installation_dir(&config_dir, &verifier, BASE_NOW).unwrap();
    let inc_check = inc_receipt
        .operational_check("latest_backup_receipt_age")
        .unwrap();
    assert_eq!(inc_check.status, DoctorCheckStatus::Fail);
    assert_eq!(inc_check.refusal_cause, Some("backup_incomplete"));
    assert_eq!(inc_check.last_complete_age_secs, Some(5000));
    assert!(inc_check.detail.contains("forge-custody unreadable"));

    // Damaged archive detected in restore drill fails and names the repository route.
    fs::write(
        &backup_receipt,
        format!(
            "{{\"schema_version\":2,\"created_at_unix\":{},\"complete\":true,\"last_complete_created_at_unix\":{},\"omitted\":[],\"restore_drill\":{{\"status\":\"failed\",\"selected_route\":\"/acme/primary.git\",\"detail\":\"checksum mismatch\"}},\"repositories\":[{{\"route\":\"/acme/primary.git\",\"complete\":true,\"last_proven_restore_unix\":{},\"last_restore_drill_status\":\"failed\",\"last_restore_drill_detail\":\"checksum mismatch\"}}]}}\n",
            BASE_NOW - 30,
            BASE_NOW - 30,
            BASE_NOW - 30,
        ),
    )
    .unwrap();
    let dmg_receipt = inspect_installation_dir(&config_dir, &verifier, BASE_NOW).unwrap();
    let dmg_check = dmg_receipt
        .operational_check("latest_backup_receipt_age")
        .unwrap();
    assert_eq!(dmg_check.status, DoctorCheckStatus::Fail);
    assert_eq!(dmg_check.refusal_cause, Some("backup_restore_drill_failed"));
    assert!(dmg_check.detail.contains("/acme/primary.git"));

    fs::write(
        &backup_receipt,
        format!(
            "{{\"timestamp_unix\":{},\"complete\":true,\"omitted\":[]}}\n",
            BASE_NOW - 30
        ),
    )
    .unwrap();
    let ok_receipt = inspect_installation_dir(&config_dir, &verifier, BASE_NOW).unwrap();
    let ok_check = ok_receipt
        .operational_check("latest_backup_receipt_age")
        .unwrap();
    assert_eq!(ok_check.status, DoctorCheckStatus::Pass);
    assert_eq!(ok_check.backup_age_secs, Some(30));
    assert_eq!(ok_check.backup_completeness, Some("complete"));

    // 3. Special permission bits (sticky 0o1600 / 0o1700) must refuse on credential files and data_dir.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&creds_file, fs::Permissions::from_mode(0o1600)).unwrap();
        let sticky_cred = inspect_installation_dir(&config_dir, &verifier, BASE_NOW).unwrap();
        let cred_check = sticky_cred
            .operational_check("credential_file_modes")
            .unwrap();
        assert_eq!(cred_check.status, DoctorCheckStatus::Fail);
        assert_eq!(
            cred_check.refusal_cause,
            Some("credential_file_unsafe_mode")
        );
        fs::set_permissions(&creds_file, fs::Permissions::from_mode(0o600)).unwrap();

        fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o1700)).unwrap();
        let sticky_dir = inspect_installation_dir(&config_dir, &verifier, BASE_NOW).unwrap();
        let dir_check = sticky_dir
            .operational_check("storage_root_permissions")
            .unwrap();
        assert_eq!(dir_check.status, DoctorCheckStatus::Fail);
        assert_eq!(dir_check.refusal_cause, Some("storage_root_unsafe_mode"));
        fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700)).unwrap();

        // 4. Symlink data_dir must fail BOTH storage_root_permissions AND data_volume_free_space.
        let real_moved = scratch.0.join("var-lib-real-moved");
        fs::rename(&data_dir, &real_moved).unwrap();
        std::os::unix::fs::symlink(&real_moved, &data_dir).unwrap();
        let sym_report = inspect_installation_dir(&config_dir, &verifier, BASE_NOW).unwrap();
        assert_eq!(
            sym_report
                .operational_check("storage_root_permissions")
                .unwrap()
                .refusal_cause,
            Some("storage_root_symlink")
        );
        assert_eq!(
            sym_report
                .operational_check("data_volume_free_space")
                .unwrap()
                .refusal_cause,
            Some("storage_root_symlink")
        );
        fs::remove_file(&data_dir).unwrap();
        fs::rename(&real_moved, &data_dir).unwrap();
    }

    // 5. setup_claim refuses trailing garbage appended to an otherwise MAC-valid setup-token.json.
    {
        let token_scratch = Scratch::new("setup-json-strict");
        let init = setup_init(&SetupInitOptions {
            storage_root: token_scratch.0.join("data"),
            config_dir: token_scratch.0.join("etc"),
            tenant: None,
            repository: None,
            route: "/org/strict.git".into(),
            object_format: GitHashAlgorithm::Sha1,
            ttl_secs: 600,
            listen_address: "127.0.0.1:8080".parse().unwrap(),
            stop_file: token_scratch.0.join("run/stop"),
            backup_receipt_file: token_scratch.0.join("backups/latest.json"),
            min_free_bytes: 1024,
            max_backup_age_secs: 90_000,
            artifact_manifest_file: None,
            artifact_manifest_pubkey: None,
            binary_path: None,
            now_unix: BASE_NOW,
        })
        .unwrap();
        let raw = fs::read_to_string(&init.setup_token_file).unwrap();
        fs::write(&init.setup_token_file, format!("{raw} trailing\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&init.setup_token_file, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let err = setup_claim(
            &init.config_dir,
            &init.setup_token,
            "claim-trailing",
            None,
            "op",
            BASE_NOW + 10,
        )
        .unwrap_err();
        assert_eq!(err.cause, "setup_token_tampered");
    }

    // 6. setup_init refuses newline injection in optional installation.conf paths, dangling
    //    setup-token.json symlink, and symlink storage_root BEFORE mutating anything.
    {
        let inj_scratch = Scratch::new("setup-init-guards");
        let err = setup_init(&SetupInitOptions {
            storage_root: inj_scratch.0.join("data"),
            config_dir: inj_scratch.0.join("etc"),
            tenant: None,
            repository: None,
            route: "/org/inj.git".into(),
            object_format: GitHashAlgorithm::Sha1,
            ttl_secs: 600,
            listen_address: "127.0.0.1:8080".parse().unwrap(),
            stop_file: inj_scratch.0.join("run/stop"),
            backup_receipt_file: inj_scratch.0.join("backups/latest.json"),
            min_free_bytes: 1024,
            max_backup_age_secs: 90_000,
            artifact_manifest_file: None,
            artifact_manifest_pubkey: None,
            binary_path: Some(PathBuf::from("/usr/local/bin/fg\nexpected_uid = 0")),
            now_unix: BASE_NOW,
        })
        .unwrap_err();
        assert!(err.contains("binary-path"), "unexpected err: {err}");
        assert!(!inj_scratch.0.join("etc").exists());

        #[cfg(unix)]
        {
            let dangling_cfg = inj_scratch.0.join("dangling-etc");
            fs::create_dir_all(&dangling_cfg).unwrap();
            std::os::unix::fs::symlink(
                inj_scratch.0.join("nonexistent-token"),
                dangling_cfg.join("setup-token.json"),
            )
            .unwrap();
            let err = setup_init(&SetupInitOptions {
                storage_root: inj_scratch.0.join("dangling-data"),
                config_dir: dangling_cfg,
                tenant: None,
                repository: None,
                route: "/org/dangling.git".into(),
                object_format: GitHashAlgorithm::Sha1,
                ttl_secs: 600,
                listen_address: "127.0.0.1:8080".parse().unwrap(),
                stop_file: inj_scratch.0.join("run/stop"),
                backup_receipt_file: inj_scratch.0.join("backups/latest.json"),
                min_free_bytes: 1024,
                max_backup_age_secs: 90_000,
                artifact_manifest_file: None,
                artifact_manifest_pubkey: None,
                binary_path: None,
                now_unix: BASE_NOW,
            })
            .unwrap_err();
            assert!(err.contains("already exists"), "unexpected err: {err}");
            assert!(!inj_scratch.0.join("dangling-data").exists());

            let sym_target = inj_scratch.0.join("sym-target");
            fs::create_dir_all(&sym_target).unwrap();
            let sym_storage = inj_scratch.0.join("sym-storage");
            std::os::unix::fs::symlink(&sym_target, &sym_storage).unwrap();
            let err = setup_init(&SetupInitOptions {
                storage_root: sym_storage,
                config_dir: inj_scratch.0.join("sym-etc"),
                tenant: None,
                repository: None,
                route: "/org/sym.git".into(),
                object_format: GitHashAlgorithm::Sha1,
                ttl_secs: 600,
                listen_address: "127.0.0.1:8080".parse().unwrap(),
                stop_file: inj_scratch.0.join("run/stop"),
                backup_receipt_file: inj_scratch.0.join("backups/latest.json"),
                min_free_bytes: 1024,
                max_backup_age_secs: 90_000,
                artifact_manifest_file: None,
                artifact_manifest_pubkey: None,
                binary_path: None,
                now_unix: BASE_NOW,
            })
            .unwrap_err();
            assert!(err.contains("symlink"), "unexpected err: {err}");
        }
    }
}

#[test]
fn release_rc_manifest_rejects_multi_line_pubkey_and_skips_archive_assets() {
    let scratch = Scratch::new("rc-manifest-hardening");
    let key_file = write_test_release_key(&scratch, "rc.key", &"55".repeat(32));
    let arch = std::env::consts::ARCH;
    let bin_file = scratch.write_file("dist/fg", b"real-fg-binary-payload", 0o755);
    let tarball_file = scratch.write_file("dist/tarball", b"not-the-binary-tarball", 0o644);
    let checksum_file = scratch.write_file("dist/checksum", b"deadbeef  fg\n", 0o644);
    let manifest_file = scratch.0.join("release/manifest.signed");
    let pubkey_file = scratch.0.join("release/rc.pub");

    // Sign a manifest where non-binary archive/checksum assets sort BEFORE the real `fg` binary.
    let code = run_release(&[
        "rc-manifest".into(),
        "sign".into(),
        "--key-file".into(),
        key_file.display().to_string(),
        "--source-commit".into(),
        TEST_COMMIT_SHA1.into(),
        "--target".into(),
        format!("{arch}-unknown-linux-gnu"),
        "--toolchain".into(),
        "nightly-2026-08-31".into(),
        "--output".into(),
        manifest_file.display().to_string(),
        "--pubkey-output".into(),
        pubkey_file.display().to_string(),
        "--asset".into(),
        format!("fg-0.1.0-linux-{arch}.tar.gz={}", tarball_file.display()),
        "--asset".into(),
        format!("fg-0.1.0-linux-{arch}.sha256={}", checksum_file.display()),
        "--asset".into(),
        format!("fg-linux-{arch}={}", bin_file.display()),
    ])
    .unwrap();
    assert_eq!(code, 0);

    // Auto-selection (expected_asset_path = None) must skip .tar.gz/.sha256 and verify fg-linux-<arch>.
    let verified =
        verify_binary_against_signed_manifest(&manifest_file, &pubkey_file, &bin_file, None)
            .expect("must select binary asset over lexicographically earlier tarball/checksum");
    assert_eq!(verified.manifest_asset_path, format!("fg-linux-{arch}"));
    assert_eq!(verified.asset_count, 3);

    // Multi-line verifying key file must refuse as release_pubkey_invalid (not silently ignore line 2).
    let valid_pub = fs::read_to_string(&pubkey_file).unwrap();
    let extra_key_file = scratch.write_file(
        "release/rc-multi.pub",
        format!("{valid_pub}{}\n", "ab".repeat(32)).as_bytes(),
        0o644,
    );
    let err =
        verify_binary_against_signed_manifest(&manifest_file, &extra_key_file, &bin_file, None)
            .unwrap_err();
    assert_eq!(err.cause, "release_pubkey_invalid");
}
