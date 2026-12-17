#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_cli::entitlement::{
    inspect_entitlement_file, inspect_installation_dir, run_entitlement, run_installation_doctor,
};
use fgit_crypto::DsseEd25519SigningKey;
use fgit_identity::entitlement::{
    MAX_ENTITLEMENT_FILE_BYTES, PINNED_SUPPORT_ENTITLEMENT_ROOT, SupportEntitlementStatus,
    SupportEntitlementVerifier, TestSupportEntitlementSpec, issue_test_capacity_entitlement,
    issue_test_support_entitlement,
};

const NOW: u64 = 1_800_050_000;
const DELEG_START: u64 = 1_800_000_000;
const DELEG_END: u64 = 1_807_776_000;
const VALID_START: u64 = 1_800_010_000;
const VALID_END: u64 = 1_831_546_000;
const ISSUED_AT: u64 = 1_800_020_000;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "fg-entitlement-cli-test-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&root).unwrap();
        Self(root)
    }

    fn write_private(&self, relative: &str, bytes: &[u8]) -> PathBuf {
        let path = self.0.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn keys() -> (DsseEd25519SigningKey, DsseEd25519SigningKey) {
    (
        DsseEd25519SigningKey::from_seed([0x51; 32]),
        DsseEd25519SigningKey::from_seed([0x52; 32]),
    )
}

const fn spec<'a>() -> TestSupportEntitlementSpec<'a> {
    TestSupportEntitlementSpec {
        root_key_id: "support-root-cli",
        delegation_sig_key_id: "support-root-cli",
        signing_key_id: "support-signer-cli",
        body_sig_key_id: "support-signer-cli",
        body_field_signing_key_id: "support-signer-cli",
        delegation_not_before: DELEG_START,
        delegation_not_after: DELEG_END,
        holder_id: "holder-cli-01",
        installation_id: "inst-cli-01",
        support_level: "Opaque Doctor Label (verbatim)",
        valid_from: VALID_START,
        valid_until: VALID_END,
        issued_at: ISSUED_AT,
    }
}

#[test]
fn doctor_installation_json_covers_all_nine_entitlement_statuses_and_private_file_rules() {
    let (root, signing) = keys();
    let other_root = DsseEd25519SigningKey::from_seed([0x53; 32]);
    let verifier =
        SupportEntitlementVerifier::with_test_root("support-root-cli", root.verifying_key());

    // 1. absent (no file configured and no default entitlement.json)
    let scratch_absent = Scratch::new();
    let absent = inspect_installation_dir(&scratch_absent.0, &verifier, NOW).unwrap();
    assert_eq!(absent.entitlement.status, SupportEntitlementStatus::Absent);
    let absent_json = absent.to_json();
    assert!(absent_json.contains("\"type\":\"installation_doctor\""));
    assert!(absent_json.contains("\"id\":\"installation_entitlement\""));
    assert!(absent_json.contains("\"status\":\"absent\""));

    // 2. valid (via installation.conf relative path)
    let scratch_valid = Scratch::new();
    let valid_bytes = issue_test_support_entitlement(&root, &signing, &spec());
    scratch_valid.write_private("certs/support.json", &valid_bytes);
    fs::write(
        scratch_valid.0.join("installation.conf"),
        "# comment\nentitlement_file = certs/support.json\n",
    )
    .unwrap();
    let valid = inspect_installation_dir(&scratch_valid.0, &verifier, NOW).unwrap();
    assert_eq!(valid.entitlement.status, SupportEntitlementStatus::Valid);
    let valid_json = valid.to_json();
    assert!(valid_json.contains("\"status\":\"valid\""));
    assert!(valid_json.contains("\"support_level\":\"Opaque Doctor Label (verbatim)\""));

    // 3. expired & 4. not_yet_valid (same valid file at different clocks)
    let expired = inspect_installation_dir(&scratch_valid.0, &verifier, VALID_END + 1).unwrap();
    assert_eq!(
        expired.entitlement.status,
        SupportEntitlementStatus::Expired
    );
    assert!(expired.to_json().contains("\"status\":\"expired\""));

    let not_yet = inspect_installation_dir(&scratch_valid.0, &verifier, VALID_START - 1).unwrap();
    assert_eq!(
        not_yet.entitlement.status,
        SupportEntitlementStatus::NotYetValid
    );
    assert!(not_yet.to_json().contains("\"status\":\"not_yet_valid\""));

    // 5. wrong_key (default entitlement.json signed by untrusted root)
    let scratch_wrong = Scratch::new();
    let wrong_bytes = issue_test_support_entitlement(&other_root, &signing, &spec());
    scratch_wrong.write_private("entitlement.json", &wrong_bytes);
    let wrong = inspect_installation_dir(&scratch_wrong.0, &verifier, NOW).unwrap();
    assert_eq!(wrong.entitlement.status, SupportEntitlementStatus::WrongKey);
    assert!(wrong.to_json().contains("\"status\":\"wrong_key\""));

    // 6. delegation_expired
    let scratch_deleg = Scratch::new();
    let mut deleg_spec = spec();
    deleg_spec.issued_at = DELEG_END + 1;
    let deleg_bytes = issue_test_support_entitlement(&root, &signing, &deleg_spec);
    scratch_deleg.write_private("entitlement.json", &deleg_bytes);
    let deleg = inspect_installation_dir(&scratch_deleg.0, &verifier, NOW).unwrap();
    assert_eq!(
        deleg.entitlement.status,
        SupportEntitlementStatus::DelegationExpired
    );
    assert!(
        deleg
            .to_json()
            .contains("\"status\":\"delegation_expired\"")
    );

    // 7. tampered (flip one byte inside encoded body payload while preserving valid JSON/base64)
    let scratch_tampered = Scratch::new();
    let mut tampered_text = String::from_utf8(valid_bytes.clone()).unwrap();
    let sig_marker = "\"entitlement\":";
    let ent_pos = tampered_text.find(sig_marker).unwrap();
    let payload_marker = "\"payload\":\"";
    let p_start =
        ent_pos + tampered_text[ent_pos..].find(payload_marker).unwrap() + payload_marker.len();
    let original_char = tampered_text.as_bytes()[p_start];
    let flipped = if original_char == b'A' { b'B' } else { b'A' };
    tampered_text.replace_range(p_start..=p_start, &(flipped as char).to_string());
    scratch_tampered.write_private("entitlement.json", tampered_text.as_bytes());
    let tampered = inspect_installation_dir(&scratch_tampered.0, &verifier, NOW).unwrap();
    assert_eq!(
        tampered.entitlement.status,
        SupportEntitlementStatus::Tampered
    );
    assert!(tampered.to_json().contains("\"status\":\"tampered\""));

    // 8. malformed (capacity envelope refused, >64 KiB refused, non-private 0644 refused, symlink refused)
    let scratch_malformed = Scratch::new();
    let cap_bytes = issue_test_capacity_entitlement(
        &root,
        &signing,
        "support-root-cli",
        "cap-signer-1",
        DELEG_START,
        DELEG_END,
        r#"{"account_id":"acct-1"}"#,
    );
    let cap_path = scratch_malformed.write_private("cap.json", &cap_bytes);
    assert_eq!(
        inspect_entitlement_file(&cap_path, &verifier, NOW).status,
        SupportEntitlementStatus::Malformed
    );

    let mut oversized = valid_bytes.clone();
    oversized.resize(MAX_ENTITLEMENT_FILE_BYTES + 1, b' ');
    let big_path = scratch_malformed.write_private("oversized.json", &oversized);
    assert_eq!(
        inspect_entitlement_file(&big_path, &verifier, NOW).status,
        SupportEntitlementStatus::Malformed
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let world_path = scratch_malformed.0.join("world.json");
        fs::write(&world_path, &valid_bytes).unwrap();
        fs::set_permissions(&world_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            inspect_entitlement_file(&world_path, &verifier, NOW).status,
            SupportEntitlementStatus::Malformed
        );

        let link_path = scratch_malformed.0.join("link.json");
        symlink(scratch_valid.0.join("certs/support.json"), &link_path).unwrap();
        assert_eq!(
            inspect_entitlement_file(&link_path, &verifier, NOW).status,
            SupportEntitlementStatus::Malformed
        );
    }

    // 9. root_not_configured (production pinned verifier on the exact valid file)
    let pinned = SupportEntitlementVerifier::pinned();
    let no_root = inspect_installation_dir(&scratch_valid.0, &pinned, NOW).unwrap();
    assert_eq!(
        no_root.entitlement.status,
        SupportEntitlementStatus::RootNotConfigured
    );
    assert!(
        no_root
            .to_json()
            .contains("\"status\":\"root_not_configured\"")
    );
}

#[test]
fn production_cli_has_no_root_substitution_flag_and_exits_zero_for_display_only_statuses() {
    assert!(PINNED_SUPPORT_ENTITLEMENT_ROOT.is_none());
    let scratch = Scratch::new();
    let (root, signing) = keys();
    let valid_bytes = issue_test_support_entitlement(&root, &signing, &spec());
    let file = scratch.write_private("entitlement.json", &valid_bytes);

    // Every plausible root-substitution flag is refused by both CLI surfaces.
    for forbidden in [
        "--root",
        "--root-key",
        "--entitlement-root",
        "--test-root",
        "--trust-root",
    ] {
        let show_err = run_entitlement(&[
            "show".to_owned(),
            file.display().to_string(),
            forbidden.to_owned(),
            "deadbeef".to_owned(),
        ])
        .unwrap_err();
        assert!(show_err.contains("unknown option"), "{show_err}");

        let doc_err = run_installation_doctor(&[
            "--installation".to_owned(),
            scratch.0.display().to_string(),
            forbidden.to_owned(),
            "deadbeef".to_owned(),
        ])
        .unwrap_err();
        assert!(doc_err.contains("unknown option"), "{doc_err}");
    }

    // Valid invocation succeeds (exit 0) for both `fg entitlement show` and
    // `fg doctor --installation` even though no root is pinned yet.
    assert_eq!(
        run_entitlement(&[
            "show".to_owned(),
            file.display().to_string(),
            "--json".to_owned(),
        ])
        .unwrap(),
        0
    );
    assert_eq!(
        run_installation_doctor(&[
            "--installation".to_owned(),
            scratch.0.display().to_string(),
            "--json".to_owned(),
        ])
        .unwrap(),
        0
    );
    // Missing file path on `fg entitlement show` also exits 0 (display-only `absent`).
    assert_eq!(
        run_entitlement(&[
            "show".to_owned(),
            Path::new(&scratch.0)
                .join("missing.json")
                .display()
                .to_string(),
            "--json".to_owned(),
        ])
        .unwrap(),
        0
    );
}
