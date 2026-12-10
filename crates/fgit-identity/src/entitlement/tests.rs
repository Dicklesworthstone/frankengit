use super::*;

const NOW: u64 = 1_800_050_000;
const DELEG_START: u64 = 1_800_000_000;
const DELEG_END: u64 = 1_807_776_000; // +90 days
const VALID_START: u64 = 1_800_010_000;
const VALID_END: u64 = 1_831_546_000; // +1 year
const ISSUED_AT: u64 = 1_800_020_000;

fn keys() -> (DsseEd25519SigningKey, DsseEd25519SigningKey) {
    (
        DsseEd25519SigningKey::from_seed([0x11; 32]),
        DsseEd25519SigningKey::from_seed([0x22; 32]),
    )
}

fn valid_spec<'a>() -> TestSupportEntitlementSpec<'a> {
    TestSupportEntitlementSpec {
        root_key_id: "support-root-2026",
        delegation_sig_key_id: "support-root-2026",
        signing_key_id: "support-signer-2026-q4",
        body_sig_key_id: "support-signer-2026-q4",
        body_field_signing_key_id: "support-signer-2026-q4",
        delegation_not_before: DELEG_START,
        delegation_not_after: DELEG_END,
        holder_id: "holder-acme-001",
        installation_id: "inst-prod-eu-01",
        support_level: "Opaque Label / Custom-2026 (verbatim)",
        valid_from: VALID_START,
        valid_until: VALID_END,
        issued_at: ISSUED_AT,
    }
}

fn verifier(root: &DsseEd25519SigningKey) -> SupportEntitlementVerifier {
    SupportEntitlementVerifier::with_test_root("support-root-2026", root.verifying_key())
}

#[test]
fn valid_support_entitlement_verifies_and_preserves_opaque_label_verbatim() {
    let (root, signing) = keys();
    let bytes = issue_test_support_entitlement(&root, &signing, &valid_spec());
    let report = verifier(&root).verify_bytes(Some(&bytes), NOW, 3);
    assert_eq!(report.status, SupportEntitlementStatus::Valid);
    assert!(report.file_digest.as_ref().is_some_and(|d| d.len() == 64));
    assert_eq!(report.root_key_id.as_deref(), Some("support-root-2026"));
    assert_eq!(report.key_id.as_deref(), Some("support-signer-2026-q4"));
    assert_eq!(report.delegation_not_before, Some(DELEG_START));
    assert_eq!(report.delegation_not_after, Some(DELEG_END));
    let fields = report.fields.as_ref().expect("valid report has fields");
    assert_eq!(fields.holder_id, "holder-acme-001");
    assert_eq!(fields.installation_id, "inst-prod-eu-01");
    assert_eq!(
        fields.support_level,
        "Opaque Label / Custom-2026 (verbatim)"
    );
    assert_eq!(fields.valid_from, VALID_START);
    assert_eq!(fields.valid_until, VALID_END);
    assert_eq!(fields.issued_at, ISSUED_AT);
    assert!(report.detail.is_none());

    let log = report.to_log_json("deadbeef", "cli_show", "displayed");
    for required in [
        "\"sha\":\"deadbeef\"",
        "\"file_digest\":\"",
        "\"status\":\"valid\"",
        "\"key_id\":\"support-signer-2026-q4\"",
        "\"root_key_id\":\"support-root-2026\"",
        "\"surface\":\"cli_show\"",
        "\"outcome\":\"displayed\"",
        "\"elapsed_ms\":3",
    ] {
        assert!(log.contains(required), "missing {required} in {log}");
    }
}

#[test]
fn expired_status_paired_with_valid_boundary_twin() {
    let (root, signing) = keys();
    let bytes = issue_test_support_entitlement(&root, &signing, &valid_spec());
    let v = verifier(&root);
    // Exact upper boundary is valid; +1 second is expired.
    assert_eq!(
        v.verify_bytes(Some(&bytes), VALID_END, 0).status,
        SupportEntitlementStatus::Valid
    );
    let expired = v.verify_bytes(Some(&bytes), VALID_END + 1, 0);
    assert_eq!(expired.status, SupportEntitlementStatus::Expired);
    assert!(expired.fields.is_some());
}

#[test]
fn not_yet_valid_status_paired_with_valid_boundary_twin() {
    let (root, signing) = keys();
    let bytes = issue_test_support_entitlement(&root, &signing, &valid_spec());
    let v = verifier(&root);
    assert_eq!(
        v.verify_bytes(Some(&bytes), VALID_START, 0).status,
        SupportEntitlementStatus::Valid
    );
    let future = v.verify_bytes(Some(&bytes), VALID_START - 1, 0);
    assert_eq!(future.status, SupportEntitlementStatus::NotYetValid);
    assert!(future.fields.is_some());
}

#[test]
fn wrong_key_cases_paired_with_valid_twin() {
    let (root, signing) = keys();
    let other_root = DsseEd25519SigningKey::from_seed([0x33; 32]);
    let v = verifier(&root);
    let valid_bytes = issue_test_support_entitlement(&root, &signing, &valid_spec());
    assert_eq!(
        v.verify_bytes(Some(&valid_bytes), NOW, 0).status,
        SupportEntitlementStatus::Valid
    );

    // 1. Unknown root key ID.
    let mut unknown_root = valid_spec();
    unknown_root.root_key_id = "other-root-2026";
    unknown_root.delegation_sig_key_id = "other-root-2026";
    let report = v.verify_bytes(
        Some(&issue_test_support_entitlement(
            &root,
            &signing,
            &unknown_root,
        )),
        NOW,
        0,
    );
    assert_eq!(report.status, SupportEntitlementStatus::WrongKey);
    assert!(report.fields.is_none());

    // 2. Delegation signed by an untrusted root key claiming the pinned key ID.
    let wrong_root_sig = issue_test_support_entitlement(&other_root, &signing, &valid_spec());
    let report = v.verify_bytes(Some(&wrong_root_sig), NOW, 0);
    assert_eq!(report.status, SupportEntitlementStatus::WrongKey);
    assert!(report.fields.is_none());

    // 3. Envelope signing keyid mismatch.
    let mut wrong_env_kid = valid_spec();
    wrong_env_kid.body_sig_key_id = "other-signer";
    let report = v.verify_bytes(
        Some(&issue_test_support_entitlement(
            &root,
            &signing,
            &wrong_env_kid,
        )),
        NOW,
        0,
    );
    assert_eq!(report.status, SupportEntitlementStatus::WrongKey);
    assert!(report.fields.is_none());

    // 4. Body signing_key_id mismatch.
    let mut wrong_body_kid = valid_spec();
    wrong_body_kid.body_field_signing_key_id = "other-signer";
    let report = v.verify_bytes(
        Some(&issue_test_support_entitlement(
            &root,
            &signing,
            &wrong_body_kid,
        )),
        NOW,
        0,
    );
    assert_eq!(report.status, SupportEntitlementStatus::WrongKey);
    assert!(report.fields.is_none());
}

#[test]
fn delegation_window_edges_and_delegation_expired_paired_with_valid_twins() {
    let (root, signing) = keys();
    let v = verifier(&root);

    // Exact inclusive start and end of delegation window succeed.
    for edge in [DELEG_START, DELEG_END] {
        let mut spec = valid_spec();
        spec.issued_at = edge;
        let bytes = issue_test_support_entitlement(&root, &signing, &spec);
        assert_eq!(
            v.verify_bytes(Some(&bytes), NOW, 0).status,
            SupportEntitlementStatus::Valid
        );
    }

    // One second before not_before or one second after not_after fails.
    for outside in [DELEG_START - 1, DELEG_END + 1] {
        let mut spec = valid_spec();
        spec.issued_at = outside;
        let bytes = issue_test_support_entitlement(&root, &signing, &spec);
        let report = v.verify_bytes(Some(&bytes), NOW, 0);
        assert_eq!(report.status, SupportEntitlementStatus::DelegationExpired);
        assert!(report.fields.is_none());
    }
}

#[test]
fn tampered_body_signature_paired_with_valid_twin() {
    let (root, signing) = keys();
    let rogue_signer = DsseEd25519SigningKey::from_seed([0x44; 32]);
    let v = verifier(&root);

    let valid_bytes = issue_test_support_entitlement(&root, &signing, &valid_spec());
    assert_eq!(
        v.verify_bytes(Some(&valid_bytes), NOW, 0).status,
        SupportEntitlementStatus::Valid
    );

    // Valid delegation for `signing`, but entitlement body signed by `rogue_signer`.
    let delegation_payload = format!(
        "{{\"signing_public_key\":{},\"key_id\":{},\"not_before\":{},\"not_after\":{},\"root_key_id\":{}}}",
        json_quote(&encode_lower_hex(signing.verifying_key().as_bytes())),
        json_quote("support-signer-2026-q4"),
        DELEG_START,
        DELEG_END,
        json_quote("support-root-2026"),
    );
    let body_payload = format!(
        "{{\"holder_id\":\"holder-acme-001\",\"installation_id\":\"inst-prod-eu-01\",\"support_level\":\"Tampered\",\"valid_from\":{VALID_START},\"valid_until\":{VALID_END},\"issued_at\":{ISSUED_AT},\"signing_key_id\":\"support-signer-2026-q4\"}}"
    );
    let tampered = encode_signed_entitlement_file(
        DsseSignInput {
            payload_type: SUPPORT_DELEGATION_PAYLOAD_TYPE,
            payload: delegation_payload.as_bytes(),
            key_id: "support-root-2026",
            key: &root,
        },
        DsseSignInput {
            payload_type: SUPPORT_ENTITLEMENT_PAYLOAD_TYPE,
            payload: body_payload.as_bytes(),
            key_id: "support-signer-2026-q4",
            key: &rogue_signer,
        },
    );
    let report = v.verify_bytes(Some(&tampered), NOW, 0);
    assert_eq!(report.status, SupportEntitlementStatus::Tampered);
    assert!(report.fields.is_none());
}

#[test]
fn malformed_and_64_kib_size_bound_paired_with_valid_twin() {
    let (root, signing) = keys();
    let v = verifier(&root);
    let valid_bytes = issue_test_support_entitlement(&root, &signing, &valid_spec());
    assert_eq!(
        v.verify_bytes(Some(&valid_bytes), NOW, 0).status,
        SupportEntitlementStatus::Valid
    );

    // Exact 64 KiB (with valid JSON whitespace padding) succeeds; 64 KiB + 1 refuses.
    let mut at_limit = valid_bytes;
    at_limit.resize(MAX_ENTITLEMENT_FILE_BYTES, b' ');
    assert_eq!(
        v.verify_bytes(Some(&at_limit), NOW, 0).status,
        SupportEntitlementStatus::Valid
    );
    let mut over_limit = at_limit;
    over_limit.push(b' ');
    assert_eq!(
        v.verify_bytes(Some(&over_limit), NOW, 0).status,
        SupportEntitlementStatus::Malformed
    );

    for bad in [
        b"".as_slice(),
        b"not json",
        b"{\"format\":\"frankengit-entitlement-v1\"}",
        b"{\"format\":\"frankengit-entitlement-v1\",\"format\":\"frankengit-entitlement-v1\"}",
    ] {
        let report = v.verify_bytes(Some(bad), NOW, 0);
        assert_eq!(report.status, SupportEntitlementStatus::Malformed);
        assert!(report.fields.is_none());
    }
}

#[test]
fn pinned_production_verifier_reports_root_not_configured_for_valid_file_and_absent_for_none() {
    let (root, signing) = keys();
    let valid_bytes = issue_test_support_entitlement(&root, &signing, &valid_spec());
    assert!(PINNED_SUPPORT_ENTITLEMENT_ROOT.is_none());
    assert!(PINNED_CAPACITY_ENTITLEMENT_ROOT.is_none());

    let pinned = SupportEntitlementVerifier::pinned();
    assert!(!pinned.has_configured_root());

    let no_root = pinned.verify_bytes(Some(&valid_bytes), NOW, 0);
    assert_eq!(no_root.status, SupportEntitlementStatus::RootNotConfigured);
    assert!(no_root.fields.is_none());
    assert_eq!(no_root.root_key_id.as_deref(), Some("support-root-2026"));

    // Paired twin with test root accepts the exact same bytes.
    assert_eq!(
        verifier(&root)
            .verify_bytes(Some(&valid_bytes), NOW, 0)
            .status,
        SupportEntitlementStatus::Valid
    );

    // Absent status paired with valid twin.
    let absent = pinned.verify_bytes(None, NOW, 0);
    assert_eq!(absent.status, SupportEntitlementStatus::Absent);
    assert!(absent.file_digest.is_none());
    assert!(absent.fields.is_none());
}

#[test]
fn domain_separation_refuses_cross_kind_envelopes_in_both_directions() {
    let (root, signing) = keys();
    let root_ref = EntitlementRootRef {
        key_id: "shared-test-root",
        verifying_key: root.verifying_key(),
    };
    let mut support_spec = valid_spec();
    support_spec.root_key_id = "shared-test-root";
    support_spec.delegation_sig_key_id = "shared-test-root";
    let support_bytes = issue_test_support_entitlement(&root, &signing, &support_spec);
    let capacity_bytes = issue_test_capacity_entitlement(
        &root,
        &signing,
        "shared-test-root",
        "cap-signer-1",
        DELEG_START,
        DELEG_END,
        r#"{"account_id":"acct-1","sequence":1}"#,
    );

    // Each verifier accepts its own kind.
    assert!(
        verify_delegated_envelope(
            &support_bytes,
            EntitlementKind::SupportDisplay,
            Some(root_ref)
        )
        .is_ok()
    );
    assert!(
        verify_delegated_envelope(
            &capacity_bytes,
            EntitlementKind::HostedCapacity,
            Some(root_ref)
        )
        .is_ok()
    );

    // Even with the exact same root key, each verifier refuses the other kind!
    let cap_as_support =
        SupportEntitlementVerifier::with_test_root("shared-test-root", root.verifying_key())
            .verify_bytes(Some(&capacity_bytes), NOW, 0);
    assert_eq!(cap_as_support.status, SupportEntitlementStatus::Malformed);
    assert!(cap_as_support.fields.is_none());

    let support_as_cap = verify_delegated_envelope(
        &support_bytes,
        EntitlementKind::HostedCapacity,
        Some(root_ref),
    )
    .unwrap_err();
    assert_eq!(support_as_cap.kind, DelegationFailureKind::Malformed);

    // Cross-kind refusal holds even when no root is configured.
    let cap_no_root =
        SupportEntitlementVerifier::pinned().verify_bytes(Some(&capacity_bytes), NOW, 0);
    assert_eq!(cap_no_root.status, SupportEntitlementStatus::Malformed);
}
