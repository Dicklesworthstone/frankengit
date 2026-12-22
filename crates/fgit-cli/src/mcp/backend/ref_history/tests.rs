use super::*;

fn args(fields: impl IntoIterator<Item = (&'static str, Value)>) -> Object {
    fields
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value))
        .collect()
}
fn base() -> Object {
    args([("reference", text("refs/heads/topic"))])
}

#[test]
fn mcp_raw_names_and_canonical_u64_cursors_remain_exact() {
    let selected = parse(&base(), GitHashAlgorithm::Sha1).unwrap();
    assert_eq!(selected.reference.as_bytes(), b"refs/heads/topic");
    assert_eq!(selected.native.limit, 50);
    let mut raw = args([("ref_hex", text(hex(b"refs/heads/raw-\xff")))]);
    let selected = parse(&raw, GitHashAlgorithm::Sha256).unwrap();
    assert_eq!(selected.reference.as_bytes(), b"refs/heads/raw-\xff");
    raw.insert("before_decision".into(), text(u64::MAX.to_string()));
    assert_eq!(
        parse(&raw, GitHashAlgorithm::Sha256).unwrap_err().code,
        "snapshot_required"
    );
    raw.insert(
        "expected_head".into(),
        text(format!("alg:1:{}", "ab".repeat(32))),
    );
    assert_eq!(
        parse(&raw, GitHashAlgorithm::Sha256)
            .unwrap()
            .native
            .before_decision
            .unwrap()
            .get(),
        u64::MAX,
    );
    for value in ["0", "00", "01", "-1", "18446744073709551616", "1.0"] {
        raw.insert("before_decision".into(), text(value));
        assert!(parse(&raw, GitHashAlgorithm::Sha256).is_err(), "{value}");
    }
    raw.insert("before_decision".into(), json::number(1));
    assert_eq!(
        parse(&raw, GitHashAlgorithm::Sha256).unwrap_err().code,
        "expected_string"
    );
}

#[test]
fn mcp_rejects_scope_overrides_ambiguous_names_and_expanded_work() {
    for (field, value) in [
        ("ref_hex", text(hex(b"refs/heads/topic"))),
        ("reference", text("HEAD")),
        ("reference", text("refs/heads/topic@{1}")),
        ("object_format", text("sha256")),
        ("limit", json::number(0)),
        ("limit", json::number(101)),
        ("limit", text("10")),
        ("max_history_edges", json::number(4097)),
        ("max_decisions", json::number(65537)),
        ("max_ref_state_bytes", json::number(67108865)),
        ("principal", text("admin")),
        ("idempotency_key", text("key")),
        ("expected_ref_tip", text("00")),
        ("at_commit", text("00")),
    ] {
        let mut values = base();
        values.insert(field.into(), value);
        assert!(parse(&values, GitHashAlgorithm::Sha1).is_err(), "{field}");
    }
    for (field, maximum) in [
        ("limit", 100),
        ("max_history_edges", 4096),
        ("max_decisions", 65536),
        ("max_ref_state_bytes", 67108864),
    ] {
        for value in [1, maximum] {
            let mut values = base();
            values.insert(field.into(), json::number(value));
            assert!(
                parse(&values, GitHashAlgorithm::Sha1).is_ok(),
                "{field}={value}"
            );
        }
    }
    assert!(parse(&Object::new(), GitHashAlgorithm::Sha1).is_err());
    for value in ["FF", "0", "", "gg"] {
        assert!(parse(&args([("ref_hex", text(value))]), GitHashAlgorithm::Sha1).is_err());
    }
}

#[test]
fn mcp_registry_preserves_a_bounded_read_without_transaction_identity() {
    let entry = fgit_schema::mcp::REGISTRY
        .iter()
        .find(|entry| entry.name == NAME)
        .unwrap();
    assert_eq!(entry.budget.max_output_bytes as usize, MAX_RESULT_BYTES);
    assert_eq!(
        entry.read_mutation,
        fgit_schema::mcp::ReadMutationClass::ReadOnly
    );
    assert_eq!(
        entry.idempotency,
        fgit_schema::mcp::IdempotencyRequirement::NotApplicable
    );
    assert!(entry.description.contains("trusted-local"));
    assert!(
        !entry
            .input_fields
            .iter()
            .any(|field| field.name == "idempotency_key")
    );
}
