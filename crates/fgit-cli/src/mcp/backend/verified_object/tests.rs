//! Exact typed selectors and fail-closed proof transport classification.
use super::*;

fn args(format: GitHashAlgorithm) -> Object {
    let algorithm =
        fgit_crypto::internal_algorithm_id(fgit_crypto::IdentityDomain::RepositoryAuthorityHead);
    let digits = match format {
        GitHashAlgorithm::Sha1 => 20,
        GitHashAlgorithm::Sha256 => 32,
    };
    object([
        ("object_format", text(format.as_str())),
        ("object_id", text("ab".repeat(digits))),
        (
            "expected_head",
            text(format!(
                "alg:{}:{}",
                algorithm.code_point(),
                "11".repeat(32)
            )),
        ),
    ])
    .object()
    .unwrap()
    .clone()
}

#[test]
fn object_selectors_bind_native_domain_and_never_choose_the_servers_head() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let original = args(format);
        let query = parse(&original).unwrap();
        assert_eq!(query.object_id.algorithm(), format);
        assert_eq!(
            query.object_id.to_string(),
            original["object_id"].text().unwrap()
        );
        assert_eq!(
            head_token(query.expected_head),
            original["expected_head"].text().unwrap()
        );
        let mut missing = original.clone();
        missing.remove("expected_head");
        assert_eq!(parse(&missing).unwrap_err().code, "snapshot_required");
        missing = original.clone();
        missing.remove("object_format");
        assert_eq!(parse(&missing).unwrap_err().code, "invalid_object_format");
        missing = original;
        missing.remove("object_id");
        assert_eq!(parse(&missing).unwrap_err().code, "object_id_required");
    }
}

#[test]
fn object_identity_is_exact_lowercase_and_matches_its_explicit_domain() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let original = args(format);
        let id = original["object_id"].text().unwrap().to_owned();
        for value in [
            String::new(),
            "ab".into(),
            id[..id.len() - 1].into(),
            format!("{id}a"),
            id.to_ascii_uppercase(),
            format!("sha1:{id}"),
            format!("0x{id}"),
            format!(" {id}"),
            format!("{id}\n"),
            "g".repeat(id.len()),
        ] {
            let mut invalid = original.clone();
            invalid.insert("object_id".into(), text(value));
            assert_eq!(parse(&invalid).unwrap_err().code, "invalid_object_id");
        }
        let mut invalid = original.clone();
        invalid.insert(
            "object_format".into(),
            text(if format == GitHashAlgorithm::Sha1 {
                "sha256"
            } else {
                "sha1"
            }),
        );
        assert_eq!(parse(&invalid).unwrap_err().code, "invalid_object_id");
        for field in ["object_format", "object_id", "expected_head"] {
            let mut invalid = original.clone();
            invalid.insert(field.into(), Value::Null);
            assert_eq!(parse(&invalid).unwrap_err().code, "expected_string");
        }
        // Zero is a valid absence query; it is not silently coerced to a root.
        let mut zero = original;
        zero.insert("object_id".into(), text("0".repeat(id.len())));
        assert!(parse(&zero).is_ok());
    }
}

#[test]
fn closed_shape_and_pin_grammar_cannot_add_a_reference_or_authority_override() {
    let original = args(GitHashAlgorithm::Sha256);
    for field in [
        "principal",
        "storage",
        "tenant",
        "repository",
        "ref_hex",
        "path_hex",
        "visibility",
        "force",
        "offset",
        "limit",
        "idempotency_key",
    ] {
        let mut invalid = original.clone();
        invalid.insert(field.into(), text("untrusted"));
        assert_eq!(parse(&invalid).unwrap_err().code, "unknown_argument");
    }
    for value in ["", "SHA1", "sha-256", "blake3"] {
        let mut invalid = original.clone();
        invalid.insert("object_format".into(), text(value));
        assert_eq!(parse(&invalid).unwrap_err().code, "invalid_object_format");
    }
    for value in [
        String::new(),
        "not-a-head".into(),
        "alg:01:1111".into(),
        "x".repeat(141),
    ] {
        let mut invalid = original.clone();
        invalid.insert("expected_head".into(), text(value));
        assert!(parse(&invalid).is_err());
    }
    let schema = tool().schema;
    let schema = schema.object().unwrap();
    assert_eq!(schema["additionalProperties"], Value::Bool(false));
    assert_eq!(schema["properties"].object().unwrap().len(), 3);
}

#[test]
fn absence_is_proved_while_policy_or_verification_refusals_remain_errors() {
    use fgit_node::VerifiedObjectReadRefusal as Refusal;
    let hidden = read_refusal(Refusal::ObjectUnavailable);
    assert_eq!(hidden.code, "source_unavailable");
    assert!(!hidden.invalid);
    assert_eq!(
        read_refusal(Refusal::InvalidObject).code,
        "invalid_verified_object_query"
    );
    assert_eq!(
        read_refusal(Refusal::SnapshotMoved).code,
        "source_snapshot_moved"
    );
    assert_eq!(
        read_refusal(Refusal::UnsupportedLayout).code,
        "verified_object_layout_unavailable"
    );
    assert_eq!(
        read_refusal(Refusal::Cancelled).code,
        "verified_object_cancelled"
    );
    assert_eq!(
        read_refusal(Refusal::BoundExceeded("frame")).code,
        "verified_object_proof_limit"
    );
    assert_eq!(
        proof_refusal(VerifiedObjectRefusal::ObjectMismatch).code,
        "verified_object_proof_refused"
    );
    assert_eq!(
        proof_refusal(VerifiedObjectRefusal::BoundExceeded("frame")).code,
        "verified_object_proof_limit"
    );
    assert_eq!(
        proof_refusal(VerifiedObjectRefusal::Cancelled).code,
        "verified_object_cancelled"
    );
    assert!(checkpoint(&|| true).is_ok());
    assert_eq!(
        checkpoint(&|| false).unwrap_err().code,
        "verified_object_cancelled"
    );
}
