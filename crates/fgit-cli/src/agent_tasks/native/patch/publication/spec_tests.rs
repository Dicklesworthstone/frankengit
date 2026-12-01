use super::*;
use crate::agent_tasks::native::options::{Action, Options};
use fgit_agent::LogicalTime;
use fgit_schema::json::{number, object, text};
use fgit_types::{RepositoryId, RepositoryIncarnationId, TenantId};
use std::time::{Duration, Instant};

fn definition(format: GitHashAlgorithm) -> Value {
    let width = format.digest_len() * 2;
    object([
        ("schema", text("native-task-publication-v1")),
        ("publisher", text("33".repeat(16))),
        (
            "source_ref_hex",
            text(crate::agent_tasks::hex(b"refs/heads/main")),
        ),
        ("expected_base", text("a".repeat(width))),
        ("candidate_commit", text("b".repeat(width))),
        ("candidate_tree", text("c".repeat(width))),
        ("bundle_sha256", text("dd".repeat(32))),
        ("check_receipt_sha256", text("ee".repeat(32))),
        ("dispatch_before_unix_nanos", number(u64::MAX)),
        ("idempotency_nonce", text("ff".repeat(32))),
    ])
}

fn parse(value: &Value, format: GitHashAlgorithm) -> Result<Spec, String> {
    let bytes = value.encode(MAX_SPEC_BYTES).unwrap().into_bytes();
    Spec::parse(&bytes, &sha256_digest(&bytes), format)
}

fn options() -> Options {
    Options {
        storage: "/node".into(),
        tenant: TenantId::from_bytes([0x11; 16]),
        repository: RepositoryId::from_bytes([0x22; 16]),
        incarnation: RepositoryIncarnationId::from_bytes([0x44; 16]),
        directory: "/task".into(),
        sponsor: PrincipalId::from_bytes([0x55; 16]),
        format: GitHashAlgorithm::Sha1,
        maximum: 65536,
        action: Action::Show { expected: None },
    }
}

fn changed(mut value: Value, name: &str, replacement: Value) -> Value {
    if let Value::Object(fields) = &mut value {
        fields.insert(name.to_owned(), replacement);
    }
    value
}

#[test]
fn exact_spec_pins_and_closed_schema_cannot_widen_publication() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let value = definition(format);
        let bytes = value.encode(MAX_SPEC_BYTES).unwrap().into_bytes();
        let pin = sha256_digest(&bytes);
        assert!(Spec::parse(&bytes, &pin, format).is_ok());
        let mut reformatted = bytes.clone();
        reformatted.push(b'\n');
        assert!(Spec::parse(&reformatted, &pin, format).is_err());
        for bad in [
            changed(value.clone(), "force", Value::Bool(true)),
            changed(value.clone(), "idempotency_nonce", text("00".repeat(32))),
            changed(value.clone(), "dispatch_before_unix_nanos", number(0)),
            changed(value.clone(), "schema", text("native-task-check-v1")),
        ] {
            assert!(parse(&bad, format).is_err());
        }
        let mut missing = value.clone();
        if let Value::Object(fields) = &mut missing {
            fields.remove("publisher");
        }
        assert!(parse(&missing, format).is_err());
        let duplicate = String::from_utf8(bytes)
            .unwrap()
            .replacen("{", "{\"schema\":\"native-task-publication-v1\",", 1)
            .into_bytes();
        assert!(Spec::parse(&duplicate, &sha256_digest(&duplicate), format).is_err());
    }
}

#[test]
fn native_identity_and_raw_branch_bytes_remain_exact() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let value = definition(format);
        let raw = b"refs/heads/topic-\xff";
        let selected = changed(
            value.clone(),
            "source_ref_hex",
            text(crate::agent_tasks::hex(raw)),
        );
        assert_eq!(parse(&selected, format).unwrap().reference.as_bytes(), raw);
        let mut longest = b"refs/heads/".to_vec();
        longest.resize(1024, b'x');
        let selected = changed(
            value.clone(),
            "source_ref_hex",
            text(crate::agent_tasks::hex(&longest)),
        );
        assert_eq!(
            parse(&selected, format).unwrap().reference.as_bytes(),
            longest
        );
        longest.push(b'x');
        assert!(
            parse(
                &changed(
                    value.clone(),
                    "source_ref_hex",
                    text(crate::agent_tasks::hex(&longest))
                ),
                format
            )
            .is_err()
        );
        for (name, bad) in [
            ("publisher", text("AA".repeat(16))),
            (
                "source_ref_hex",
                text(crate::agent_tasks::hex(b"refs/tags/release")),
            ),
            (
                "candidate_commit",
                text("a".repeat(format.digest_len() * 2)),
            ),
            ("candidate_tree", text("0".repeat(format.digest_len() * 2))),
            (
                "expected_base",
                text("1".repeat(if format == GitHashAlgorithm::Sha1 {
                    64
                } else {
                    40
                })),
            ),
            ("check_receipt_sha256", text("e".repeat(63))),
        ] {
            assert!(
                parse(&changed(value.clone(), name, bad), format).is_err(),
                "{name}"
            );
        }
    }
}

#[test]
fn one_original_approval_has_one_key_across_retries_and_directory_moves() {
    let value = definition(GitHashAlgorithm::Sha1);
    let spec = parse(&value, GitHashAlgorithm::Sha1).unwrap();
    let approval = [7; 32];
    let key = spec.idempotency_key(&options(), &approval).unwrap();
    assert_eq!(key, spec.idempotency_key(&options(), &approval).unwrap());
    let mut moved = options();
    moved.directory = "/task-was-moved".into();
    moved.storage = "/node-was-moved".into();
    assert_eq!(key, spec.idempotency_key(&moved, &approval).unwrap());
    for domain in 0..4 {
        let mut other = options();
        match domain {
            0 => other.tenant = TenantId::from_bytes([9; 16]),
            1 => other.repository = RepositoryId::from_bytes([9; 16]),
            2 => other.incarnation = RepositoryIncarnationId::from_bytes([9; 16]),
            _ => other.sponsor = PrincipalId::from_bytes([9; 16]),
        }
        assert_ne!(key, spec.idempotency_key(&other, &approval).unwrap());
    }
    assert_ne!(key, spec.idempotency_key(&options(), &[8; 32]).unwrap());
    assert!(spec.idempotency_key(&options(), &[0; 32]).is_err());
    let bytes = value.encode(MAX_SPEC_BYTES).unwrap() + "\n";
    let reformatted = Spec::parse(
        bytes.as_bytes(),
        &sha256_digest(bytes.as_bytes()),
        GitHashAlgorithm::Sha1,
    )
    .unwrap();
    assert_ne!(
        key,
        reformatted.idempotency_key(&options(), &approval).unwrap()
    );
    let other = parse(
        &changed(value, "publisher", text("77".repeat(16))),
        GitHashAlgorithm::Sha1,
    )
    .unwrap();
    assert_ne!(key, other.idempotency_key(&options(), &approval).unwrap());
}

#[test]
fn publication_matches_every_checked_coordinate_and_requires_clean_success() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let spec = parse(&definition(format), format).unwrap();
        let bind =
            |reference: &[u8], base, candidate, tree, bundle, receipt, green, containment| {
                spec.bind_selected(
                    reference,
                    base,
                    candidate,
                    tree,
                    bundle,
                    receipt,
                    green,
                    containment,
                )
            };
        assert!(
            bind(
                spec.reference.as_bytes(),
                spec.base,
                spec.candidate,
                spec.tree,
                spec.bundle_sha256,
                spec.check_receipt_sha256,
                true,
                false
            )
            .is_ok()
        );
        for mismatch in 0..8 {
            assert!(
                bind(
                    if mismatch == 0 {
                        b"refs/heads/other"
                    } else {
                        spec.reference.as_bytes()
                    },
                    if mismatch == 1 { spec.tree } else { spec.base },
                    if mismatch == 2 {
                        spec.tree
                    } else {
                        spec.candidate
                    },
                    if mismatch == 3 { spec.base } else { spec.tree },
                    if mismatch == 4 {
                        [0x19; 32]
                    } else {
                        spec.bundle_sha256
                    },
                    if mismatch == 5 {
                        [0x20; 32]
                    } else {
                        spec.check_receipt_sha256
                    },
                    mismatch != 6,
                    mismatch == 7,
                )
                .is_err(),
                "coordinate {mismatch}"
            );
        }
    }
}

#[test]
fn elapsed_dispatch_cutoff_does_not_destroy_historical_selectors() {
    let clock = Clock {
        origin: Instant::now(),
        logical_origin: 1000,
        deadline: Instant::now() + Duration::from_secs(30),
        expiry: LogicalTime::new(30_000_001_000),
    };
    let past = changed(
        definition(GitHashAlgorithm::Sha1),
        "dispatch_before_unix_nanos",
        number(1),
    );
    let spec = parse(&past, GitHashAlgorithm::Sha1).unwrap();
    assert!(spec.authorize_now(&clock).is_err());
    assert!(spec.idempotency_key(&options(), &[7; 32]).is_ok());
    let fresh = parse(&definition(GitHashAlgorithm::Sha1), GitHashAlgorithm::Sha1).unwrap();
    assert!(fresh.authorize_now(&clock).is_ok());
}
