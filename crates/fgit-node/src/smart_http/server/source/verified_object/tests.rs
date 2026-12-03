use super::*;
use fgit_identity::agent::SOURCE_VERIFIED_READ;
use fgit_wire::smart_http::{HttpLimits, head};

fn envelope(method: &str, target: &str, extra: &str) -> Vec<u8> {
    format!("{method} {target} HTTP/1.1\r\nHost: local\r\n{extra}\r\n").into_bytes()
}

fn query(format: GitHashAlgorithm) -> String {
    format!(
        "object_format={}&object_id={}&expected_head=alg:1:{}",
        format.as_str(),
        "ab".repeat(format.digest_len()),
        "cd".repeat(32),
    )
}

#[test]
fn object_proof_route_requires_the_explicit_proof_read_operation() {
    let target = format!(
        "/repo.git/api/v1/source/verified-object?{}",
        query(GitHashAlgorithm::Sha256)
    );
    let bytes = envelope("GET", &target, "");
    let parsed = head::parse(&bytes, HttpLimits::default()).unwrap().unwrap();
    let request = Request::parse(&parsed).unwrap().unwrap();
    assert_eq!(request.repository_route, "/repo.git");
    assert!(request.selection().is_ok());
    let routed = super::super::Request::parse(&parsed).unwrap();
    assert!(!routed.is_mutation());
    assert!(routed.requires_verified_read());
    assert_eq!(routed.agent_operation(), Some(SOURCE_VERIFIED_READ));
    for (method, extra) in [
        ("POST", ""),
        ("HEAD", ""),
        ("GET", "Content-Length: 1\r\n"),
        ("GET", "Git-Protocol: version=2\r\n"),
        ("GET", "Content-Type: application/json\r\n"),
    ] {
        let bytes = envelope(method, &target, extra);
        let parsed = head::parse(&bytes, HttpLimits::default()).unwrap().unwrap();
        assert!(Request::parse(&parsed).is_err());
    }
    for target in [
        "/../repo.git/api/v1/source/verified-object?x=1",
        "/repo.git/api/v1/source/verified-object",
    ] {
        let bytes = envelope("GET", target, "");
        let parsed = head::parse(&bytes, HttpLimits::default()).unwrap().unwrap();
        assert!(Request::parse(&parsed).is_err());
    }
}

#[test]
fn object_selection_preserves_the_native_hash_domain_and_canonical_query() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let value = query(format);
        let request = Request {
            repository_route: "/repo.git",
            query: &value,
        };
        let selected = request.selection().unwrap();
        assert_eq!(selected.oid.algorithm(), format);
        assert_eq!(selected.oid.to_string(), "ab".repeat(format.digest_len()));
        // Zero is a well-formed exact absence query, not a request to infer a tip.
        let zero = value.replace(
            &"ab".repeat(format.digest_len()),
            &"00".repeat(format.digest_len()),
        );
        assert!(
            Request {
                repository_route: "/repo.git",
                query: &zero
            }
            .selection()
            .is_ok()
        );
        for tail in [
            "&principal=admin",
            "&object_id=00",
            "&object_format=sha256",
            "&expected_head=alg:1:00",
            "&ref_hex=726566732f68656164732f6d61696e",
            "&path_hex=617070",
            "&mode=snapshot",
        ] {
            let bad = value.clone() + tail;
            let err = Request {
                repository_route: "/repo.git",
                query: &bad,
            }
            .selection()
            .err()
            .expect(tail);
            assert!(matches!(err.status, Status::BadRequest), "{tail}");
            assert_eq!(err.code, "unknown_or_duplicate_verified_object_field");
        }
        let flood = value.clone() + "&a=1&b=2&c=3&d=4&e=5&f=6";
        assert!(matches!(
            Request {
                repository_route: "/repo.git",
                query: &flood,
            }
            .selection()
            .err()
            .expect("excess fields must fail closed")
            .status,
            Status::TooLarge
        ));
        for oid in [
            "",
            "ab",
            &"ab".repeat(format.digest_len() + 1),
            &"AB".repeat(format.digest_len()),
            &"ab".repeat(format.digest_len() - 1),
        ] {
            let bad = value.replace(&"ab".repeat(format.digest_len()), oid);
            assert!(
                Request {
                    repository_route: "/repo.git",
                    query: &bad
                }
                .selection()
                .is_err(),
                "{oid}"
            );
        }
        for missing in ["object_format", "object_id", "expected_head"] {
            let bad = value
                .split('&')
                .filter(|field| !field.starts_with(&format!("{missing}=")))
                .collect::<Vec<_>>()
                .join("&");
            assert!(
                Request {
                    repository_route: "/repo.git",
                    query: &bad
                }
                .selection()
                .is_err()
            );
        }
        let unknown = value.replace(format.as_str(), "sha512");
        assert!(
            Request {
                repository_route: "/repo.git",
                query: &unknown
            }
            .selection()
            .is_err()
        );
    }
}

#[test]
fn restricted_scope_and_missing_witness_never_render_as_an_absence_answer() {
    assert!(matches!(
        read_error(VerifiedObjectReadRefusal::BoundExceeded("frame bytes")).status,
        Status::TooLarge
    ));
    let hidden = read_error(VerifiedObjectReadRefusal::ObjectUnavailable);
    assert!(matches!(hidden.status, Status::NotFound));
    assert_eq!(hidden.code, "not_found");
    assert!(matches!(
        read_error(VerifiedObjectReadRefusal::SnapshotMoved).status,
        Status::Conflict
    ));
    assert!(matches!(
        read_error(VerifiedObjectReadRefusal::UnsupportedLayout).status,
        Status::Conflict
    ));
    assert!(matches!(
        read_error(VerifiedObjectReadRefusal::Cancelled).status,
        Status::Timeout
    ));
}

#[test]
fn encoded_target_ceiling_applies_before_object_proof_selection() {
    let limits = HttpLimits::default();
    let prefix = "/repo.git/api/v1/source/verified-object?";
    let target = prefix.to_owned() + &"x".repeat(4096 - prefix.len());
    let bytes = envelope("GET", &target, "");
    assert!(head::parse(&bytes, limits).unwrap().is_some());
    let bytes = envelope("GET", &(target + "x"), "");
    assert!(head::parse(&bytes, limits).is_err());
}
