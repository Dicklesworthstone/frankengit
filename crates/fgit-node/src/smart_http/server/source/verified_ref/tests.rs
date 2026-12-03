use super::*;
use fgit_identity::agent::SOURCE_VERIFIED_READ;
use fgit_wire::smart_http::{HttpLimits, head};

fn envelope(method: &str, target: &str, extra: &str) -> Vec<u8> {
    format!("{method} {target} HTTP/1.1\r\nHost: local\r\n{extra}\r\n").into_bytes()
}

fn query() -> String {
    format!(
        "ref_hex=726566732f68656164732f6d61696e&expected_head=alg:1:{}",
        "ab".repeat(32)
    )
}

#[test]
fn ref_proof_route_is_read_only_and_has_its_own_sponsored_operation() {
    let target = format!("/repo.git/api/v1/source/verified-ref?{}", query());
    let bytes = envelope("GET", &target, "");
    let parsed = head::parse(&bytes, HttpLimits::default()).unwrap().unwrap();
    let request = Request::parse(&parsed).unwrap().unwrap();
    assert_eq!(request.repository_route, "/repo.git");
    assert!(request.selection().is_ok());
    let routed = super::super::Request::parse(&parsed).unwrap();
    assert!(!routed.is_mutation());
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
        "/../repo.git/api/v1/source/verified-ref?x=1",
        "/repo.git/api/v1/source/verified-ref",
    ] {
        let bytes = envelope("GET", target, "");
        let parsed = head::parse(&bytes, HttpLimits::default()).unwrap().unwrap();
        assert!(Request::parse(&parsed).is_err());
    }
}

#[test]
fn selection_keeps_raw_ref_bytes_and_rejects_extra_authority_or_noncanonical_inputs() {
    let value = query();
    let request = Request {
        repository_route: "/repo.git",
        query: &value,
    };
    assert_eq!(
        request.selection().unwrap().reference.as_bytes(),
        b"refs/heads/main"
    );
    let raw = value.replace("6d61696e", "7261772dff");
    assert_eq!(
        Request {
            repository_route: "/repo.git",
            query: &raw,
        }
        .selection()
        .unwrap()
        .reference
        .as_bytes(),
        b"refs/heads/raw-\xff"
    );
    for tail in [
        "&principal=admin",
        "&object_id=1234",
        "&ref_hex=61",
        "&expected_head=alg:1:00",
        "&force=true",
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
        assert_eq!(err.code, "unknown_or_duplicate_verified_ref_field");
    }
    let flood = value.clone() + "&a=1&b=2&c=3&d=4&e=5&f=6&g=7";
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
    for name in [
        "",
        "61",
        "726566732f68656164732f6D61696e",
        "726566732f68656164732f",
        "726566732f68656164732f6100",
        "726566732f68656164732f612e2e62",
    ] {
        let bad = value.replace("726566732f68656164732f6d61696e", name);
        assert!(
            Request {
                repository_route: "/repo.git",
                query: &bad,
            }
            .selection()
            .is_err()
        );
    }
    let no_pin = value.split_once("&expected_head=").unwrap().0;
    assert!(
        Request {
            repository_route: "/repo.git",
            query: no_pin,
        }
        .selection()
        .is_err()
    );
}

#[test]
fn hidden_witness_refusal_is_not_rendered_as_an_authorized_absence_proof() {
    let hidden = read_error(VerifiedRefReadRefusal::RefUnavailable);
    assert!(matches!(hidden.status, Status::NotFound));
    assert_eq!(hidden.code, "not_found");
    assert!(matches!(
        read_error(VerifiedRefReadRefusal::SnapshotMoved).status,
        Status::Conflict
    ));
    assert!(matches!(
        read_error(VerifiedRefReadRefusal::UnsupportedLayout).status,
        Status::Conflict
    ));
}

#[test]
fn encoded_target_ceiling_applies_before_ref_proof_selection() {
    let limits = HttpLimits::default();
    let prefix = "/repo.git/api/v1/source/verified-ref?";
    let target = prefix.to_owned() + &"x".repeat(4096 - prefix.len());
    let bytes = envelope("GET", &target, "");
    assert!(head::parse(&bytes, limits).unwrap().is_some());
    let bytes = envelope("GET", &(target + "x"), "");
    assert!(head::parse(&bytes, limits).is_err());
}
