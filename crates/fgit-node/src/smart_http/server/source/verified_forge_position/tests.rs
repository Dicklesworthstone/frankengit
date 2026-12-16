use super::*;
use fgit_identity::agent::SOURCE_VERIFIED_READ;
use fgit_wire::smart_http::{HttpLimits, head};

fn envelope(method: &str, target: &str, extra: &str) -> Vec<u8> {
    format!("{method} {target} HTTP/1.1\r\nHost: local\r\n{extra}\r\n").into_bytes()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn query(stream: &[u8]) -> String {
    format!(
        "stream_hex={}&expected_head=alg:1:{}",
        hex(stream),
        "cd".repeat(32),
    )
}

#[test]
fn forge_position_proof_route_requires_the_explicit_proof_read_operation() {
    let target = format!(
        "/repo.git/api/v1/source/verified-forge-position?{}",
        query(b"issue/1")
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
        assert!(Request::parse(&parsed).is_err(), "{method} {extra}");
    }
    for target in [
        "/../repo.git/api/v1/source/verified-forge-position?x=1",
        "/repo.git/api/v1/source/verified-forge-position",
        "/repo.git/api/v1/source/verified-forge-position?",
    ] {
        let bytes = envelope("GET", target, "");
        let parsed = head::parse(&bytes, HttpLimits::default()).unwrap().unwrap();
        assert!(Request::parse(&parsed).is_err(), "{target}");
    }
}

#[test]
fn forge_position_selection_enforces_canonical_hex_slug_and_field_bounds() {
    let value = query(b"issue/1");
    let selected = Request {
        repository_route: "/repo.git",
        query: &value,
    }
    .selection()
    .unwrap();
    assert_eq!(selected.stream.as_str(), "issue/1");

    // Maximum-length (64-byte) canonical slug is accepted.
    let max_slug = "a".repeat(AsciiSlug::MAX_LEN);
    let max_query = query(max_slug.as_bytes());
    let selected = Request {
        repository_route: "/repo.git",
        query: &max_query,
    }
    .selection()
    .unwrap();
    assert_eq!(selected.stream.as_str(), max_slug);

    // Unknown or duplicate query fields fail closed with 400.
    for tail in [
        "&principal=admin",
        "&stream_hex=69737375652f32",
        "&expected_head=alg:1:00",
        "&object_id=00",
        "&ref_hex=726566732f68656164732f6d61696e",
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
        assert_eq!(
            err.code,
            "unknown_or_duplicate_verified_forge_position_field"
        );
    }

    // Flood beyond 8 fields fails closed with 413 Too Large.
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

    // Invalid hex values (empty, odd length, uppercase, over 64-byte slug ceiling).
    let over_max = "61".repeat(AsciiSlug::MAX_LEN + 1);
    for bad_hex in ["", "6", "69737375652F31", "zz", &over_max] {
        let bad = format!(
            "stream_hex={bad_hex}&expected_head=alg:1:{}",
            "cd".repeat(32)
        );
        let err = Request {
            repository_route: "/repo.git",
            query: &bad,
        }
        .selection()
        .err()
        .expect(bad_hex);
        assert!(matches!(err.status, Status::BadRequest), "{bad_hex}");
        assert_eq!(err.code, "invalid_hex_bytes");
    }

    // Valid hex encoding bytes outside `AsciiSlug::byte_is_permitted`
    // (uppercase ASCII, NUL/control byte, space, colon, backslash).
    for bad_slug in [
        b"ISSUE/1".as_slice(),
        b"issue/1\x00",
        b"issue 1",
        b"issue:1",
        b"issue\\1",
    ] {
        let bad = query(bad_slug);
        let err = Request {
            repository_route: "/repo.git",
            query: &bad,
        }
        .selection()
        .err()
        .expect("invalid slug must refuse");
        assert!(matches!(err.status, Status::BadRequest));
        assert_eq!(err.code, "invalid_stream");
    }

    // Missing required fields refuse with 400.
    for missing in ["stream_hex", "expected_head"] {
        let bad = value
            .split('&')
            .filter(|field| !field.starts_with(&format!("{missing}=")))
            .collect::<Vec<_>>()
            .join("&");
        let err = Request {
            repository_route: "/repo.git",
            query: &bad,
        }
        .selection()
        .err()
        .expect(missing);
        assert!(matches!(err.status, Status::BadRequest), "{missing}");
        assert_eq!(err.code, "verified_forge_position_selection_required");
    }
}

#[test]
fn restricted_scope_and_refusals_map_to_expected_http_statuses() {
    let invalid = read_error(VerifiedForgePositionReadRefusal::InvalidStream);
    assert!(matches!(invalid.status, Status::BadRequest));
    assert_eq!(invalid.code, "invalid_verified_forge_position_query");

    assert!(matches!(
        read_error(VerifiedForgePositionReadRefusal::BoundExceeded(
            "frame bytes"
        ))
        .status,
        Status::TooLarge
    ));
    let hidden = read_error(VerifiedForgePositionReadRefusal::ForgePositionUnavailable);
    assert!(matches!(hidden.status, Status::NotFound));
    assert_eq!(hidden.code, "not_found");
    assert!(matches!(
        read_error(VerifiedForgePositionReadRefusal::SnapshotMoved).status,
        Status::Conflict
    ));
    let layout = read_error(VerifiedForgePositionReadRefusal::UnsupportedLayout);
    assert!(matches!(layout.status, Status::Conflict));
    assert_eq!(layout.code, "verified_forge_position_layout_unavailable");
    assert!(matches!(
        read_error(VerifiedForgePositionReadRefusal::Cancelled).status,
        Status::Timeout
    ));
}

#[test]
fn encoded_target_ceiling_applies_before_forge_position_proof_selection() {
    let limits = HttpLimits::default();
    let prefix = "/repo.git/api/v1/source/verified-forge-position?";
    let target = prefix.to_owned() + &"x".repeat(4096 - prefix.len());
    let bytes = envelope("GET", &target, "");
    assert!(head::parse(&bytes, limits).unwrap().is_some());
    let bytes = envelope("GET", &(target + "x"), "");
    assert!(head::parse(&bytes, limits).is_err());
}
