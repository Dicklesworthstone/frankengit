#![forbid(unsafe_code)]
//! Actual TCP ref proofs from persisted repositories. The client retains the
//! authority pin and query before decoding the response.

#[allow(dead_code)]
#[path = "source_http/support.rs"]
pub mod support;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use fgit_authority::authority_head_identity;
use fgit_types::{GitHashAlgorithm, RefName, RepositoryAuthorityHeadId, RootLayoutVersion};
use fgit_verified_read::{
    PinnedAuthorityHead, VerifiedMembership, VerifiedReadAnswer, decode_verified_read_envelope,
    verify_envelope,
};
use support::*;

fn pin(node: &fgit_node::OneNode) -> (RepositoryAuthorityHeadId, PinnedAuthorityHead) {
    let selected = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .unwrap();
    let body = selected.body().unwrap();
    (
        authority_head_identity(&body).unwrap(),
        PinnedAuthorityHead::new(body),
    )
}

fn head_token(head: RepositoryAuthorityHeadId) -> String {
    let id = head.as_internal_object_id();
    format!(
        "alg:{}:{}",
        id.algorithm().code_point(),
        hex(id.digest().as_bytes())
    )
}

fn query(head: RepositoryAuthorityHeadId, name: &[u8]) -> String {
    format!(
        "/api/v1/source/verified-ref?ref_hex={}&expected_head={}",
        hex(name),
        head_token(head)
    )
}

fn get(
    client: &Endpoint,
    target: &str,
    credential: char,
    extra: &str,
    method: &str,
) -> (u16, String, Vec<u8>) {
    let mut socket = TcpStream::connect(client.address).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    write!(
        socket,
        "{method} {}{target} HTTP/1.1\r\nHost: local\r\nAuthorization: Bearer {}\r\nConnection: close\r\n{extra}\r\n",
        client.route,
        credential.to_string().repeat(64)
    )
    .unwrap();
    let mut bytes = Vec::new();
    socket.take(128 * 1024).read_to_end(&mut bytes).unwrap();
    let split = bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap()
        + 4;
    let headers = String::from_utf8(bytes[..split].to_vec()).unwrap();
    let status = headers.split_whitespace().nth(1).unwrap().parse().unwrap();
    let length: usize = headers
        .lines()
        .find_map(|line| line.strip_prefix("Content-Length: "))
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(length, bytes.len() - split);
    (status, headers, bytes[split..].to_vec())
}

#[test]
fn tcp_presence_and_absence_are_proofs_only_after_authentication_and_exact_head_selection() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = Scratch::new();
        let config = root
            .config(format)
            .with_root_layout(RootLayoutVersion::RefStateMerkleV2);
        let (node, commit) = fixture_with_config(&root, format, config.clone());
        let (expected, trusted) = pin(&node);
        let before = generation(&node);
        let credentials_path = root.0.join("credentials");
        let _ = credentials(&node, &credentials_path);
        let server = Server::start(node, &credentials_path, 9, true, false);
        for (name, present) in [
            (b"refs/heads/main".as_slice(), true),
            (b"refs/heads/aaa".as_slice(), false),
            (b"refs/heads/zzz".as_slice(), false),
        ] {
            let reference = RefName::try_new(name).unwrap();
            let (status, headers, bytes) =
                get(&server.client, &query(expected, name), 'a', "", "GET");
            assert_eq!(status, 200, "{headers} {}", String::from_utf8_lossy(&bytes));
            assert!(headers.contains("Content-Type: application/vnd.frankengit.verified-read\r\n"));
            let proof = decode_verified_read_envelope(&bytes, Default::default()).unwrap();
            assert_eq!(
                verify_envelope(&trusted, &proof).unwrap(),
                if present {
                    VerifiedMembership::Ref
                } else {
                    VerifiedMembership::RefAbsence
                }
            );
            match proof.answer() {
                VerifiedReadAnswer::RefMembership { name, oid, .. } if present => {
                    assert_eq!(name, &reference);
                    assert_eq!(*oid, commit);
                }
                VerifiedReadAnswer::AuthorizedRefAbsence { absence, .. } if !present => {
                    assert_eq!(absence.name(), &reference);
                }
                _ => panic!("wrong ref proof answer"),
            }
            let mut altered = bytes;
            *altered.last_mut().unwrap() ^= 1;
            assert!(
                decode_verified_read_envelope(&altered, Default::default())
                    .and_then(|value| verify_envelope(&trusted, &value))
                    .is_err()
            );
        }
        let target = query(expected, b"refs/heads/main");
        let denied = get(&server.client, &target, 'b', "", "GET");
        assert_eq!(denied.0, 403);
        assert!(decode_verified_read_envelope(&denied.2, Default::default()).is_err());
        let wrong = target.replace(
            &head_token(expected),
            &format!(
                "alg:{}:{}",
                expected.as_internal_object_id().algorithm().code_point(),
                "00".repeat(32)
            ),
        );
        assert_eq!(get(&server.client, &wrong, 'a', "", "GET").0, 409);
        assert_eq!(
            get(
                &server.client,
                &target,
                'a',
                "Idempotency-Key: no-write\r\n",
                "GET"
            )
            .0,
            400
        );
        assert_eq!(get(&server.client, &target, 'a', "", "POST").0, 405);
        assert_eq!(
            get(
                &server.client,
                &(target.clone() + "&principal=admin"),
                'a',
                "",
                "GET"
            )
            .0,
            400
        );
        let noncanonical = target.replace(
            &hex(b"refs/heads/main"),
            &hex(b"refs/heads/main").to_ascii_uppercase(),
        );
        assert_eq!(get(&server.client, &noncanonical, 'a', "", "GET").0, 400);
        let _ = server.finish();
        let node = reopen(&config);
        assert_eq!(
            generation(&node),
            before,
            "proof reads publish no transactions"
        );
        assert_eq!(pin(&node).0, expected);
        node.shutdown().unwrap();
    }
}

#[test]
fn disabled_source_and_legacy_layout_refuse_without_migration_or_a_proof() {
    for enabled in [true, false] {
        let root = Scratch::new();
        let (node, _) = fixture(&root, GitHashAlgorithm::Sha1);
        let (expected, _) = pin(&node);
        let credentials_path = root.0.join("credentials");
        let _ = credentials(&node, &credentials_path);
        let server = Server::start(node, &credentials_path, 1, enabled, false);
        let (status, _, bytes) = get(
            &server.client,
            &query(expected, b"refs/heads/absent"),
            'a',
            "",
            "GET",
        );
        assert_eq!(status, if enabled { 409 } else { 403 });
        assert!(decode_verified_read_envelope(&bytes, Default::default()).is_err());
        let _ = server.finish();
    }
}
