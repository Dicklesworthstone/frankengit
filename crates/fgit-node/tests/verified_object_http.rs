#![forbid(unsafe_code)]
//! Actual TCP V2 object proofs under a retained, independently selected head.

#[allow(dead_code)]
#[path = "source_http/support.rs"]
pub mod support;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use fgit_authority::authority_head_identity;
use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_types::{GitHashAlgorithm, GitOid, RepositoryAuthorityHeadId, RootLayoutVersion};
use fgit_verified_read::{
    decode_verified_read_envelope_v2,
    object::{MAX_VERIFIED_OBJECT_FRAME_BYTES, verify_object_against_head_while},
};
use support::*;

fn pin(node: &fgit_node::OneNode) -> RepositoryAuthorityHeadId {
    let selected = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .unwrap();
    authority_head_identity(&selected.body().unwrap()).unwrap()
}

fn head_token(head: RepositoryAuthorityHeadId) -> String {
    let id = head.as_internal_object_id();
    format!(
        "alg:{}:{}",
        id.algorithm().code_point(),
        hex(id.digest().as_bytes())
    )
}

fn query(head: RepositoryAuthorityHeadId, oid: GitOid) -> String {
    format!(
        "/api/v1/source/verified-object?object_format={}&object_id={oid}&expected_head={}",
        oid.algorithm().as_str(),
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
    ).unwrap();
    let mut bytes = Vec::new();
    socket.take(512 * 1024).read_to_end(&mut bytes).unwrap();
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
    assert_eq!(
        length,
        bytes.len() - split,
        "success never truncates an envelope"
    );
    (status, headers, bytes[split..].to_vec())
}

#[test]
fn tcp_object_membership_absence_and_reopen_preserve_query_domain_and_trusted_head() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = Scratch::new();
        let config = root
            .config(format)
            .with_root_layout(RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2);
        let (node, commit) = fixture_with_config(&root, format, config.clone());
        let expected = pin(&node);
        let before = generation(&node);
        let credentials_path = root.0.join("credentials");
        let _ = credentials(&node, &credentials_path);
        let server = Server::start(node, &credentials_path, 12, true, false);
        let mut retained = None;
        for (oid, present) in [
            (commit, true),
            (git_object_id(format, GitObjectKind::Blob, TEXT), true),
            (
                GitOid::from_hex(format, &"00".repeat(format.digest_len())).unwrap(),
                false,
            ),
            (
                GitOid::from_hex(format, &"ff".repeat(format.digest_len())).unwrap(),
                false,
            ),
        ] {
            let (status, headers, bytes) =
                get(&server.client, &query(expected, oid), 'a', "", "GET");
            assert_eq!(status, 200, "{headers} {}", String::from_utf8_lossy(&bytes));
            assert!(
                headers.contains("Content-Type: application/vnd.frankengit.verified-read-v2\r\n")
            );
            assert!(headers.contains("Cache-Control: no-store\r\n"));
            assert!(bytes.len() <= MAX_VERIFIED_OBJECT_FRAME_BYTES);
            let proof = decode_verified_read_envelope_v2(&bytes, Default::default()).unwrap();
            let verified =
                verify_object_against_head_while(expected, oid, &proof, &|| true).unwrap();
            assert_eq!(verified.object_id, oid);
            assert_eq!(verified.object_format, format);
            assert_eq!(verified.present, present);
            if oid == commit {
                retained = Some(bytes.clone());
            }
            let mut changed = bytes;
            *changed.last_mut().unwrap() ^= 1;
            assert!(
                decode_verified_read_envelope_v2(&changed, Default::default())
                    .ok()
                    .and_then(|value| verify_object_against_head_while(
                        expected,
                        oid,
                        &value,
                        &|| true
                    )
                    .ok())
                    .is_none()
            );
        }
        let target = query(expected, commit);
        let denied = get(&server.client, &target, 'b', "", "GET");
        assert_eq!(denied.0, 403);
        assert!(decode_verified_read_envelope_v2(&denied.2, Default::default()).is_err());
        let wrong = target.replace(
            &head_token(expected),
            &format!(
                "alg:{}:{}",
                expected.as_internal_object_id().algorithm().code_point(),
                "00".repeat(32)
            ),
        );
        assert_eq!(get(&server.client, &wrong, 'a', "", "GET").0, 409);
        let other = match format {
            GitHashAlgorithm::Sha1 => GitHashAlgorithm::Sha256,
            GitHashAlgorithm::Sha256 => GitHashAlgorithm::Sha1,
        };
        let wrong_domain = GitOid::from_hex(other, &"ab".repeat(other.digest_len())).unwrap();
        assert_eq!(
            get(
                &server.client,
                &query(expected, wrong_domain),
                'a',
                "",
                "GET"
            )
            .0,
            400
        );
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
        let noncanonical = target.replace(&commit.to_string(), &"AB".repeat(format.digest_len()));
        assert_eq!(get(&server.client, &noncanonical, 'a', "", "GET").0, 400);
        let missing = target.split("&expected_head=").next().unwrap();
        assert_eq!(get(&server.client, missing, 'a', "", "GET").0, 400);
        let _ = server.finish();
        let node = reopen(&config);
        assert_eq!(
            generation(&node),
            before,
            "proof reads publish no transactions"
        );
        assert_eq!(pin(&node), expected);
        let reopened = Server::start(node, &credentials_path, 1, true, false);
        let response = get(&reopened.client, &target, 'a', "", "GET");
        assert_eq!(response.0, 200);
        assert_eq!(
            response.2,
            retained.unwrap(),
            "reopen preserves canonical proof bytes"
        );
        let _ = reopened.finish();
    }
}

#[test]
fn disabled_source_and_unsupported_layouts_never_return_a_proof_or_migrate() {
    for (layout, enabled) in [
        (RootLayoutVersion::LegacyWholeBody, true),
        (RootLayoutVersion::RefStateMerkleV2, true),
        (RootLayoutVersion::RefStateAndObjectClosureMerkleV2, true),
        (
            RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2,
            false,
        ),
    ] {
        let root = Scratch::new();
        let config = root.config(GitHashAlgorithm::Sha1).with_root_layout(layout);
        let (node, commit) = fixture_with_config(&root, GitHashAlgorithm::Sha1, config.clone());
        let expected = pin(&node);
        let before = generation(&node);
        let credentials_path = root.0.join("credentials");
        let _ = credentials(&node, &credentials_path);
        let server = Server::start(node, &credentials_path, 1, enabled, false);
        let (status, _, bytes) = get(&server.client, &query(expected, commit), 'a', "", "GET");
        assert_eq!(status, if enabled { 409 } else { 403 });
        assert!(decode_verified_read_envelope_v2(&bytes, Default::default()).is_err());
        let _ = server.finish();
        let node = reopen(&config);
        assert_eq!(generation(&node), before);
        assert_eq!(pin(&node), expected);
        node.shutdown().unwrap();
    }
}
