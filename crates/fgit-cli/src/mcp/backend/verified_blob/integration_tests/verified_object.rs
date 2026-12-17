//! Original canonical object envelopes cross the real MCP protocol from a
//! persisted native repository. Independent consumer pins precede each request.
use super::super::super::verified_object as object_tool;
use super::*;
use crate::mcp::protocol::Server;
use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_types::GitOid;
use fgit_verified_read::{
    encode_verified_read_envelope_v2,
    object::{decode_verified_object_envelope, verify_object_against_head},
};

const OBJECT_TOOL: &str = "frankengit_source_verified_object";

fn object_args(fixture: &Fixture, oid: GitOid) -> Object {
    object([
        ("object_format", text(oid.algorithm().as_str())),
        ("object_id", text(oid.to_string())),
        ("expected_head", text(head_token(fixture.state().head))),
    ])
    .object()
    .unwrap()
    .clone()
}

fn absent(format: GitHashAlgorithm, digit: &str) -> GitOid {
    let length = match format {
        GitHashAlgorithm::Sha1 => 40,
        GitHashAlgorithm::Sha256 => 64,
    };
    GitOid::from_hex(format, &digit.repeat(length)).unwrap()
}

fn protocol_object(fixture: &mut Fixture, args: Object) -> Value {
    let backend = fixture.backend_mut();
    let mut server = Server::new(backend).unwrap();
    server.receive(backend, br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"verified-object-test","version":"1"}}}"#).unwrap();
    assert!(
        server
            .receive(
                backend,
                br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#
            )
            .is_none()
    );
    let wire = object([
        ("jsonrpc", text("2.0")),
        ("id", json::number(2)),
        ("method", text("tools/call")),
        (
            "params",
            object([
                ("name", text(OBJECT_TOOL)),
                ("arguments", Value::Object(args)),
            ]),
        ),
    ])
    .encode(json::MAX_INPUT)
    .unwrap();
    server.receive(backend, wire.as_bytes()).unwrap()
}

#[test]
fn mcp_object_membership_and_absence_preserve_the_original_frame_and_native_domain() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut fixture = Fixture::new(
            format,
            RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2,
        );
        let before = fixture.state();
        assert!(
            fixture
                .backend()
                .tools()
                .iter()
                .any(|tool| tool.name == OBJECT_TOOL)
        );
        assert!(!fixture.backend().is_mutation(OBJECT_TOOL));
        for (oid, present) in [
            (fixture.commit, true),
            (git_object_id(format, GitObjectKind::Blob, TEXT), true),
            (absent(format, "0"), false),
            (absent(format, "f"), false),
        ] {
            let args = object_args(&fixture, oid);
            let reply = protocol_object(&mut fixture, args.clone());
            let result = content(&reply);
            assert_eq!(result["profile"].text(), Some("mcp-verified-object-v1"));
            assert_eq!(result["type"].text(), Some("source_verified_object"));
            assert_eq!(
                result["proof_format"].text(),
                Some("frankengit/verified-read-envelope/v2")
            );
            assert_eq!(result["object_id"].text(), Some(oid.to_string().as_str()));
            assert_eq!(result["object_format"].text(), Some(format.as_str()));
            assert_eq!(result["present"], Value::Bool(present));
            assert_eq!(
                result["source_head"].text(),
                Some(head_token(before.head).as_str())
            );
            assert_eq!(result["snapshot_token"], result["source_head"]);
            let frame = decode_chunks(result, "proof_hex_chunks");
            assert_eq!(
                result["proof_bytes"].text(),
                Some(frame.len().to_string().as_str())
            );
            assert_eq!(
                result["proof_sha256"].text(),
                Some(hex(&sha256_digest(&frame)).as_str())
            );
            let envelope = decode_verified_object_envelope(&frame).unwrap();
            assert_eq!(encode_verified_read_envelope_v2(&envelope).unwrap(), frame);
            let verified = verify_object_against_head(before.head, oid, &envelope).unwrap();
            assert_eq!(verified.present, present);
            assert_eq!(verified.object_id, oid);
            assert_eq!(verified.object_format, format);
            assert_eq!(verified.repository_id, fixture.backend().options.repository);
            for name in [
                "read_only",
                "complete",
                "proof_complete",
                "server_verification_performed",
                "independent_verification_required",
            ] {
                assert_eq!(result[name], Value::Bool(true), "{name}");
            }
            for name in [
                "repository_changed",
                "objects_staged",
                "transaction_created",
                "published",
                "approval_granted",
            ] {
                assert_eq!(result[name], Value::Bool(false), "{name}");
            }
            for name in [
                "bytes_hex_chunks",
                "path_hex",
                "ref_hex",
                "kind",
                "source_commit",
            ] {
                assert!(
                    !result.contains_key(name),
                    "{name} is not established by object membership"
                );
            }
            assert_eq!(
                fixture
                    .backend_mut()
                    .call(OBJECT_TOOL, &args)
                    .unwrap()
                    .object()
                    .unwrap(),
                result
            );
            let mut tampered = frame;
            *tampered.last_mut().unwrap() ^= 1;
            assert!(
                decode_verified_object_envelope(&tampered)
                    .and_then(|value| verify_object_against_head(before.head, oid, &value))
                    .is_err()
            );
            assert_eq!(fixture.state(), before);
        }
    }
}

#[test]
fn retained_object_proofs_survive_reopen_but_never_replace_an_independent_current_pin() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut fixture = Fixture::new(
            format,
            RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2,
        );
        let before = fixture.state();
        let oid = fixture.commit;
        let args = object_args(&fixture, oid);
        let value = fixture.backend_mut().call(OBJECT_TOOL, &args).unwrap();
        let frame = decode_chunks(value.object().unwrap(), "proof_hex_chunks");
        fixture.reopen();
        assert_eq!(fixture.state(), before);
        let value = fixture.backend_mut().call(OBJECT_TOOL, &args).unwrap();
        assert_eq!(
            decode_chunks(value.object().unwrap(), "proof_hex_chunks"),
            frame
        );
        let envelope = decode_verified_object_envelope(&frame).unwrap();
        assert!(verify_object_against_head(before.head, absent(format, "0"), &envelope).is_err());
        fixture.advance_head();
        assert_eq!(
            fixture
                .backend_mut()
                .call(OBJECT_TOOL, &args)
                .unwrap_err()
                .code,
            "source_snapshot_moved"
        );
        assert!(
            verify_object_against_head(before.head, oid, &envelope)
                .unwrap()
                .present
        );
        assert!(verify_object_against_head(fixture.state().head, oid, &envelope).is_err());
        let current = object_args(&fixture, oid);
        assert!(fixture.backend_mut().call(OBJECT_TOOL, &current).is_ok());
    }
}

#[test]
fn mcp_object_proofs_refuse_legacy_object_layouts_and_mismatched_namespace() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for layout in [
            RootLayoutVersion::LegacyWholeBody,
            RootLayoutVersion::RefStateMerkleV2,
            RootLayoutVersion::RefStateAndObjectClosureMerkleV2,
        ] {
            let mut fixture = Fixture::new(format, layout);
            let before = fixture.state();
            let args = object_args(&fixture, fixture.commit);
            assert_eq!(
                fixture
                    .backend_mut()
                    .call(OBJECT_TOOL, &args)
                    .unwrap_err()
                    .code,
                "verified_object_layout_unavailable"
            );
            assert_eq!(fixture.state(), before);
        }
        let mut fixture = Fixture::new(
            format,
            RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2,
        );
        let before = fixture.state();
        let args = object_args(&fixture, fixture.commit);
        let repository = fixture.backend().options.repository;
        fixture.backend_mut().options.repository = fgit_types::RepositoryId::from_bytes([0x99; 16]);
        assert_eq!(
            fixture
                .backend_mut()
                .call(OBJECT_TOOL, &args)
                .unwrap_err()
                .code,
            "verified_object_namespace_mismatch"
        );
        fixture.backend_mut().options.repository = repository;
        fixture.backend_mut().options.format = if format == GitHashAlgorithm::Sha1 {
            GitHashAlgorithm::Sha256
        } else {
            GitHashAlgorithm::Sha1
        };
        assert_eq!(
            fixture
                .backend_mut()
                .call(OBJECT_TOOL, &args)
                .unwrap_err()
                .code,
            "verified_object_namespace_mismatch"
        );
        fixture.backend_mut().options.format = format;
        let mut wrong_domain = args;
        wrong_domain.insert(
            "object_format".into(),
            text(if format == GitHashAlgorithm::Sha1 {
                "sha256"
            } else {
                "sha1"
            }),
        );
        wrong_domain.insert(
            "object_id".into(),
            text(
                absent(
                    if format == GitHashAlgorithm::Sha1 {
                        GitHashAlgorithm::Sha256
                    } else {
                        GitHashAlgorithm::Sha1
                    },
                    "0",
                )
                .to_string(),
            ),
        );
        assert_eq!(
            fixture
                .backend_mut()
                .call(OBJECT_TOOL, &wrong_domain)
                .unwrap_err()
                .code,
            "invalid_verified_object_query"
        );
        assert_eq!(fixture.state(), before);
    }
}

#[test]
fn mcp_object_proof_grants_precede_caller_selectors_and_cannot_use_a_completed_request() {
    let mut fixture = Fixture::new(
        GitHashAlgorithm::Sha256,
        RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2,
    );
    let before = fixture.state();
    let invalid = object([("principal", text("untrusted authority override"))])
        .object()
        .unwrap()
        .clone();
    fixture.backend_mut().options.reads = fixture.backend_mut().options.reads.with_source(false);
    assert!(
        !fixture
            .backend()
            .tools()
            .iter()
            .any(|tool| tool.name == OBJECT_TOOL)
    );
    assert_eq!(
        object_tool::call(fixture.backend(), &invalid)
            .unwrap_err()
            .code,
        "tool_not_granted"
    );
    fixture.backend_mut().options.reads = fixture.backend_mut().options.reads.with_source(true);
    fixture.backend_mut().options.agent_token_file =
        Some(std::path::PathBuf::from("must-not-be-read"));
    assert_eq!(
        object_tool::call(fixture.backend(), &invalid)
            .unwrap_err()
            .code,
        "agent_request_required"
    );
    fixture.backend_mut().options.agent_token_file = None;
    let valid = object_args(&fixture, fixture.commit);
    assert!(fixture.backend_mut().call(OBJECT_TOOL, &valid).is_ok());
    assert_eq!(fixture.state(), before);
}
