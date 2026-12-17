//! Standalone ref proofs cross the actual MCP protocol using the existing
//! persisted native repository fixture and a pin retained before the request.
use super::super::super::verified_ref as ref_tool;
use super::*;
use crate::mcp::protocol::Server;
use fgit_verified_read::{
    PinnedAuthorityHead, VerifiedMembership, VerifiedReadAnswer, decode_verified_read_envelope,
    encode_verified_read_envelope, verify_envelope,
};

const REF_TOOL: &str = "frankengit_source_verified_ref";

fn ref_args(fixture: &Fixture, name: &[u8]) -> Object {
    object([
        ("ref_hex", text(hex(name))),
        ("expected_head", text(head_token(fixture.state().head))),
    ])
    .object()
    .unwrap()
    .clone()
}

fn pin(fixture: &Fixture) -> PinnedAuthorityHead {
    let node = &fixture.backend().node;
    let selected = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .unwrap();
    let body = selected.body().unwrap();
    assert_eq!(
        fgit_authority::authority_head_identity(&body).unwrap(),
        fixture.state().head
    );
    PinnedAuthorityHead::new(body)
}

fn protocol_ref(fixture: &mut Fixture, args: Object) -> Value {
    let backend = fixture.backend_mut();
    let mut server = Server::new(backend).unwrap();
    server.receive(backend, br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"verified-ref-test","version":"1"}}}"#).unwrap();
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
            object([("name", text(REF_TOOL)), ("arguments", Value::Object(args))]),
        ),
    ])
    .encode(json::MAX_INPUT)
    .unwrap();
    server.receive(backend, wire.as_bytes()).unwrap()
}

#[test]
fn mcp_ref_presence_and_absence_keep_exact_raw_names_pins_and_original_proofs() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for layout in [
            RootLayoutVersion::RefStateMerkleV2,
            RootLayoutVersion::RefStateAndObjectClosureMerkleV2,
            RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2,
        ] {
            let mut fixture = Fixture::new(format, layout);
            let before = fixture.state();
            let trusted = pin(&fixture);
            assert!(
                fixture
                    .backend()
                    .tools()
                    .iter()
                    .any(|tool| tool.name == REF_TOOL)
            );
            assert!(!fixture.backend().is_mutation(REF_TOOL));
            for (name, present) in [
                (fixture.reference.as_bytes().to_vec(), true),
                (b"refs/heads/aaa".to_vec(), false),
                (b"refs/heads/middle".to_vec(), false),
                (b"refs/heads/zzz".to_vec(), false),
            ] {
                let args = ref_args(&fixture, &name);
                let reply = protocol_ref(&mut fixture, args.clone());
                let result = content(&reply);
                assert_eq!(result["profile"].text(), Some("mcp-verified-ref-v1"));
                assert_eq!(result["type"].text(), Some("source_verified_ref"));
                assert_eq!(
                    result["proof_format"].text(),
                    Some("frankengit/verified-read-envelope/v1")
                );
                assert_eq!(result["ref_hex"].text(), Some(hex(&name).as_str()));
                assert_eq!(result["exists"], Value::Bool(present));
                assert_eq!(
                    result["source_head"].text(),
                    Some(head_token(before.head).as_str())
                );
                assert_eq!(result["snapshot_token"], result["source_head"]);
                assert_eq!(result["object_format"].text(), Some(format.as_str()));
                let frame = decode_chunks(result, "proof_hex_chunks");
                assert_eq!(
                    result["proof_sha256"].text(),
                    Some(hex(&sha256_digest(&frame)).as_str())
                );
                assert_eq!(
                    result["proof_bytes"].text(),
                    Some(frame.len().to_string().as_str())
                );
                assert!(frame.len() <= 256 * 1024);
                let envelope = decode_verified_read_envelope(&frame, Default::default()).unwrap();
                assert_eq!(encode_verified_read_envelope(&envelope).unwrap(), frame);
                assert_eq!(
                    verify_envelope(&trusted, &envelope).unwrap(),
                    if present {
                        VerifiedMembership::Ref
                    } else {
                        VerifiedMembership::RefAbsence
                    }
                );
                match envelope.answer() {
                    VerifiedReadAnswer::RefMembership {
                        name: actual, oid, ..
                    } if present => {
                        assert_eq!(actual.as_bytes(), name.as_slice());
                        assert_eq!(*oid, fixture.commit);
                        assert_eq!(
                            result["object_id"].text(),
                            Some(fixture.commit.to_string().as_str())
                        );
                    }
                    VerifiedReadAnswer::AuthorizedRefAbsence { absence, .. } if !present => {
                        assert_eq!(absence.name().as_bytes(), name.as_slice());
                        assert_eq!(result["object_id"], Value::Null);
                    }
                    _ => panic!("MCP metadata must describe exactly the verified query"),
                }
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
                assert_eq!(
                    fixture
                        .backend_mut()
                        .call(REF_TOOL, &args)
                        .unwrap()
                        .object()
                        .unwrap(),
                    result
                );
                let mut altered = frame;
                *altered.last_mut().unwrap() ^= 1;
                assert!(
                    decode_verified_read_envelope(&altered, Default::default())
                        .and_then(|value| verify_envelope(&trusted, &value))
                        .is_err()
                );
                assert_eq!(fixture.state(), before);
            }
        }
    }
}

#[test]
fn mcp_retained_absence_survives_restart_and_refuses_a_moved_current_pin() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut fixture = Fixture::new(format, RootLayoutVersion::RefStateMerkleV2);
        let before = fixture.state();
        let trusted = pin(&fixture);
        let absent = b"refs/heads/later";
        let args = ref_args(&fixture, absent);
        let first = fixture.backend_mut().call(REF_TOOL, &args).unwrap();
        let frame = decode_chunks(first.object().unwrap(), "proof_hex_chunks");
        let retained = decode_verified_read_envelope(&frame, Default::default()).unwrap();
        assert_eq!(
            verify_envelope(&trusted, &retained).unwrap(),
            VerifiedMembership::RefAbsence
        );
        fixture.reopen();
        assert_eq!(fixture.state(), before);
        let reopened = fixture.backend_mut().call(REF_TOOL, &args).unwrap();
        assert_eq!(
            decode_chunks(reopened.object().unwrap(), "proof_hex_chunks"),
            frame
        );
        fixture.advance_head();
        assert_eq!(
            fixture
                .backend_mut()
                .call(REF_TOOL, &args)
                .unwrap_err()
                .code,
            "source_snapshot_moved"
        );
        let current_pin = pin(&fixture);
        let current_args = ref_args(&fixture, absent);
        let current = fixture.backend_mut().call(REF_TOOL, &current_args).unwrap();
        let current = current.object().unwrap();
        assert_eq!(current["exists"], Value::Bool(true));
        assert_eq!(
            current["object_id"].text(),
            Some(fixture.commit.to_string().as_str())
        );
        let current = decode_verified_read_envelope(
            &decode_chunks(current, "proof_hex_chunks"),
            Default::default(),
        )
        .unwrap();
        assert_eq!(
            verify_envelope(&current_pin, &current).unwrap(),
            VerifiedMembership::Ref
        );
        assert!(verify_envelope(&trusted, &current).is_err());
        assert!(verify_envelope(&current_pin, &retained).is_err());
        assert_eq!(
            verify_envelope(&trusted, &retained).unwrap(),
            VerifiedMembership::RefAbsence
        );
    }
}

#[test]
fn mcp_ref_tool_requires_launch_and_sponsored_grants_before_caller_parsing() {
    let mut fixture = Fixture::new(
        GitHashAlgorithm::Sha256,
        RootLayoutVersion::RefStateMerkleV2,
    );
    let before = fixture.state();
    let invalid = object([("principal", text("not an allowed selector"))])
        .object()
        .unwrap()
        .clone();
    fixture.backend_mut().options.reads = fixture.backend_mut().options.reads.with_source(false);
    assert!(
        !fixture
            .backend()
            .tools()
            .iter()
            .any(|tool| tool.name == REF_TOOL)
    );
    assert_eq!(
        ref_tool::call(fixture.backend(), &invalid)
            .unwrap_err()
            .code,
        "tool_not_granted"
    );
    fixture.backend_mut().options.reads = fixture.backend_mut().options.reads.with_source(true);
    fixture.backend_mut().options.agent_token_file =
        Some(std::path::PathBuf::from("must-not-be-read"));
    assert_eq!(
        ref_tool::call(fixture.backend(), &invalid)
            .unwrap_err()
            .code,
        "agent_request_required"
    );
    fixture.backend_mut().options.agent_token_file = None;
    let valid = ref_args(&fixture, fixture.reference.as_bytes());
    for (field, value) in [
        ("principal", "admin"),
        ("path_hex", "61"),
        ("object_id", "00"),
        ("reference", "refs/heads/main"),
    ] {
        let mut invalid = valid.clone();
        invalid.insert(field.into(), text(value));
        assert!(fixture.backend_mut().call(REF_TOOL, &invalid).is_err());
    }
    let mut no_pin = valid.clone();
    no_pin.remove("expected_head");
    assert!(fixture.backend_mut().call(REF_TOOL, &no_pin).is_err());
    let mut noncanonical = valid;
    let reference = noncanonical["ref_hex"].text().unwrap().to_ascii_uppercase();
    noncanonical.insert("ref_hex".into(), text(reference));
    assert!(fixture.backend_mut().call(REF_TOOL, &noncanonical).is_err());
    assert_eq!(fixture.state(), before);
}

#[test]
fn mcp_legacy_layout_and_mismatched_namespace_metadata_never_render_proofs() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut legacy = Fixture::new(format, RootLayoutVersion::LegacyWholeBody);
        let before = legacy.state();
        let args = ref_args(&legacy, legacy.reference.as_bytes());
        assert_eq!(
            legacy.backend_mut().call(REF_TOOL, &args).unwrap_err().code,
            "verified_ref_layout_unavailable"
        );
        assert_eq!(legacy.state(), before);
        let mut fixture = Fixture::new(format, RootLayoutVersion::RefStateMerkleV2);
        let before = fixture.state();
        let args = ref_args(&fixture, fixture.reference.as_bytes());
        let original = fixture.backend().options.repository;
        fixture.backend_mut().options.repository = fgit_types::RepositoryId::from_bytes([0x99; 16]);
        assert_eq!(
            fixture
                .backend_mut()
                .call(REF_TOOL, &args)
                .unwrap_err()
                .code,
            "verified_ref_namespace_mismatch"
        );
        fixture.backend_mut().options.repository = original;
        fixture.backend_mut().options.format = if format == GitHashAlgorithm::Sha1 {
            GitHashAlgorithm::Sha256
        } else {
            GitHashAlgorithm::Sha1
        };
        assert_eq!(
            fixture
                .backend_mut()
                .call(REF_TOOL, &args)
                .unwrap_err()
                .code,
            "verified_ref_namespace_mismatch"
        );
        fixture.backend_mut().options.format = format;
        assert_eq!(fixture.state(), before);
    }
}
