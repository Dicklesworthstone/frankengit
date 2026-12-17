//! Canonical sponsored object proofs retain the original operation grant,
//! response reservation, deadline, principal provenance and revocation checks.
use super::*;
use crate::mcp::backend::verified_object as object_tool;
use fgit_types::GitOid;
use fgit_verified_read::object::{decode_verified_object_envelope, verify_object_against_head};

const OBJECT_TOOL: &str = "frankengit_source_verified_object";

fn object_query(selected: RepositoryAuthorityHeadId, object_id: GitOid) -> Object {
    object([
        ("object_format", text(object_id.algorithm().as_str())),
        ("object_id", text(object_id.to_string())),
        ("expected_head", text(head_token(selected))),
    ])
    .object()
    .unwrap()
    .clone()
}

fn proof_fixture(format: GitHashAlgorithm) -> ProofFixture {
    ProofFixture::with_layout(
        format,
        RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2,
    )
}

#[test]
fn sponsored_object_presence_and_absence_use_only_the_canonical_proof_grant() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let fixture = proof_fixture(format);
        let mut backend = NodeTools::open(fixture.options.clone()).unwrap();
        let before = authority(&backend.node);
        assert_eq!(
            operation(&backend.options, OBJECT_TOOL),
            Some(SOURCE_VERIFIED_READ)
        );
        assert!(backend.tools().iter().any(|tool| tool.name == OBJECT_TOOL));
        assert!(!backend.is_mutation(OBJECT_TOOL));
        let length = match format {
            GitHashAlgorithm::Sha1 => 40,
            GitHashAlgorithm::Sha256 => 64,
        };
        let absent = GitOid::from_hex(format, &"0".repeat(length)).unwrap();
        for (oid, present) in [(fixture.fixture.tip, true), (absent, false)] {
            let value = backend
                .call(OBJECT_TOOL, &object_query(before, oid))
                .unwrap();
            let result = value.object().unwrap();
            let envelope =
                decode_verified_object_envelope(&chunks(result, "proof_hex_chunks")).unwrap();
            assert_eq!(result["present"], Value::Bool(present));
            assert_eq!(result["object_id"].text(), Some(oid.to_string().as_str()));
            let verified = verify_object_against_head(before, oid, &envelope).unwrap();
            assert_eq!(verified.present, present);
            assert_eq!(verified.object_format, format);
            let profile = backend.agent.as_ref().unwrap();
            assert!(profile.request.is_none());
            let reservation = profile.response.as_ref().unwrap();
            assert!(
                reservation
                    .check_operation(&backend.node, SOURCE_VERIFIED_READ)
                    .is_ok()
            );
            assert!(reservation.mcp_source_read_context(&backend.node).is_err());
            assert!(reservation.source_candidates(&backend.node).is_err());
            let session = reservation.authenticated_session();
            let authentication = session.authenticated_session().unwrap().authentication();
            let witness = authentication.agent_provenance().unwrap();
            assert_eq!(witness.agent(), AGENT);
            assert_eq!(witness.sponsor(), SPONSOR);
            assert_eq!(witness.credential_id(), fixture.id);
            assert_eq!(authority(&backend.node), before);
        }
        backend.close().unwrap();
    }
}

#[test]
fn narrower_expired_and_disabled_credentials_cannot_request_object_proofs() {
    let fixture = proof_fixture(GitHashAlgorithm::Sha256);
    for byte in [0x72, 0x73, 0x74] {
        let mut options = fixture.fixture.replacement(byte);
        options.reads = options.reads.with_source(true);
        let mut backend = NodeTools::open(options).unwrap();
        assert!(backend.tools().iter().any(|tool| tool.name == OBJECT_TOOL));
        assert_eq!(
            backend.call(OBJECT_TOOL, &Object::new()).unwrap_err().code,
            "agent_operation_not_granted"
        );
        backend.close().unwrap();
    }
    let mut expired = fixture.fixture.replacement(0x75);
    expired.reads = expired.reads.with_source(true);
    let mut backend = NodeTools::open(expired).unwrap();
    assert_eq!(
        backend.call(OBJECT_TOOL, &Object::new()).unwrap_err().code,
        "agent_credential_unavailable"
    );
    backend.close().unwrap();
    let mut backend = NodeTools::open(fixture.options).unwrap();
    let before = authority(&backend.node);
    backend.options.reads = backend.options.reads.with_source(false);
    assert!(!backend.tools().iter().any(|tool| tool.name == OBJECT_TOOL));
    assert_eq!(
        backend.call(OBJECT_TOOL, &Object::new()).unwrap_err().code,
        "tool_not_granted"
    );
    assert_eq!(authority(&backend.node), before);
    backend.close().unwrap();
}

#[test]
fn completed_object_response_cannot_become_a_new_request_or_ignore_revocation() {
    let fixture = proof_fixture(GitHashAlgorithm::Sha256);
    let mut backend = NodeTools::open(fixture.options.clone()).unwrap();
    let selected = authority(&backend.node);
    let args = object_query(selected, fixture.fixture.tip);
    backend.call(OBJECT_TOOL, &args).unwrap();
    let profile = backend.agent.as_ref().unwrap();
    assert!(response_checkpoint(profile, OUTPUT_BYTES).is_ok());
    assert!(response_checkpoint(profile, OUTPUT_BYTES + 1).is_err());
    assert_eq!(
        object_tool::call(&backend, &args).unwrap_err().code,
        "agent_request_required"
    );
    backend.options.agent_token_file = None;
    assert_eq!(
        object_tool::call(&backend, &args).unwrap_err().code,
        "agent_request_required"
    );
    let mut original = backend.agent.as_mut().unwrap().response.take().unwrap();
    original.constrain_deadline(
        std::time::Instant::now()
            .checked_sub(std::time::Duration::from_secs(1))
            .unwrap(),
    );
    backend.agent.as_mut().unwrap().request = Some(original);
    assert!(object_tool::call(&backend, &args).is_err());
    backend.agent.as_mut().unwrap().request = None;
    backend.options.agent_token_file = fixture.options.agent_token_file.clone();
    assert_eq!(authority(&backend.node), selected);
    issue(
        &backend.node,
        &token(0x76),
        grant(&backend.node, SOURCE_READ),
        "advance-object-proof-head",
    );
    assert_eq!(
        backend.call(OBJECT_TOOL, &args).unwrap_err().code,
        "source_snapshot_moved"
    );
    let current = object_query(authority(&backend.node), fixture.fixture.tip);
    assert!(backend.call(OBJECT_TOOL, &current).is_ok());
    revoke(&backend.node, fixture.id, "revoke-object-proof-reader");
    assert_eq!(
        backend.call(OBJECT_TOOL, &current).unwrap_err().code,
        "agent_credential_unavailable"
    );
    backend.close().unwrap();
}
