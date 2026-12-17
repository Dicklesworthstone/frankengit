//! Standalone ref proofs retain the exact sponsored operation, request lifetime
//! and current revocation checks of the real persisted MCP credential adapter.
use super::*;
use crate::mcp::backend::verified_ref as ref_tool;
use fgit_verified_read::{
    PinnedAuthorityHead, VerifiedMembership, VerifiedReadAnswer, decode_verified_read_envelope,
    verify_envelope,
};

const REF_TOOL: &str = "frankengit_source_verified_ref";

fn ref_query(selected: RepositoryAuthorityHeadId, name: &[u8]) -> Object {
    object([
        ("ref_hex", text(hex(name))),
        ("expected_head", text(head_token(selected))),
    ])
    .object()
    .unwrap()
    .clone()
}

fn pin(node: &OneNode) -> PinnedAuthorityHead {
    let selected = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .unwrap();
    let body = selected.body().unwrap();
    assert_eq!(
        fgit_authority::authority_head_identity(&body).unwrap(),
        authority(node)
    );
    PinnedAuthorityHead::new(body)
}

#[test]
fn sponsored_ref_presence_and_absence_use_only_the_canonical_proof_grant() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let fixture = ProofFixture::new(format);
        let mut backend = NodeTools::open(fixture.options.clone()).unwrap();
        let before = authority(&backend.node);
        let trusted = pin(&backend.node);
        assert_eq!(
            operation(&backend.options, REF_TOOL),
            Some(SOURCE_VERIFIED_READ)
        );
        assert!(backend.tools().iter().any(|tool| tool.name == REF_TOOL));
        assert!(!backend.is_mutation(REF_TOOL));
        for (name, exists) in [
            (b"refs/heads/main".as_slice(), true),
            (b"refs/heads/absent".as_slice(), false),
        ] {
            let value = backend.call(REF_TOOL, &ref_query(before, name)).unwrap();
            let result = value.object().unwrap();
            let envelope = decode_verified_read_envelope(
                &chunks(result, "proof_hex_chunks"),
                Default::default(),
            )
            .unwrap();
            assert_eq!(result["exists"], Value::Bool(exists));
            assert_eq!(
                verify_envelope(&trusted, &envelope).unwrap(),
                if exists {
                    VerifiedMembership::Ref
                } else {
                    VerifiedMembership::RefAbsence
                }
            );
            match envelope.answer() {
                VerifiedReadAnswer::RefMembership {
                    name: actual, oid, ..
                } if exists => {
                    assert_eq!(actual.as_bytes(), name);
                    assert_eq!(*oid, fixture.fixture.tip);
                }
                VerifiedReadAnswer::AuthorizedRefAbsence { absence, .. } if !exists => {
                    assert_eq!(absence.name().as_bytes(), name);
                    assert_eq!(result["object_id"], Value::Null);
                }
                _ => panic!("incorrect ref proof kind"),
            }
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
fn source_history_legacy_and_expired_credentials_cannot_gain_ref_proof_scope() {
    let fixture = ProofFixture::new(GitHashAlgorithm::Sha256);
    for byte in [0x72, 0x73, 0x74] {
        let mut options = fixture.fixture.replacement(byte);
        options.reads = options.reads.with_source(true);
        let mut backend = NodeTools::open(options).unwrap();
        assert!(backend.tools().iter().any(|tool| tool.name == REF_TOOL));
        assert_eq!(
            backend.call(REF_TOOL, &Object::new()).unwrap_err().code,
            "agent_operation_not_granted"
        );
        backend.close().unwrap();
    }
    let mut expired = fixture.fixture.replacement(0x75);
    expired.reads = expired.reads.with_source(true);
    let mut backend = NodeTools::open(expired).unwrap();
    assert_eq!(
        backend.call(REF_TOOL, &Object::new()).unwrap_err().code,
        "agent_credential_unavailable"
    );
    backend.close().unwrap();
    let mut backend = NodeTools::open(fixture.options).unwrap();
    let before = authority(&backend.node);
    backend.options.reads = backend.options.reads.with_source(false);
    assert!(!backend.tools().iter().any(|tool| tool.name == REF_TOOL));
    assert_eq!(
        backend.call(REF_TOOL, &Object::new()).unwrap_err().code,
        "tool_not_granted"
    );
    assert_eq!(authority(&backend.node), before);
    backend.close().unwrap();
}

#[test]
fn completed_ref_response_cannot_become_a_new_request_or_ignore_current_revocation() {
    let fixture = ProofFixture::new(GitHashAlgorithm::Sha256);
    let mut backend = NodeTools::open(fixture.options.clone()).unwrap();
    let selected = authority(&backend.node);
    let args = ref_query(selected, b"refs/heads/main");
    backend.call(REF_TOOL, &args).unwrap();
    let profile = backend.agent.as_ref().unwrap();
    assert!(response_checkpoint(profile, OUTPUT_BYTES).is_ok());
    assert!(response_checkpoint(profile, OUTPUT_BYTES + 1).is_err());
    assert_eq!(
        ref_tool::call(&backend, &args).unwrap_err().code,
        "agent_request_required"
    );
    backend.options.agent_token_file = None;
    assert_eq!(
        ref_tool::call(&backend, &args).unwrap_err().code,
        "agent_request_required"
    );
    let mut original = backend.agent.as_mut().unwrap().response.take().unwrap();
    original.constrain_deadline(
        std::time::Instant::now()
            .checked_sub(std::time::Duration::from_secs(1))
            .unwrap(),
    );
    backend.agent.as_mut().unwrap().request = Some(original);
    assert!(ref_tool::call(&backend, &args).is_err());
    backend.agent.as_mut().unwrap().request = None;
    backend.options.agent_token_file = fixture.options.agent_token_file.clone();
    assert_eq!(authority(&backend.node), selected);
    issue(
        &backend.node,
        &token(0x76),
        grant(&backend.node, SOURCE_READ),
        "advance-ref-proof-head",
    );
    assert_eq!(
        backend.call(REF_TOOL, &args).unwrap_err().code,
        "source_snapshot_moved"
    );
    let current = ref_query(authority(&backend.node), b"refs/heads/main");
    assert!(backend.call(REF_TOOL, &current).is_ok());
    revoke(&backend.node, fixture.id, "revoke-ref-proof-reader");
    assert_eq!(
        backend.call(REF_TOOL, &current).unwrap_err().code,
        "agent_credential_unavailable"
    );
    backend.close().unwrap();
}
