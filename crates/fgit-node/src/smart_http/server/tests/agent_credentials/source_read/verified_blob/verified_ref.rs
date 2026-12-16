//! Real scoped credentials and current hidden-ref policy at the binary ref
//! proof boundary. The existing native fixture supplies no proof substitutes.
use super::*;
use fgit_authority::authority_head_identity;
use fgit_verified_read::{
    PinnedAuthorityHead, VerifiedMembership, VerifiedReadAnswer, decode_verified_read_envelope,
    verify_envelope,
};

fn ref_target(profile: &Profile, name: &[u8], expected: RepositoryAuthorityHeadId) -> String {
    let id = expected.as_internal_object_id();
    format!(
        "{}/api/v1/source/verified-ref?ref_hex={}&expected_head=alg:{}:{}",
        std::str::from_utf8(&profile.route).unwrap(),
        hex(name),
        id.algorithm().code_point(),
        hex(id.digest().as_bytes())
    )
}

fn retained_pin(node: &OneNode) -> (RepositoryAuthorityHeadId, PinnedAuthorityHead) {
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

#[test]
fn sponsored_ref_proofs_require_explicit_scope_and_current_witness_visibility() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = Scratch::new();
        let mut fixture = Fixture::with_layout(&root, format, RootLayoutVersion::RefStateMerkleV2);
        let proof = issue_proof(&mut fixture);
        let node = reopen(fixture.config.clone());
        let (selected, pinned) = retained_pin(&node);
        node.shutdown().unwrap();
        for (name, present) in [
            (b"refs/heads/main".as_slice(), true),
            (b"refs/heads/absent".as_slice(), false),
            (b"refs/tags/zzz".as_slice(), false),
        ] {
            let response = exchange_proof(
                &fixture.selected,
                &proof.bearer,
                &ref_target(&fixture.selected, name, selected),
            );
            binary_status(&response, 200);
            let (header, body) = parts(&response);
            assert!(header.contains("Content-Type: application/vnd.frankengit.verified-read\r\n"));
            assert!(header.contains(&format!("Content-Length: {}\r\n", body.len())));
            let envelope = decode_verified_read_envelope(body, Default::default()).unwrap();
            assert_eq!(
                verify_envelope(&pinned, &envelope).unwrap(),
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
                    assert_eq!(actual.as_bytes(), name);
                    assert_eq!(*oid, fixture.commit);
                }
                VerifiedReadAnswer::AuthorizedRefAbsence { absence, .. } if !present => {
                    assert_eq!(absence.name().as_bytes(), name);
                }
                _ => panic!("ref query and proof answer must agree"),
            }
        }
        let query = ref_target(&fixture.selected, b"refs/heads/main", selected);
        for bearer in [
            &fixture.source,
            &fixture.metadata,
            &fixture.legacy,
            &proof.historical,
        ] {
            let denied = exchange_proof(&fixture.selected, bearer, &query);
            binary_status(&denied, 403);
            assert!(decode_verified_read_envelope(parts(&denied).1, Default::default()).is_err());
        }
        binary_status(
            &exchange_proof(&fixture.selected, &proof.expired, &query),
            401,
        );
        let mut disabled = fixture.selected.clone();
        disabled.services = disabled.services.with(RepositoryHttpService::Source, false);
        binary_status(&exchange_proof(&disabled, &proof.bearer, &query), 403);
        fixture.selected.nodes.close().unwrap();
        let node = reopen(fixture.config.clone());
        assert_eq!(generation(&node), fixture.generation);
        let policy = fgit_codec::HiddenRefPolicyBody {
            rules: vec![b"refs/heads/main".to_vec()],
        };
        let context = node.request_context();
        node.runtime()
            .block_on(
                fgit_admission::merge::native::protection::publish_hidden_ref_policy_async(
                    &node.authority,
                    context.authority(),
                    &node.head_key,
                    node.tenant_id,
                    Some(&policy),
                    fgit_codec::harness::tx_id(),
                ),
            )
            .unwrap();
        let (current, current_pin) = retained_pin(&node);
        let after_policy = generation(&node);
        drop(context);
        node.shutdown().unwrap();
        binary_status(
            &exchange_proof(
                &fixture.selected,
                &proof.bearer,
                &ref_target(&fixture.selected, b"refs/tags/release", selected),
            ),
            409,
        );
        let visible = exchange_proof(
            &fixture.selected,
            &proof.bearer,
            &ref_target(&fixture.selected, b"refs/tags/release", current),
        );
        binary_status(&visible, 200);
        assert_eq!(
            verify_envelope(
                &current_pin,
                &decode_verified_read_envelope(parts(&visible).1, Default::default()).unwrap()
            )
            .unwrap(),
            VerifiedMembership::Ref
        );
        let hidden = exchange_proof(
            &fixture.selected,
            &proof.bearer,
            &ref_target(&fixture.selected, b"refs/heads/main", current),
        );
        binary_status(&hidden, 404);
        // Both missing queries are visible, but their before/between witnesses
        // would disclose the now-hidden main ref.
        for missing in [b"refs/heads/absent".as_slice(), b"refs/heads/zzz"] {
            let denied = exchange_proof(
                &fixture.selected,
                &proof.bearer,
                &ref_target(&fixture.selected, missing, current),
            );
            assert_eq!(denied, hidden);
        }
        // A visible after-last witness remains usable under the same policy.
        let visible_absence = exchange_proof(
            &fixture.selected,
            &proof.bearer,
            &ref_target(&fixture.selected, b"refs/tags/zzz", current),
        );
        binary_status(&visible_absence, 200);
        assert_eq!(
            verify_envelope(
                &current_pin,
                &decode_verified_read_envelope(parts(&visible_absence).1, Default::default())
                    .unwrap()
            )
            .unwrap(),
            VerifiedMembership::RefAbsence
        );
        fixture.selected.nodes.close().unwrap();
        let node = reopen(fixture.config.clone());
        assert_eq!(generation(&node), after_policy);
        node.shutdown().unwrap();
    }
}

#[test]
fn sponsored_ref_proofs_keep_exact_egress_deadline_and_current_revocation_bounds() {
    let root = Scratch::new();
    let mut fixture = Fixture::with_layout(
        &root,
        GitHashAlgorithm::Sha256,
        RootLayoutVersion::RefStateMerkleV2,
    );
    let proof = issue_proof(&mut fixture);
    let node = reopen(fixture.config.clone());
    let selected = authority(&node);
    let query = ref_target(&fixture.selected, b"refs/heads/main", selected);
    let raw = raw_head(&query, &proof.bearer);
    let envelope = head::parse(raw.as_bytes(), HttpLimits::default())
        .unwrap()
        .unwrap();
    let route = source::Request::parse(&envelope).unwrap();
    assert_eq!(route.agent_operation(), Some(SOURCE_VERIFIED_READ));
    let authenticate = |output| {
        node.runtime()
            .block_on(node.authenticate_agent_request_in(
                &node.request_context(),
                proof.bearer.as_bytes(),
                &IdempotencyKey::new(b"ref-proof-budget".to_vec()).unwrap(),
                SOURCE_VERIFIED_READ,
                sha256_digest(raw.as_bytes()),
                256 * 1024,
                output,
            ))
            .unwrap()
    };
    let mut request = authenticate(MAXIMUM as u64);
    let mut profile = fixture.selected.clone();
    profile.credentials = CredentialSource::AgentRequest {
        digest: sha256_digest(proof.bearer.as_bytes()),
        grant: Grant::agent(&request),
    };
    let (session, read) =
        source::authenticate(&route, &envelope, raw.as_bytes(), &profile).unwrap();
    assert!(
        read.is_none(),
        "proof scope cannot grant ordinary source reads"
    );
    let authentication = session.authenticated_session().unwrap().authentication();
    let witness = authentication.agent_provenance().unwrap();
    assert_eq!(witness.agent(), proof.grant.agent);
    assert_eq!(witness.sponsor(), proof.grant.sponsor);
    let deadline = GitDaemonSessionDeadline::new(
        node.git_daemon_session_timeout,
        GitDaemonSessionWorkScaling::FLAT,
    );
    let execute = |request: Option<&crate::agent_credentials::AgentRequest>, maximum| {
        source::execute(
            &node,
            &route,
            &session,
            None,
            request,
            BodyFraming::Empty,
            &mut &b""[..],
            HttpLimits::default(),
            maximum,
            &deadline,
        )
    };
    let result = execute(Some(&request), MAXIMUM as u64).unwrap();
    let mut bytes = Vec::new();
    result.send(&mut bytes, HttpVersion::Http11).unwrap();
    let exact = parts(&bytes).1.len() as u64;
    assert!(execute(Some(&request), exact).is_ok());
    assert_eq!(
        execute(Some(&request), exact - 1).err().unwrap().status,
        Status::TooLarge
    );
    assert_eq!(
        execute(None, MAXIMUM as u64).err().unwrap().status,
        Status::Forbidden
    );
    let short = authenticate(1);
    let short_session = short.authenticated_session();
    assert_eq!(
        source::execute(
            &node,
            &route,
            &short_session,
            None,
            Some(&short),
            BodyFraming::Empty,
            &mut &b""[..],
            HttpLimits::default(),
            MAXIMUM as u64,
            &deadline,
        )
        .err()
        .unwrap()
        .status,
        Status::TooLarge
    );
    request.constrain_deadline(
        std::time::Instant::now()
            .checked_sub(Duration::from_secs(1))
            .unwrap(),
    );
    assert_eq!(
        execute(Some(&request), MAXIMUM as u64)
            .err()
            .unwrap()
            .status,
        Status::Timeout
    );
    assert_eq!(authority(&node), selected);
    credential(
        &node,
        &AgentCredentialCommand {
            id: agent_credential_id(proof.bearer.as_bytes()).unwrap(),
            expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
            action: AgentCredentialAction::Revoke(proof.grant),
        },
        proof.grant.sponsor,
        "revoke-ref-proof-reader",
    );
    node.shutdown().unwrap();
    binary_status(
        &exchange_proof(&fixture.selected, &proof.bearer, &query),
        401,
    );
    fixture.selected.nodes.close().unwrap();
}
