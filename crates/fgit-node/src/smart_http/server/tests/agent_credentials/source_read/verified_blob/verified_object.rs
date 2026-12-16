//! Sponsored object proofs preserve identity, operation, policy and budgets.
//! Restrictive policies deny the entire accumulated closure, including objects
//! which are not current ref tips and otherwise usable ordered neighbours.

use super::*;
use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_types::GitOid;
use fgit_verified_read::{
    decode_verified_read_envelope_v2, object::verify_object_against_head_while,
};

fn object_target(profile: &Profile, oid: GitOid, expected: RepositoryAuthorityHeadId) -> String {
    let id = expected.as_internal_object_id();
    format!(
        "{}/api/v1/source/verified-object?object_format={}&object_id={oid}&expected_head=alg:{}:{}",
        std::str::from_utf8(&profile.route).unwrap(),
        oid.algorithm().as_str(),
        id.algorithm().code_point(),
        hex(id.digest().as_bytes())
    )
}

fn hidden_policy(node: &OneNode, rule: &[u8]) {
    let policy = fgit_codec::HiddenRefPolicyBody {
        rules: vec![rule.to_vec()],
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
}

#[test]
fn sponsored_object_proofs_require_proof_scope_and_uniformly_refuse_restricted_repositories() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = Scratch::new();
        let mut fixture = Fixture::with_layout(
            &root,
            format,
            RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2,
        );
        let proof = issue_proof(&mut fixture);
        let node = reopen(fixture.config.clone());
        let selected = authority(&node);
        node.shutdown().unwrap();
        let descendant = git_object_id(format, GitObjectKind::Blob, SOURCE);
        let absent = GitOid::from_hex(format, &"00".repeat(format.digest_len())).unwrap();
        for (oid, present) in [(fixture.commit, true), (descendant, true), (absent, false)] {
            let response = exchange_proof(
                &fixture.selected,
                &proof.bearer,
                &object_target(&fixture.selected, oid, selected),
            );
            binary_status(&response, 200);
            let (header, body) = parts(&response);
            assert!(
                header.contains("Content-Type: application/vnd.frankengit.verified-read-v2\r\n")
            );
            assert!(header.contains(&format!("Content-Length: {}\r\n", body.len())));
            let envelope = decode_verified_read_envelope_v2(body, Default::default()).unwrap();
            let result =
                verify_object_against_head_while(selected, oid, &envelope, &|| true).unwrap();
            assert_eq!(result.object_id, oid);
            assert_eq!(result.present, present);
        }
        let query = object_target(&fixture.selected, fixture.commit, selected);
        for bearer in [
            &fixture.source,
            &fixture.metadata,
            &fixture.legacy,
            &proof.historical,
        ] {
            let denied = exchange_proof(&fixture.selected, bearer, &query);
            binary_status(&denied, 403);
            assert!(
                decode_verified_read_envelope_v2(parts(&denied).1, Default::default()).is_err()
            );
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
        hidden_policy(&node, b"refs/heads/main");
        let current = authority(&node);
        let after_policy = generation(&node);
        node.shutdown().unwrap();
        let hidden = exchange_proof(
            &fixture.selected,
            &proof.bearer,
            &object_target(&fixture.selected, fixture.commit, current),
        );
        binary_status(&hidden, 404);
        let other = match format {
            GitHashAlgorithm::Sha1 => GitHashAlgorithm::Sha256,
            GitHashAlgorithm::Sha256 => GitHashAlgorithm::Sha1,
        };
        let wrong_domain = GitOid::from_hex(other, &"ab".repeat(other.digest_len())).unwrap();
        for head in [current, selected] {
            for oid in [fixture.commit, descendant, absent, wrong_domain] {
                let refused = exchange_proof(
                    &fixture.selected,
                    &proof.bearer,
                    &object_target(&fixture.selected, oid, head),
                );
                assert_eq!(
                    refused, hidden,
                    "a restricted repository cannot distinguish membership, domain or old/current pins"
                );
            }
        }
        fixture.selected.nodes.close().unwrap();
        let node = reopen(fixture.config.clone());
        assert_eq!(generation(&node), after_policy);
        node.shutdown().unwrap();
    }
}

#[test]
fn nonmatching_and_unhide_only_canonical_rules_also_refuse_the_complete_proof_profile() {
    for rule in [
        b"refs/private/no-current-ref".as_slice(),
        b"!refs/heads/main",
    ] {
        let root = Scratch::new();
        let mut fixture = Fixture::with_layout(
            &root,
            GitHashAlgorithm::Sha256,
            RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2,
        );
        let proof = issue_proof(&mut fixture);
        let node = reopen(fixture.config.clone());
        let prior = authority(&node);
        node.shutdown().unwrap();
        let allowed = exchange_proof(
            &fixture.selected,
            &proof.bearer,
            &object_target(&fixture.selected, fixture.commit, prior),
        );
        binary_status(&allowed, 200);
        fixture.selected.nodes.close().unwrap();
        let node = reopen(fixture.config.clone());
        hidden_policy(&node, rule);
        let current = authority(&node);
        let before = generation(&node);
        node.shutdown().unwrap();
        let hidden = exchange_proof(
            &fixture.selected,
            &proof.bearer,
            &object_target(&fixture.selected, fixture.commit, current),
        );
        binary_status(&hidden, 404);
        let absent = GitOid::from_hex(GitHashAlgorithm::Sha256, &"00".repeat(32)).unwrap();
        for oid in [
            git_object_id(GitHashAlgorithm::Sha256, GitObjectKind::Blob, SOURCE),
            absent,
        ] {
            assert_eq!(
                exchange_proof(
                    &fixture.selected,
                    &proof.bearer,
                    &object_target(&fixture.selected, oid, current)
                ),
                hidden
            );
        }
        fixture.selected.nodes.close().unwrap();
        let node = reopen(fixture.config.clone());
        assert_eq!(generation(&node), before);
        node.shutdown().unwrap();
    }
}

#[test]
fn sponsored_object_proofs_keep_exact_egress_deadline_and_current_revocation_bounds() {
    let root = Scratch::new();
    let mut fixture = Fixture::with_layout(
        &root,
        GitHashAlgorithm::Sha256,
        RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2,
    );
    let proof = issue_proof(&mut fixture);
    let node = reopen(fixture.config.clone());
    let selected = authority(&node);
    let query = object_target(&fixture.selected, fixture.commit, selected);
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
                &IdempotencyKey::new(b"object-proof-budget".to_vec()).unwrap(),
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
    // The incoming connection deadline remains authoritative even when the
    // agent credential and its independently checked context are still live.
    let mut elapsed = GitDaemonSessionDeadline::new(
        node.git_daemon_session_timeout,
        GitDaemonSessionWorkScaling::FLAT,
    );
    elapsed.started = std::time::Instant::now()
        .checked_sub(node.git_daemon_session_timeout.duration() + Duration::from_secs(1))
        .unwrap();
    assert_eq!(
        source::execute(
            &node,
            &route,
            &session,
            None,
            Some(&request),
            BodyFraming::Empty,
            &mut &b""[..],
            HttpLimits::default(),
            MAXIMUM as u64,
            &elapsed,
        )
        .err()
        .unwrap()
        .status,
        Status::Timeout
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
        "revoke-object-proof-reader",
    );
    node.shutdown().unwrap();
    binary_status(
        &exchange_proof(&fixture.selected, &proof.bearer, &query),
        401,
    );
    fixture.selected.nodes.close().unwrap();
}
