#![forbid(unsafe_code)]
//! Current-head cumulative object proofs, including descendants and ordered
//! absence, from real persisted Git object closures in both hash domains.

#[allow(dead_code)]
#[path = "source_http/support.rs"]
pub mod support;

use fgit_authority::{
    ExpectedOld, IdempotencyKey, ProposedNew, RefCommand, authority_head_identity,
};
use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_node::{LoopbackReceiveSession, OneNode, VerifiedObjectReadRefusal};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, GitOid, RefName, RepositoryAuthorityHeadId,
    RootLayoutVersion,
};
use fgit_verified_read::{
    VerifiedReadEnvelopeV2, decode_verified_read_envelope_v2, encode_verified_read_envelope_v2,
    object::verify_object_against_head_while,
};
use fgit_wire::{WireLimits, visibility::RefVisibility};
use support::{OWNER, Scratch, fixture_with_config};

fn pin(node: &OneNode) -> RepositoryAuthorityHeadId {
    let selected = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .unwrap();
    authority_head_identity(&selected.body().unwrap()).unwrap()
}

fn read(
    node: &OneNode,
    oid: &GitOid,
    expected: RepositoryAuthorityHeadId,
) -> Result<VerifiedReadEnvelopeV2, VerifiedObjectReadRefusal> {
    node.runtime().block_on(node.verified_object_in(
        &node.request_context(),
        &RefVisibility::new(),
        oid,
        expected,
    ))
}

fn add_ref(node: &OneNode, commit: GitOid) {
    let session = LoopbackReceiveSession::authenticated(
        OWNER,
        IdempotencyKey::new(b"verified-object-head-move".to_vec()).unwrap(),
    );
    let result = node
        .runtime()
        .block_on(node.admit_branch_updates_durable_in(
            &node.request_context(),
            &session,
            &[RefCommand {
                name: RefName::try_new(b"refs/heads/later").unwrap(),
                expected_old: ExpectedOld::Absent,
                proposed_new: ProposedNew::Update(commit),
                force: false,
            }],
            Default::default(),
        ))
        .unwrap();
    assert!(matches!(
        result.commands[0].terminal.outcome,
        DecisionOutcome::Committed { .. }
    ));
}

fn assert_answer(
    trusted: RepositoryAuthorityHeadId,
    requested: &GitOid,
    present: bool,
    frame: &[u8],
) -> VerifiedReadEnvelopeV2 {
    let envelope = decode_verified_read_envelope_v2(frame, Default::default()).unwrap();
    assert_eq!(encode_verified_read_envelope_v2(&envelope).unwrap(), frame);
    let verified =
        verify_object_against_head_while(trusted, *requested, &envelope, &|| true).unwrap();
    assert_eq!(verified.source_head, trusted);
    assert_eq!(verified.object_id, *requested);
    assert_eq!(verified.object_format, requested.algorithm());
    assert_eq!(verified.present, present);
    envelope
}

#[test]
fn native_membership_includes_descendants_and_absence_in_both_hash_domains() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let (node, commit) = fixture_with_config(
            &scratch,
            format,
            scratch
                .config(format)
                .with_root_layout(RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2),
        );
        let expected = pin(&node);
        let before = support::generation(&node);
        for (oid, present) in [
            (commit, true),
            (
                git_object_id(format, GitObjectKind::Blob, support::TEXT),
                true,
            ),
            (
                git_object_id(format, GitObjectKind::Blob, support::BINARY),
                true,
            ),
            (git_object_id(format, GitObjectKind::Blob, b""), true),
            (
                GitOid::from_hex(format, &"00".repeat(format.digest_len())).unwrap(),
                false,
            ),
            (
                GitOid::from_hex(format, &"ff".repeat(format.digest_len())).unwrap(),
                false,
            ),
        ] {
            let envelope = read(&node, &oid, expected).unwrap();
            let frame = encode_verified_read_envelope_v2(&envelope).unwrap();
            assert_answer(expected, &oid, present, &frame);
            let mut changed = frame;
            *changed.last_mut().unwrap() ^= 1;
            assert!(
                decode_verified_read_envelope_v2(&changed, Default::default())
                    .ok()
                    .and_then(|value| {
                        verify_object_against_head_while(expected, oid, &value, &|| true).ok()
                    })
                    .is_none(),
                "changed proof bytes cannot remain a valid answer"
            );
        }
        assert_eq!(pin(&node), expected);
        assert_eq!(
            support::generation(&node),
            before,
            "proof reads publish no state"
        );
        node.shutdown().unwrap();
    }
}

#[test]
fn every_caller_rule_denies_the_entire_cumulative_set_before_query_or_head_comparison() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let (node, commit) = fixture_with_config(
            &scratch,
            format,
            scratch
                .config(format)
                .with_root_layout(RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2),
        );
        let stale = pin(&node);
        add_ref(&node, commit);
        let expected = pin(&node);
        assert_ne!(expected, stale);
        let absent = GitOid::from_hex(format, &"00".repeat(format.digest_len())).unwrap();
        let other = match format {
            GitHashAlgorithm::Sha1 => GitHashAlgorithm::Sha256,
            GitHashAlgorithm::Sha256 => GitHashAlgorithm::Sha1,
        };
        let wrong_domain = GitOid::from_hex(other, &"ab".repeat(other.digest_len())).unwrap();
        let descendant = git_object_id(format, GitObjectKind::Blob, support::TEXT);
        for rule in [
            b"refs/heads/main".as_slice(),
            b"refs/private/not-currently-present",
            b"!refs/heads/main",
        ] {
            let mut visibility = RefVisibility::new();
            visibility.push_rule(rule, &WireLimits::default()).unwrap();
            for head in [expected, stale] {
                for oid in [commit, descendant, absent, wrong_domain] {
                    assert!(
                        matches!(
                            node.runtime().block_on(node.verified_object_in(
                                &node.request_context(),
                                &visibility,
                                &oid,
                                head,
                            )),
                            Err(VerifiedObjectReadRefusal::ObjectUnavailable)
                        ),
                        "a nonempty disclosure policy must not reveal membership, domain or pin state"
                    );
                }
            }
        }
        assert!(
            read(&node, &descendant, expected).is_ok(),
            "permitted twin must work"
        );
        assert!(matches!(
            read(&node, &wrong_domain, expected),
            Err(VerifiedObjectReadRefusal::InvalidObject)
        ));
        assert!(matches!(
            read(&node, &commit, stale),
            Err(VerifiedObjectReadRefusal::SnapshotMoved)
        ));
        let cancelled = node.request_context();
        cancelled.cancel();
        assert!(matches!(
            node.runtime().block_on(node.verified_object_in(
                &cancelled,
                &RefVisibility::new(),
                &commit,
                expected,
            )),
            Err(VerifiedObjectReadRefusal::Cancelled)
        ));
        assert_eq!(pin(&node), expected);
        node.shutdown().unwrap();
    }
}

#[test]
fn genesis_absence_is_provable_but_layouts_without_authority_bound_object_roots_refuse() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for layout in [
            RootLayoutVersion::LegacyWholeBody,
            RootLayoutVersion::RefStateMerkleV2,
            RootLayoutVersion::RefStateAndObjectClosureMerkleV2,
            RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2,
        ] {
            let scratch = Scratch::new();
            let (mut node, _) =
                OneNode::init(scratch.config(format).with_root_layout(layout)).unwrap();
            let selected = node
                .runtime()
                .block_on(node.authenticate_authority_head())
                .unwrap();
            node.bring_into_service(selected.receipt().generation())
                .unwrap();
            let expected = pin(&node);
            let absent = GitOid::from_hex(format, &"00".repeat(format.digest_len())).unwrap();
            if layout == RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2 {
                let envelope = read(&node, &absent, expected).unwrap();
                assert_answer(
                    expected,
                    &absent,
                    false,
                    &encode_verified_read_envelope_v2(&envelope).unwrap(),
                );
            } else {
                assert!(matches!(
                    read(&node, &absent, expected),
                    Err(VerifiedObjectReadRefusal::UnsupportedLayout)
                ));
            }
            assert_eq!(
                pin(&node),
                expected,
                "unsupported layouts never migrate during reads"
            );
            node.shutdown().unwrap();
        }
    }
}

#[test]
fn saved_proofs_survive_reopen_and_remain_bound_when_the_head_moves_without_new_objects() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let config = scratch
            .config(format)
            .with_root_layout(RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2);
        let (node, commit) = fixture_with_config(&scratch, format, config.clone());
        let expected = pin(&node);
        let original =
            encode_verified_read_envelope_v2(&read(&node, &commit, expected).unwrap()).unwrap();
        node.shutdown().unwrap();
        let node = support::reopen(&config);
        assert_eq!(pin(&node), expected);
        assert_eq!(
            encode_verified_read_envelope_v2(&read(&node, &commit, expected).unwrap()).unwrap(),
            original
        );
        add_ref(&node, commit);
        let current = pin(&node);
        assert_ne!(current, expected);
        assert!(matches!(
            read(&node, &commit, expected),
            Err(VerifiedObjectReadRefusal::SnapshotMoved)
        ));
        let newest = read(&node, &commit, current).unwrap();
        assert!(verify_object_against_head_while(expected, commit, &newest, &|| true).is_err());
        let retained = assert_answer(expected, &commit, true, &original);
        assert!(verify_object_against_head_while(current, commit, &retained, &|| true).is_err());
        assert!(
            verify_object_against_head_while(current, commit, &newest, &|| true)
                .unwrap()
                .present
        );
        node.shutdown().unwrap();
    }
}
