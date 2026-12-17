#![forbid(unsafe_code)]
//! Real native ref inclusion and absence proofs, selected with an independent
//! authority head. These reads do not require fetching an object or a path.

#[allow(dead_code)]
#[path = "source_http/support.rs"]
pub mod support;

use fgit_authority::{
    ExpectedOld, IdempotencyKey, ProposedNew, RefCommand, authority_head_identity,
};
use fgit_node::{LoopbackReceiveSession, OneNode, VerifiedRefReadRefusal};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, GitOid, RefName, RepositoryAuthorityHeadId,
    RootLayoutVersion,
};
use fgit_verified_read::{
    PinnedAuthorityHead, VerifiedMembership, VerifiedReadAnswer, VerifiedReadEnvelope,
    decode_verified_read_envelope, encode_verified_read_envelope, verify_envelope,
};
use fgit_wire::{WireLimits, visibility::RefVisibility};
use support::{OWNER, Scratch, fixture_with_config};

fn pin(node: &OneNode) -> (RepositoryAuthorityHeadId, PinnedAuthorityHead) {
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

fn read(
    node: &OneNode,
    name: &RefName,
    expected: RepositoryAuthorityHeadId,
) -> Result<VerifiedReadEnvelope, VerifiedRefReadRefusal> {
    node.runtime().block_on(node.verified_ref_in(
        &node.request_context(),
        &RefVisibility::new(),
        name,
        expected,
    ))
}

fn add_ref(node: &OneNode, name: &[u8], commit: GitOid, key: &[u8]) {
    let session =
        LoopbackReceiveSession::authenticated(OWNER, IdempotencyKey::new(key.to_vec()).unwrap());
    let result = node
        .runtime()
        .block_on(node.admit_branch_updates_durable_in(
            &node.request_context(),
            &session,
            &[RefCommand {
                name: RefName::try_new(name).unwrap(),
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
    trusted: &PinnedAuthorityHead,
    requested: &RefName,
    expected: Option<GitOid>,
    frame: &[u8],
) -> VerifiedReadEnvelope {
    let received = decode_verified_read_envelope(frame, Default::default()).unwrap();
    assert_eq!(encode_verified_read_envelope(&received).unwrap(), frame);
    assert_eq!(
        verify_envelope(trusted, &received).unwrap(),
        if expected.is_some() {
            VerifiedMembership::Ref
        } else {
            VerifiedMembership::RefAbsence
        }
    );
    match (received.answer(), expected) {
        (VerifiedReadAnswer::RefMembership { name, oid, .. }, Some(expected)) => {
            assert_eq!(name, requested);
            assert_eq!(*oid, expected);
        }
        (VerifiedReadAnswer::AuthorizedRefAbsence { absence, .. }, None) => {
            assert_eq!(absence.name(), requested);
        }
        _ => panic!("the verified answer must describe exactly the requested ref"),
    }
    received
}

#[test]
fn native_inclusion_and_ordered_absence_preserve_raw_names_in_both_hash_domains() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for layout in [
            RootLayoutVersion::RefStateMerkleV2,
            RootLayoutVersion::RefStateAndObjectClosureMerkleV2,
            RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2,
        ] {
            let scratch = Scratch::new();
            let (node, commit) = fixture_with_config(
                &scratch,
                format,
                scratch.config(format).with_root_layout(layout),
            );
            add_ref(&node, b"refs/heads/raw-\xff", commit, b"verified-ref-raw");
            let (expected, trusted) = pin(&node);
            for (name, oid) in [
                (b"refs/heads/main".as_slice(), Some(commit)),
                (b"refs/heads/raw-\xff".as_slice(), Some(commit)),
                (b"refs/heads/aaa".as_slice(), None),
                (b"refs/heads/middle".as_slice(), None),
                (b"refs/heads/zzz".as_slice(), None),
                (b"refs/heads/raw-\xfe".as_slice(), None),
            ] {
                let name = RefName::try_new(name).unwrap();
                let envelope = read(&node, &name, expected).unwrap();
                let frame = encode_verified_read_envelope(&envelope).unwrap();
                assert_answer(&trusted, &name, oid, &frame);
                let mut tampered = frame;
                *tampered.last_mut().unwrap() ^= 1;
                assert!(
                    decode_verified_read_envelope(&tampered, Default::default())
                        .and_then(|value| verify_envelope(&trusted, &value))
                        .is_err(),
                    "changed canonical proof bytes cannot remain a valid answer"
                );
            }
            assert_eq!(pin(&node).0, expected, "proof reads publish no state");
            node.shutdown().unwrap();
        }
    }
}

#[test]
fn hidden_queries_and_hidden_absence_neighbours_are_indistinguishable_refusals() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let (node, _) = fixture_with_config(
            &scratch,
            format,
            scratch
                .config(format)
                .with_root_layout(RootLayoutVersion::RefStateMerkleV2),
        );
        let (expected, trusted) = pin(&node);
        let mut hidden = RefVisibility::new();
        hidden
            .push_rule(b"refs/heads/main", &WireLimits::default())
            .unwrap();
        hidden
            .push_rule(b"refs/heads/private", &WireLimits::default())
            .unwrap();
        for name in [
            b"refs/heads/main".as_slice(),
            b"refs/heads/private/missing",
            // These queries are visible, but their absence proof would reveal
            // the only direct ref as an ordered neighbour.
            b"refs/heads/before",
            b"refs/heads/zzz",
        ] {
            let name = RefName::try_new(name).unwrap();
            assert!(matches!(
                node.runtime().block_on(node.verified_ref_in(
                    &node.request_context(),
                    &hidden,
                    &name,
                    expected,
                )),
                Err(VerifiedRefReadRefusal::RefUnavailable)
            ));
        }
        let visible_absent = RefName::try_new(b"refs/heads/before").unwrap();
        let frame = encode_verified_read_envelope(&read(&node, &visible_absent, expected).unwrap())
            .unwrap();
        assert_answer(&trusted, &visible_absent, None, &frame);
        let cancelled = node.request_context();
        cancelled.cancel();
        assert!(matches!(
            node.runtime().block_on(node.verified_ref_in(
                &cancelled,
                &RefVisibility::new(),
                &visible_absent,
                expected,
            )),
            Err(VerifiedRefReadRefusal::Cancelled)
        ));
        assert_eq!(pin(&node).0, expected);
        node.shutdown().unwrap();
        let legacy = Scratch::new();
        let (node, _) = support::fixture(&legacy, format);
        assert!(matches!(
            read(&node, &visible_absent, pin(&node).0),
            Err(VerifiedRefReadRefusal::UnsupportedLayout)
        ));
        node.shutdown().unwrap();
    }
}

#[test]
fn empty_direct_ref_map_requires_authorized_head_only_absence_witness() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let (mut node, _) = OneNode::init(
            scratch
                .config(format)
                .with_root_layout(RootLayoutVersion::RefStateMerkleV2),
        )
        .unwrap();
        let selected = node
            .runtime()
            .block_on(node.authenticate_authority_head())
            .unwrap();
        node.bring_into_service(selected.receipt().generation())
            .unwrap();
        let (expected, trusted) = pin(&node);
        let absent = RefName::try_new(b"refs/heads/absent").unwrap();
        let envelope = read(&node, &absent, expected).unwrap();
        assert_answer(
            &trusted,
            &absent,
            None,
            &encode_verified_read_envelope(&envelope).unwrap(),
        );
        assert!(matches!(
            envelope.answer(),
            VerifiedReadAnswer::AuthorizedRefAbsence { proof, .. }
                if matches!(proof.as_ref(), fgit_crypto::RefStateNonMembershipProof::HeadOnly { .. })
        ));
        let mut hidden = RefVisibility::new();
        hidden.push_rule(b"HEAD", &WireLimits::default()).unwrap();
        assert!(matches!(
            node.runtime().block_on(node.verified_ref_in(
                &node.request_context(),
                &hidden,
                &absent,
                expected,
            )),
            Err(VerifiedRefReadRefusal::RefUnavailable)
        ));
        assert_eq!(pin(&node).0, expected);
        node.shutdown().unwrap();
    }
}

#[test]
fn retained_absence_survives_reopen_and_cannot_silently_become_current_presence() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let config = scratch
            .config(format)
            .with_root_layout(RootLayoutVersion::RefStateMerkleV2);
        let (node, commit) = fixture_with_config(&scratch, format, config.clone());
        let (expected, trusted) = pin(&node);
        let selected = RefName::try_new(b"refs/heads/later").unwrap();
        let original =
            encode_verified_read_envelope(&read(&node, &selected, expected).unwrap()).unwrap();
        node.shutdown().unwrap();
        let node = support::reopen(&config);
        assert_eq!(pin(&node).0, expected);
        assert_eq!(
            encode_verified_read_envelope(&read(&node, &selected, expected).unwrap()).unwrap(),
            original
        );
        add_ref(
            &node,
            selected.as_bytes(),
            commit,
            b"verified-ref-head-move",
        );
        let (current, current_pin) = pin(&node);
        assert_ne!(current, expected);
        assert!(matches!(
            read(&node, &selected, expected),
            Err(VerifiedRefReadRefusal::SnapshotMoved)
        ));
        let newest = read(&node, &selected, current).unwrap();
        assert_answer(
            &current_pin,
            &selected,
            Some(commit),
            &encode_verified_read_envelope(&newest).unwrap(),
        );
        assert!(verify_envelope(&trusted, &newest).is_err());
        let retained = assert_answer(&trusted, &selected, None, &original);
        assert!(verify_envelope(&current_pin, &retained).is_err());
        node.shutdown().unwrap();
    }
}
