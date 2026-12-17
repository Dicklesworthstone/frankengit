#![forbid(unsafe_code)]
//! Scoped generic object reads derive disclosure from verified ref reachability.
//! The standalone whole-repository admission-proof contract remains unchanged.

#[allow(dead_code)]
#[path = "source_http/support.rs"]
pub mod support;

use fgit_authority::{
    ExpectedOld, IdempotencyKey, ProposedNew, RefCommand, authority_head_identity,
};
use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_node::{LoopbackReceiveSession, OneNode, VerifiedReadQuery, VerifiedReadServingRefusal};
use fgit_types::native::{GitOidSha1, GitOidSha256};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, GitOid, RefName, RepositoryAuthorityHeadId,
    RootLayoutVersion, cell::ReadLabel,
};
use fgit_verified_read::{
    PinnedAuthorityHead, ReadResponse, VerifiedMembership, VerifiedReadAnswerV2,
    VerifiedReadCapability, VerifiedReadEnvelopeV2, VerifiedReadRefusal,
    decode_verified_read_envelope_v2, encode_verified_read_envelope_v2, verify_envelope_v2,
};
use fgit_wire::{WireLimits, visibility::RefVisibility};
use support::{OWNER, Scratch, TEXT, fixture_with_config};

const LAYOUT: RootLayoutVersion = RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2;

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
    visibility: &RefVisibility,
    oid: GitOid,
    expected: RepositoryAuthorityHeadId,
) -> Result<VerifiedReadEnvelopeV2, VerifiedReadServingRefusal> {
    let served = node
        .runtime()
        .block_on(node.serve_current_verified_read_in(
            &node.request_context(),
            visibility,
            ReadLabel::current(),
            VerifiedReadCapability::EnvelopeV2,
            VerifiedReadQuery::Object(oid),
        ))?;
    assert_eq!(
        authority_head_identity(served.authority_head()).unwrap(),
        expected
    );
    let ReadResponse::VerifiedV2(envelope) = served.response() else {
        panic!("a V2 object request must return its complete canonical envelope")
    };
    Ok(envelope.as_ref().clone())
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

/// These are independently hashed from the original imported fixture bytes,
/// without asking a server proof to choose the expected object identities.
fn descendants(format: GitHashAlgorithm, tip: GitOid) -> [GitOid; 6] {
    let empty_tree = git_object_id(format, GitObjectKind::Tree, b"");
    let base_body = format!(
        "tree {empty_tree}\nauthor Fixture <fixture@example.invalid> 1 +0000\ncommitter Fixture <fixture@example.invalid> 1 +0000\n\nbase\n"
    );
    let base = git_object_id(format, GitObjectKind::Commit, base_body.as_bytes());
    let text = git_object_id(format, GitObjectKind::Blob, TEXT);
    let nested_blob = git_object_id(format, GitObjectKind::Blob, b"needle in nested\n");
    let nested_body = [b"100644 nested.txt\0".as_slice(), nested_blob.as_bytes()].concat();
    let nested_tree = git_object_id(format, GitObjectKind::Tree, &nested_body);
    [tip, base, empty_tree, nested_tree, text, nested_blob]
}

const fn absent(format: GitHashAlgorithm, seed: u8) -> GitOid {
    match format {
        GitHashAlgorithm::Sha1 => GitOid::Sha1(GitOidSha1::from_bytes([seed; 20])),
        GitHashAlgorithm::Sha256 => GitOid::Sha256(GitOidSha256::from_bytes([seed; 32])),
    }
}

fn assert_answer(
    trusted: &PinnedAuthorityHead,
    oid: GitOid,
    exists: bool,
    envelope: &VerifiedReadEnvelopeV2,
) {
    let frame = encode_verified_read_envelope_v2(envelope).unwrap();
    let decoded = decode_verified_read_envelope_v2(&frame, Default::default()).unwrap();
    assert_eq!(decoded, *envelope);
    assert_eq!(
        verify_envelope_v2(trusted, &decoded).unwrap(),
        if exists {
            VerifiedMembership::Object
        } else {
            VerifiedMembership::ObjectAbsence
        }
    );
    match decoded.answer() {
        VerifiedReadAnswerV2::ObjectMembership { oid: observed, .. } if exists => {
            assert_eq!(*observed, oid);
        }
        VerifiedReadAnswerV2::AuthorizedObjectAbsence { absence, .. } if !exists => {
            assert_eq!(*absence.oid(), oid);
        }
        _ => panic!("the answer must bind exactly the requested object and presence"),
    }
}

#[test]
fn hidden_ancestors_trees_blobs_and_absent_queries_share_one_refusal() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let (node, tip) = fixture_with_config(
            &scratch,
            format,
            scratch.config(format).with_root_layout(LAYOUT),
        );
        let members = descendants(format, tip);
        let (expected, _) = pin(&node);
        let mut hidden = RefVisibility::new();
        hidden
            .push_rule(b"refs/heads/main", &WireLimits::default())
            .unwrap();
        for oid in members.into_iter().chain([
            absent(format, 0),
            absent(format, 0x80),
            absent(format, 0xff),
        ]) {
            assert!(matches!(
                read(&node, &hidden, oid, expected),
                Err(VerifiedReadServingRefusal::VerifiedRead(error))
                    if *error == VerifiedReadRefusal::ObjectNotFoundOrUnauthorized
            ));
            // The generic serving boundary must enforce the same gate for
            // clients that did not negotiate a proof envelope.
            let result = node.runtime().block_on(node.serve_current_verified_read_in(
                &node.request_context(),
                &hidden,
                ReadLabel::current(),
                VerifiedReadCapability::Unproven,
                VerifiedReadQuery::Object(oid),
            ));
            assert!(matches!(
                result,
                Err(VerifiedReadServingRefusal::VerifiedRead(error))
                    if *error == VerifiedReadRefusal::ObjectNotFoundOrUnauthorized
            ));
        }

        // A visible parent branch grants the shared ancestor graph, not every
        // object retained by the newer hidden branch.
        add_ref(
            &node,
            b"refs/heads/public-base",
            members[1],
            b"object-shared-parent",
        );
        let (current, trusted) = pin(&node);
        for oid in [members[1], members[2]] {
            let proof = read(&node, &hidden, oid, current).unwrap();
            assert_answer(&trusted, oid, true, &proof);
        }
        for oid in [
            members[0],
            members[3],
            members[4],
            members[5],
            absent(format, 0x80),
        ] {
            assert!(matches!(
                read(&node, &hidden, oid, current),
                Err(VerifiedReadServingRefusal::VerifiedRead(error))
                    if *error == VerifiedReadRefusal::ObjectNotFoundOrUnauthorized
            ));
        }

        // An alias reaching the same tip makes the complete closure visible.
        // Hidden ref names themselves do not poison a shared native graph.
        add_ref(&node, b"refs/heads/public-tip", tip, b"object-shared-tip");
        let (current, trusted) = pin(&node);
        for oid in members {
            assert_answer(
                &trusted,
                oid,
                true,
                &read(&node, &hidden, oid, current).unwrap(),
            );
        }
        let missing = absent(format, 0x80);
        assert_answer(
            &trusted,
            missing,
            false,
            &read(&node, &hidden, missing, current).unwrap(),
        );
        node.shutdown().unwrap();
    }
}

#[test]
fn historical_queries_keep_their_exact_graph_and_intersect_the_current_deny_scope() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let (node, tip) = fixture_with_config(
            &scratch,
            format,
            scratch.config(format).with_root_layout(LAYOUT),
        );
        let members = descendants(format, tip);
        let selected = node
            .runtime()
            .block_on(node.authenticate_authority_head())
            .unwrap();
        let trusted = PinnedAuthorityHead::new(selected.body().unwrap());
        let mut hidden = RefVisibility::new();
        hidden
            .push_rule(b"refs/heads/main", &WireLimits::default())
            .unwrap();
        add_ref(
            &node,
            b"refs/heads/later-public-base",
            members[1],
            b"object-historical-alias",
        );
        for oid in members {
            let original = node
                .runtime()
                .block_on(node.serve_snapshot_verified_read_in(
                    &node.request_context(),
                    selected.receipt(),
                    &RefVisibility::new(),
                    ReadLabel::snapshot(),
                    VerifiedReadCapability::EnvelopeV2,
                    VerifiedReadQuery::Object(oid),
                ))
                .unwrap();
            let ReadResponse::VerifiedV2(envelope) = original.response() else {
                panic!("snapshot object requires V2")
            };
            assert_answer(&trusted, oid, true, envelope);
            let denied = node
                .runtime()
                .block_on(node.serve_snapshot_verified_read_in(
                    &node.request_context(),
                    selected.receipt(),
                    &hidden,
                    ReadLabel::snapshot(),
                    VerifiedReadCapability::EnvelopeV2,
                    VerifiedReadQuery::Object(oid),
                ));
            assert!(
                matches!(
                    denied,
                    Err(VerifiedReadServingRefusal::VerifiedRead(error))
                        if *error == VerifiedReadRefusal::ObjectNotFoundOrUnauthorized
                ),
                "a new visible ref cannot widen the old snapshot's permitted roots"
            );
        }
        node.shutdown().unwrap();
    }
}

#[test]
fn unrestricted_admission_proofs_retain_deleted_objects_without_visible_graph_replay() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let config = scratch.config(format).with_root_layout(LAYOUT);
        let (node, tip) = fixture_with_config(&scratch, format, config.clone());
        let members = descendants(format, tip);
        add_ref(
            &node,
            b"refs/heads/public-base",
            members[1],
            b"retained-base",
        );
        // The default branch cannot be deleted. Move HEAD through the
        // supported publication boundary before removing its former target.
        let default_session = LoopbackReceiveSession::authenticated(
            OWNER,
            IdempotencyKey::new(b"select-proof-public-base".to_vec()).unwrap(),
        );
        let changed_default = node
            .runtime()
            .block_on(node.admit_default_branch_trusted_local_in(
                &node.request_context(),
                &default_session,
                &fgit_admission::default_branch::DefaultBranchCommand {
                    expected_head: Some(RefName::try_new(b"refs/heads/main").unwrap()),
                    target: RefName::try_new(b"refs/heads/public-base").unwrap(),
                    expected_target_tip: members[1],
                },
                Default::default(),
            ))
            .unwrap();
        assert!(matches!(
            changed_default.1.outcome,
            DecisionOutcome::Committed { .. }
        ));
        let session = LoopbackReceiveSession::authenticated(
            OWNER,
            IdempotencyKey::new(b"delete-object-proof-tip".to_vec()).unwrap(),
        );
        let result = node
            .runtime()
            .block_on(node.admit_branch_updates_durable_in(
                &node.request_context(),
                &session,
                &[RefCommand {
                    name: RefName::try_new(b"refs/heads/main").unwrap(),
                    expected_old: ExpectedOld::Exactly(tip),
                    proposed_new: ProposedNew::Delete,
                    force: false,
                }],
                Default::default(),
            ))
            .unwrap();
        assert!(matches!(
            result.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
        let (expected, trusted) = pin(&node);
        let mut scoped = RefVisibility::new();
        scoped
            .push_rule(b"refs/private/not-present", &WireLimits::default())
            .unwrap();
        assert_answer(
            &trusted,
            members[1],
            true,
            &read(&node, &scoped, members[1], expected).unwrap(),
        );
        for oid in [tip, members[3], members[4], absent(format, 0x80)] {
            assert!(matches!(
                read(&node, &scoped, oid, expected),
                Err(VerifiedReadServingRefusal::VerifiedRead(error))
                    if *error == VerifiedReadRefusal::ObjectNotFoundOrUnauthorized
            ));
        }
        let proof = read(&node, &RefVisibility::new(), tip, expected).unwrap();
        assert_answer(&trusted, tip, true, &proof);
        node.shutdown().unwrap();

        // An unrestricted reader proves admission even when this local
        // placement/parser ceiling cannot replay the visible commit graph.
        let node = support::reopen(&config.with_max_object_bytes(1));
        assert_answer(
            &trusted,
            tip,
            true,
            &read(&node, &RefVisibility::new(), tip, expected).unwrap(),
        );
        let standalone = node
            .runtime()
            .block_on(node.verified_object_in(
                &node.request_context(),
                &RefVisibility::new(),
                &tip,
                expected,
            ))
            .unwrap();
        assert_answer(&trusted, tip, true, &standalone);
        for oid in [members[1], absent(format, 0x80)] {
            assert!(
                matches!(
                    read(&node, &scoped, oid, expected),
                    Err(VerifiedReadServingRefusal::ObjectDisclosure(_))
                ),
                "a restricted query cannot turn an incomplete graph into a proof or absence"
            );
        }
        let cancelled = node.request_context();
        cancelled.cancel();
        assert!(
            node.runtime()
                .block_on(node.serve_current_verified_read_in(
                    &cancelled,
                    &scoped,
                    ReadLabel::current(),
                    VerifiedReadCapability::EnvelopeV2,
                    VerifiedReadQuery::Object(members[1]),
                ))
                .is_err()
        );
        assert_eq!(pin(&node).0, expected);
        node.shutdown().unwrap();
    }
}
