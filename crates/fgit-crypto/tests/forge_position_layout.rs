//! Forge-position Merkle layout and adversarial proof checks.
//!
//! Every rejection is paired with an honest proof derived from the same state,
//! so a verifier that simply rejects every input cannot satisfy this suite.

use fgit_crypto::{
    ForgePositionRefusal, MerkleProof, forge_position_leaf, forge_position_membership_proof,
    forge_position_merkle_root, verify_forge_position_membership,
};
use fgit_types::hash::{Digest, DigestAlgorithmId};
use fgit_types::label::AsciiSlug;

fn stream(value: &str) -> AsciiSlug {
    AsciiSlug::try_new("forge_stream", value.as_bytes()).expect("valid stream label")
}

fn state() -> Vec<(AsciiSlug, u64)> {
    vec![
        (stream("pull-request/17"), 4),
        (stream("pull-request/3"), 9),
        (stream("release/stable"), 2),
        (stream("team/core"), 11),
    ]
}

#[test]
fn root_depends_on_the_map_not_the_offered_order() {
    let forward = state();
    let mut reverse = forward.clone();
    reverse.reverse();

    assert_eq!(
        forge_position_merkle_root(&forward).expect("root"),
        forge_position_merkle_root(&reverse).expect("root"),
        "caller iteration order must not become authenticated state"
    );

    let mut changed = forward;
    changed[0].1 += 1;
    assert_ne!(
        forge_position_merkle_root(&changed).expect("changed root"),
        forge_position_merkle_root(&reverse).expect("original root"),
        "the root must commit to the exact logical position"
    );
}

#[test]
fn duplicate_streams_are_refused_instead_of_resolved_by_sort_order() {
    let duplicate = vec![
        (stream("pull-request/17"), 4),
        (stream("pull-request/17"), 5),
    ];
    assert_eq!(
        forge_position_merkle_root(&duplicate),
        Err(ForgePositionRefusal::DuplicateStream)
    );
    assert_eq!(
        forge_position_membership_proof(&duplicate, &stream("pull-request/17")),
        Err(ForgePositionRefusal::DuplicateStream)
    );
}

#[test]
fn every_stream_proves_the_exact_position_the_root_commits_to() {
    let entries = state();
    let root = forge_position_merkle_root(&entries).expect("root");

    for (name, expected_position) in &entries {
        let (bound_position, proof) =
            forge_position_membership_proof(&entries, name).expect("membership proof");
        assert_eq!(bound_position, *expected_position);
        assert!(
            verify_forge_position_membership(&root, name, bound_position, &proof),
            "honest proof for {name} must verify"
        );
        assert!(
            !verify_forge_position_membership(
                &root,
                name,
                bound_position.saturating_add(1),
                &proof
            ),
            "the same path must not authorize a different position"
        );
    }
}

#[test]
fn a_real_path_cannot_be_relabelled_as_another_stream() {
    let entries = state();
    let root = forge_position_merkle_root(&entries).expect("root");
    let (position, proof) = forge_position_membership_proof(&entries, &stream("pull-request/17"))
        .expect("membership proof");

    assert!(verify_forge_position_membership(
        &root,
        &stream("pull-request/17"),
        position,
        &proof
    ));
    assert!(!verify_forge_position_membership(
        &root,
        &stream("pull-request/18"),
        position,
        &proof
    ));
}

#[test]
fn an_absent_stream_gets_no_vacuous_proof() {
    let entries = state();
    assert_eq!(
        forge_position_membership_proof(&entries, &stream("pull-request/99")),
        Err(ForgePositionRefusal::StreamNotPresent)
    );
    assert_eq!(
        forge_position_membership_proof(&[], &stream("pull-request/99")),
        Err(ForgePositionRefusal::StreamNotPresent)
    );
}

#[test]
fn proof_shape_and_root_algorithm_are_both_authenticated() {
    let entries = state();
    let root = forge_position_merkle_root(&entries).expect("root");
    let name = stream("release/stable");
    let (position, honest) =
        forge_position_membership_proof(&entries, &name).expect("membership proof");
    assert!(verify_forge_position_membership(
        &root, &name, position, &honest
    ));

    let malformed = MerkleProof::new(
        honest.index(),
        honest.leaf_count().saturating_add(1),
        honest.siblings().to_vec(),
    );
    assert!(!verify_forge_position_membership(
        &root, &name, position, &malformed
    ));

    let foreign_algorithm = Digest::new(
        DigestAlgorithmId::try_new(1).expect("SHA-1 code point"),
        *root.bytes(),
    );
    assert!(!verify_forge_position_membership(
        &foreign_algorithm,
        &name,
        position,
        &honest
    ));
}

#[test]
fn length_delimited_stream_names_produce_distinct_leaves() {
    assert_ne!(
        forge_position_leaf(&stream("stream/a"), 0x6200_0000_0000_0000),
        forge_position_leaf(&stream("stream/ab"), 0),
        "a variable-length stream name cannot borrow bytes from the position"
    );
}

fn batch_digest(marker: u8) -> Digest {
    Digest::new(
        DigestAlgorithmId::try_new(2).expect("BLAKE3/SHA-256 algorithm code point"),
        fgit_types::hash::DigestBytes::try_new(&[marker; 32]).expect("32-byte digest"),
    )
}

fn entry_v2(
    label: &str,
    predecessor: u64,
    count: u32,
    marker: u8,
) -> fgit_crypto::ForgePositionLeafV2 {
    fgit_crypto::ForgePositionLeafV2::try_new(
        stream(label),
        predecessor,
        count,
        batch_digest(marker),
    )
    .expect("valid v2 leaf")
}

#[test]
fn v2_commits_all_entry_fields_order_independently_and_verifies_membership_and_absence() {
    use fgit_crypto::{
        ForgePositionLeafV2, ForgePositionNonMembershipProofV2, ForgePositionRefusal,
        forge_position_membership_proof_v2, forge_position_merkle_root_v2,
        forge_position_non_membership_proof_v2, verify_forge_position_membership_v2_under,
        verify_forge_position_non_membership_v2_under,
    };
    use fgit_types::layout::RootLayoutVersion;

    assert_eq!(
        ForgePositionLeafV2::try_new(stream("issue/1"), 0, 0, batch_digest(1)),
        Err(ForgePositionRefusal::InvalidEntryRange)
    );
    assert_eq!(
        ForgePositionLeafV2::try_new(stream("issue/1"), u64::MAX, 1, batch_digest(1)),
        Err(ForgePositionRefusal::InvalidEntryRange)
    );

    let entries = vec![
        entry_v2("pull-request/17", 3, 1, 0x11),
        entry_v2("issue/2", 0, 2, 0x22),
        entry_v2("release/stable", 1, 1, 0x33),
    ];
    let mut reversed = entries.clone();
    reversed.reverse();
    let root = forge_position_merkle_root_v2(&entries).expect("v2 root");
    assert_eq!(
        root,
        forge_position_merkle_root_v2(&reversed).expect("reversed v2 root")
    );

    // Changing any single field (event_batch_root, predecessor, event_count) changes the root.
    let mut altered_batch = entries.clone();
    altered_batch[0] = entry_v2("pull-request/17", 3, 1, 0x99);
    assert_ne!(
        root,
        forge_position_merkle_root_v2(&altered_batch).expect("altered batch root")
    );
    let mut altered_range = entries.clone();
    altered_range[0] = entry_v2("pull-request/17", 2, 2, 0x11);
    assert_ne!(
        root,
        forge_position_merkle_root_v2(&altered_range).expect("altered range root")
    );

    let v2_layout = RootLayoutVersion::AuthorityBoundForgePositionMerkleV2;
    for candidate in &entries {
        let (bound, proof) =
            forge_position_membership_proof_v2(&entries, &candidate.stream()).expect("proof");
        assert_eq!(bound, *candidate);
        assert_eq!(
            verify_forge_position_membership_v2_under(v2_layout, &root, &bound, &proof),
            Ok(true)
        );
        // Earlier layouts (including code 6) must refuse rather than returning Ok(false).
        for unsupported in [
            RootLayoutVersion::LegacyWholeBody,
            RootLayoutVersion::RefStateMerkleV1,
            RootLayoutVersion::RefStateAndObjectClosureMerkleV1,
            RootLayoutVersion::RefStateMerkleV2,
            RootLayoutVersion::RefStateAndObjectClosureMerkleV2,
            RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2,
        ] {
            assert_eq!(
                verify_forge_position_membership_v2_under(unsupported, &root, &bound, &proof),
                Err(ForgePositionRefusal::LayoutAdmitsNoProof {
                    version: unsupported
                })
            );
        }
    }

    // Ordered absence across EmptyState, BeforeFirst, Between, AfterLast.
    let empty_root = forge_position_merkle_root_v2(&[]).expect("empty v2 root");
    let empty_proof =
        forge_position_non_membership_proof_v2(&[], &stream("issue/1")).expect("empty absence");
    assert_eq!(empty_proof, ForgePositionNonMembershipProofV2::EmptyState);
    assert_eq!(
        verify_forge_position_non_membership_v2_under(
            v2_layout,
            &empty_root,
            &stream("issue/1"),
            &empty_proof
        ),
        Ok(true)
    );
    assert_eq!(
        verify_forge_position_non_membership_v2_under(
            v2_layout,
            &root,
            &stream("issue/1"),
            &empty_proof
        ),
        Ok(false)
    );

    for (absent, expected_kind) in [
        ("a/before-first", "before"),
        ("issue/99", "between"),
        ("z/after-last", "after"),
    ] {
        let s = stream(absent);
        let absence = forge_position_non_membership_proof_v2(&entries, &s).expect("absence proof");
        match (&absence, expected_kind) {
            (ForgePositionNonMembershipProofV2::BeforeFirst { .. }, "before")
            | (ForgePositionNonMembershipProofV2::Between { .. }, "between")
            | (ForgePositionNonMembershipProofV2::AfterLast { .. }, "after") => {}
            other => panic!("unexpected absence variant {other:?}"),
        }
        assert_eq!(
            verify_forge_position_non_membership_v2_under(v2_layout, &root, &s, &absence),
            Ok(true)
        );
        // Same witness must not prove absence of a present stream.
        assert_eq!(
            verify_forge_position_non_membership_v2_under(
                v2_layout,
                &root,
                &stream("issue/2"),
                &absence
            ),
            Ok(false)
        );
    }

    // Odd-node-promotion cardinality attack: in a 3-leaf tree [A, B, C], leaf C at index 2
    // has 1 sibling = hash(A, B). Re-claiming it as index 1 of a 2-leaf tree must FAIL
    // because the V2 root envelope binds leaf_count == 3.
    let (last_entry, last_proof) =
        forge_position_membership_proof_v2(&entries, &stream("release/stable")).expect("last");
    assert_eq!(last_proof.index(), 2);
    assert_eq!(last_proof.leaf_count(), 3);
    assert_eq!(last_proof.siblings().len(), 1);
    let promoted = MerkleProof::new(1, 2, last_proof.siblings().to_vec());
    assert_eq!(
        verify_forge_position_membership_v2_under(v2_layout, &root, &last_entry, &promoted),
        Ok(false),
        "cardinality-wrapped V2 root must reject odd-node-promotion relabelling"
    );
}
