#![forbid(unsafe_code)]
//! Standalone client verifier tests for authority-bound forge-position proofs
//! (`fgit_verified_read::forge_position`, `frankengit-fg037-verified-reads-49a`).

use std::cell::Cell;

use fgit_authority::authority_head_identity;
use fgit_codec::{
    CryptoBodyIdentity, RepositoryAuthorityHeadBody, RepositoryConfigurationBody,
    RepositoryIncarnationConfigurationBody, body_id, harness::genesis_head,
};
use fgit_crypto::{
    ForgePositionLeafV2, IdentityDomain, MerkleProof, forge_position_membership_proof_v2,
    forge_position_merkle_root_v2, forge_position_non_membership_proof_v2,
};
use fgit_types::{
    AsciiSlug, Digest, DigestBytes, GitHashAlgorithm, RepositoryIncarnationId, RootLayoutVersion,
};
use fgit_verified_read::forge_position::{
    MAX_VERIFIED_FORGE_POSITION_FRAME_BYTES, VerifiedForgePositionRefusal,
    decode_verified_forge_position_envelope, verify_forge_position_against_head,
    verify_forge_position_against_head_while,
};
use fgit_verified_read::{
    ForgePositionDisclosurePolicy, VerifiedReadAnswerV2, VerifiedReadConfiguration,
    VerifiedReadEnvelopeV2, VerifiedReadRefusal, authorize_forge_position_absence,
    encode_verified_read_envelope_v2,
};

fn stream(label: &str) -> AsciiSlug {
    AsciiSlug::try_new("forge_stream", label.as_bytes()).expect("valid stream")
}

fn digest(byte: u8) -> Digest {
    Digest::new(
        IdentityDomain::RefTransaction.algorithm().id(),
        DigestBytes::try_new(&[byte; 32]).expect("32-byte digest"),
    )
}

struct AllowAllForge;

impl ForgePositionDisclosurePolicy for AllowAllForge {
    fn permits_forge_position_disclosure(&self, _stream: &AsciiSlug) -> bool {
        true
    }
}

fn make_head_and_config(
    entries: &[ForgePositionLeafV2],
    layout: RootLayoutVersion,
) -> (
    RepositoryAuthorityHeadBody,
    fgit_types::RepositoryAuthorityHeadId,
    VerifiedReadConfiguration,
) {
    let cfg = RepositoryIncarnationConfigurationBody {
        root_layout: layout,
        object_format: GitHashAlgorithm::Sha1,
        repository_incarnation_id: RepositoryIncarnationId::from_bytes([0x51; 16]),
    };
    let cfg_id = body_id(&CryptoBodyIdentity, &cfg).expect("cfg id");
    let mut head = genesis_head();
    head.configuration_root = Digest::new(cfg_id.algorithm(), *cfg_id.digest());
    head.forge_position_root = forge_position_merkle_root_v2(entries).expect("forge root");
    let head_id = authority_head_identity(&head).expect("head id");
    (
        head,
        head_id,
        VerifiedReadConfiguration::RepositoryIncarnationV2(cfg),
    )
}

#[test]
fn verifies_membership_and_all_four_absence_shapes_across_wire_roundtrip() {
    let entries = vec![
        ForgePositionLeafV2::try_new(stream("issue/1"), 0, 2, digest(0x11)).unwrap(),
        ForgePositionLeafV2::try_new(stream("pull-request/5"), 3, 1, digest(0x22)).unwrap(),
        ForgePositionLeafV2::try_new(stream("release/1"), 0, 1, digest(0x33)).unwrap(),
    ];
    let (head, head_id, cfg) = make_head_and_config(
        &entries,
        RootLayoutVersion::AuthorityBoundForgePositionMerkleV2,
    );

    // 1. Membership proof round-trip & verify.
    let target = stream("pull-request/5");
    let (bound, proof) = forge_position_membership_proof_v2(&entries, &target).unwrap();
    let envelope = VerifiedReadEnvelopeV2::new_with_exact_configuration(
        head.clone(),
        Some(cfg.clone()),
        VerifiedReadAnswerV2::ForgePositionMembership {
            entry: bound,
            proof: Box::new(proof),
        },
    );
    let wire = encode_verified_read_envelope_v2(&envelope).unwrap();
    let decoded = decode_verified_forge_position_envelope(&wire).unwrap();
    let verified = verify_forge_position_against_head(head_id, target, &decoded).unwrap();
    assert_eq!(verified.source_head, head_id);
    assert_eq!(verified.repository_id, head.repository_id);
    assert_eq!(verified.stream, target);
    assert_eq!(verified.entry, Some(bound));

    // Refused: wrong stream pin.
    assert!(matches!(
        verify_forge_position_against_head(head_id, stream("issue/1"), &decoded),
        Err(VerifiedForgePositionRefusal::StreamMismatch)
    ));

    // Refused: wrong head pin.
    let mut wrong_head = head.clone();
    wrong_head.forge_position_root = digest(0xFF);
    let wrong_head_id = authority_head_identity(&wrong_head).unwrap();
    assert!(matches!(
        verify_forge_position_against_head(wrong_head_id, target, &decoded),
        Err(VerifiedForgePositionRefusal::HeadMismatch)
    ));

    // 2. Non-empty ordered absences: BeforeFirst, Between, AfterLast.
    for absent_label in ["a/before", "issue/9", "z/after"] {
        let absent = stream(absent_label);
        let absence = authorize_forge_position_absence(&AllowAllForge, absent, |_| false).unwrap();
        let proof = forge_position_non_membership_proof_v2(&entries, &absent).unwrap();
        let env = VerifiedReadEnvelopeV2::new_with_exact_configuration(
            head.clone(),
            Some(cfg.clone()),
            VerifiedReadAnswerV2::AuthorizedForgePositionAbsence {
                absence,
                proof: Box::new(proof),
            },
        );
        let wire = encode_verified_read_envelope_v2(&env).unwrap();
        let decoded = decode_verified_forge_position_envelope(&wire).unwrap();
        let verified = verify_forge_position_against_head(head_id, absent, &decoded).unwrap();
        assert_eq!(verified.entry, None);
        assert_eq!(verified.stream, absent);
    }

    // 3. EmptyState absence.
    let (empty_head, empty_head_id, empty_cfg) =
        make_head_and_config(&[], RootLayoutVersion::AuthorityBoundForgePositionMerkleV2);
    let absent = stream("issue/1");
    let absence = authorize_forge_position_absence(&AllowAllForge, absent, |_| false).unwrap();
    let proof = forge_position_non_membership_proof_v2(&[], &absent).unwrap();
    let env = VerifiedReadEnvelopeV2::new_with_exact_configuration(
        empty_head,
        Some(empty_cfg),
        VerifiedReadAnswerV2::AuthorizedForgePositionAbsence {
            absence,
            proof: Box::new(proof),
        },
    );
    let wire = encode_verified_read_envelope_v2(&env).unwrap();
    let decoded = decode_verified_forge_position_envelope(&wire).unwrap();
    let verified = verify_forge_position_against_head(empty_head_id, absent, &decoded).unwrap();
    assert_eq!(verified.entry, None);
}

#[test]
fn refuses_unsupported_layouts_oversized_frames_deep_proofs_and_cancellation() {
    let entries =
        vec![ForgePositionLeafV2::try_new(stream("issue/1"), 0, 1, digest(0x11)).unwrap()];
    let (bound, proof) = forge_position_membership_proof_v2(&entries, &stream("issue/1")).unwrap();

    // Unsupported layout 6 refused with ForgePositionLayout.
    let (head6, head6_id, cfg6) = make_head_and_config(
        &entries,
        RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2,
    );
    let env6 = VerifiedReadEnvelopeV2::new_with_exact_configuration(
        head6,
        Some(cfg6),
        VerifiedReadAnswerV2::ForgePositionMembership {
            entry: bound,
            proof: Box::new(proof),
        },
    );
    assert!(matches!(
        verify_forge_position_against_head(head6_id, stream("issue/1"), &env6),
        Err(VerifiedForgePositionRefusal::Proof(ref refusal))
            if matches!(**refusal, VerifiedReadRefusal::ForgePositionLayout(_))
    ));

    // Oversized frame refused before decode.
    let oversized = vec![0_u8; MAX_VERIFIED_FORGE_POSITION_FRAME_BYTES + 1];
    assert!(matches!(
        decode_verified_forge_position_envelope(&oversized),
        Err(VerifiedForgePositionRefusal::BoundExceeded("frame bytes"))
    ));

    // Deep proof refused before verification.
    let (head, head_id, cfg) = make_head_and_config(
        &entries,
        RootLayoutVersion::AuthorityBoundForgePositionMerkleV2,
    );
    let deep = MerkleProof::new(
        0,
        1,
        vec![DigestBytes::try_new(&[0; 32]).expect("32-byte digest"); 65],
    );
    let deep_env = VerifiedReadEnvelopeV2::new_with_exact_configuration(
        head.clone(),
        Some(cfg.clone()),
        VerifiedReadAnswerV2::ForgePositionMembership {
            entry: bound,
            proof: Box::new(deep),
        },
    );
    assert!(matches!(
        verify_forge_position_against_head(head_id, stream("issue/1"), &deep_env),
        Err(VerifiedForgePositionRefusal::BoundExceeded(
            "forge-position proof depth"
        ))
    ));

    // Cancellation stops before result escapes.
    let (_, valid_proof) =
        forge_position_membership_proof_v2(&entries, &stream("issue/1")).unwrap();
    let v1_cfg = RepositoryConfigurationBody {
        root_layout: RootLayoutVersion::AuthorityBoundForgePositionMerkleV2,
        object_format: GitHashAlgorithm::Sha1,
        hidden_ref_rules: vec![b"refs/private/*".to_vec()],
    };
    let v1_id = body_id(&CryptoBodyIdentity, &v1_cfg).unwrap();
    let mut v1_head = head;
    v1_head.configuration_root = Digest::new(v1_id.algorithm(), *v1_id.digest());
    let v1_head_id = authority_head_identity(&v1_head).unwrap();
    let env = VerifiedReadEnvelopeV2::new(
        v1_head,
        Some(v1_cfg),
        VerifiedReadAnswerV2::ForgePositionMembership {
            entry: bound,
            proof: Box::new(valid_proof),
        },
    );
    let calls = Cell::new(0usize);
    assert!(matches!(
        verify_forge_position_against_head_while(v1_head_id, stream("issue/1"), &env, &|| {
            let n = calls.get();
            calls.set(n + 1);
            n < 2
        }),
        Err(VerifiedForgePositionRefusal::Cancelled)
    ));
}
