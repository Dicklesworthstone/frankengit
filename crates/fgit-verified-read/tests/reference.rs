#![forbid(unsafe_code)]
//! Standalone client verification uses independently retained ref/head selectors
//! and the real canonical codecs and Merkle proof constructors.

use std::cell::Cell;

use fgit_authority::{
    TerminalOutcome, authority_head_identity, outcome_index_proof, outcome_index_root,
};
use fgit_codec::{
    CryptoBodyIdentity, RepositoryConfigurationBody, RepositoryIncarnationConfigurationBodyV2_1,
    RepositoryIncarnationConfigurationBodyV2_2, body_id, harness::genesis_head,
};
use fgit_crypto::{
    IdentityDomain, ref_state_membership_proof, ref_state_membership_proof_v2,
    ref_state_merkle_root, ref_state_merkle_root_v2, ref_state_non_membership_proof,
    ref_state_non_membership_proof_v2,
};
use fgit_types::{
    CANONICAL_CODEC_VERSION, DecisionOutcome, DecisionSequence, Digest, DigestBytes,
    GitHashAlgorithm, GitOid, RefName, RepositoryAuthorityHeadId, RepositoryCommitId,
    RepositoryIncarnationId, RootLayoutVersion,
};
use fgit_verified_read::reference::{
    MAX_VERIFIED_REF_FRAME_BYTES, VerifiedRefRefusal, decode_verified_ref_envelope,
    verify_ref_against_head, verify_ref_against_head_while,
};
use fgit_verified_read::{
    PinnedAuthorityHead, RefDisclosurePolicy, VerifiedMembership, VerifiedReadAnswer,
    VerifiedReadConfiguration, VerifiedReadEnvelope, authorize_ref_absence,
    authorize_ref_absence_witness, encode_verified_read_envelope, verify_envelope,
};

struct Allow;
impl RefDisclosurePolicy for Allow {
    fn permits_ref_disclosure(&self, _: &RefName) -> bool {
        true
    }
}

fn name(bytes: &[u8]) -> RefName {
    RefName::try_new(bytes).unwrap()
}

fn oid(format: GitHashAlgorithm, byte: u8) -> GitOid {
    GitOid::from_hex(format, &format!("{byte:02x}").repeat(format.digest_len())).unwrap()
}

fn fixture(
    format: GitHashAlgorithm,
    layout: RootLayoutVersion,
    entries: &[(RefName, GitOid)],
    head_target: Option<&RefName>,
    query: &RefName,
    incarnation: bool,
) -> (RepositoryAuthorityHeadId, VerifiedReadEnvelope) {
    let (configuration, configuration_root) = if incarnation {
        let body = RepositoryIncarnationConfigurationBodyV2_2 {
            root_layout: layout,
            object_format: format,
            repository_incarnation_id: RepositoryIncarnationId::from_bytes([0x73; 16]),
            policy_root: None,
            capability_revocation_root: None,
        };
        let id = body_id(&CryptoBodyIdentity, &body).unwrap();
        (
            VerifiedReadConfiguration::RepositoryIncarnationV2_2(body),
            Digest::new(id.algorithm(), *id.digest()),
        )
    } else {
        let body = RepositoryConfigurationBody {
            root_layout: layout,
            object_format: format,
            hidden_ref_rules: Vec::new(),
        };
        let id = body_id(&CryptoBodyIdentity, &body).unwrap();
        (
            VerifiedReadConfiguration::RepositoryV1(body),
            Digest::new(id.algorithm(), *id.digest()),
        )
    };
    let historical = layout == RootLayoutVersion::RefStateMerkleV1;
    let mut head = genesis_head();
    head.configuration_root = configuration_root;
    head.ref_root = if historical {
        ref_state_merkle_root(entries).unwrap()
    } else {
        ref_state_merkle_root_v2(entries, head_target).unwrap()
    };
    let answer = if entries.iter().any(|(name, _)| name == query) {
        let (oid, proof) = if historical {
            ref_state_membership_proof(entries, query).unwrap()
        } else {
            ref_state_membership_proof_v2(entries, head_target, query).unwrap()
        };
        VerifiedReadAnswer::RefMembership {
            name: query.clone(),
            oid,
            proof: Box::new(proof),
        }
    } else {
        let proof = if historical {
            ref_state_non_membership_proof(entries, query).unwrap()
        } else {
            ref_state_non_membership_proof_v2(entries, head_target, query).unwrap()
        };
        let absence = authorize_ref_absence(&Allow, query.clone(), |_| false).unwrap();
        authorize_ref_absence_witness(&Allow, &proof).unwrap();
        VerifiedReadAnswer::AuthorizedRefAbsence {
            absence,
            proof: Box::new(proof),
        }
    };
    (
        authority_head_identity(&head).unwrap(),
        VerifiedReadEnvelope::new_with_exact_configuration(head, Some(configuration), answer),
    )
}

#[test]
fn retained_v1_and_current_v2_frames_verify_presence_and_all_absence_intervals() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let main = name(b"refs/heads/main");
        let raw = name(b"refs/heads/raw-\xff");
        let entries = vec![
            (main.clone(), oid(format, 0x11)),
            (raw.clone(), oid(format, 0x22)),
            (name(b"refs/tags/release"), oid(format, 0x33)),
        ];
        for layout in [
            RootLayoutVersion::RefStateMerkleV1,
            RootLayoutVersion::RefStateMerkleV2,
            RootLayoutVersion::RefStateAndObjectClosureMerkleV2,
            RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2,
        ] {
            for incarnation in [false, true] {
                for query in [
                    main.clone(),
                    raw.clone(),
                    name(b"refs/heads/aaa"),
                    name(b"refs/heads/middle"),
                    name(b"refs/heads/raw-\xfe"),
                    name(b"refs/zzz"),
                ] {
                    let expected_oid = entries
                        .iter()
                        .find(|(name, _)| name == &query)
                        .map(|(_, oid)| *oid);
                    let (expected, original) =
                        fixture(format, layout, &entries, Some(&main), &query, incarnation);
                    let bytes = encode_verified_read_envelope(&original).unwrap();
                    let envelope = decode_verified_ref_envelope(&bytes).unwrap();
                    let verified = verify_ref_against_head(expected, &query, &envelope).unwrap();
                    assert_eq!(verified.source_head, expected);
                    assert_eq!(verified.repository_id, original.head().repository_id);
                    assert_eq!(verified.object_format, format);
                    assert_eq!(verified.reference, &query);
                    assert_eq!(verified.object_id, expected_oid);
                    assert_eq!(encode_verified_read_envelope(&envelope).unwrap(), bytes);
                }
            }
        }
    }
}

#[test]
fn empty_and_unborn_head_only_witnesses_are_verified_as_exact_absence() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let unborn = name(b"refs/heads/unborn-\xff");
        let query = name(b"refs/heads/absent");
        for target in [None, Some(&unborn)] {
            let (expected, envelope) = fixture(
                format,
                RootLayoutVersion::RefStateMerkleV2,
                &[],
                target,
                &query,
                true,
            );
            let bytes = encode_verified_read_envelope(&envelope).unwrap();
            let envelope = decode_verified_ref_envelope(&bytes).unwrap();
            let verified = verify_ref_against_head(expected, &query, &envelope).unwrap();
            assert_eq!(verified.object_id, None);
            assert_eq!(verified.reference, &query);
            assert!(matches!(
                verify_ref_against_head(expected, &unborn, &envelope),
                Err(VerifiedRefRefusal::RefMismatch)
            ));
        }
    }
}

#[test]
fn independent_head_and_ref_selection_cannot_be_replaced_by_valid_response_metadata() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let main = name(b"refs/heads/main");
        let absent = name(b"refs/heads/absent");
        let entries = [(main.clone(), oid(format, 0x11))];
        for query in [&main, &absent] {
            let (expected, envelope) = fixture(
                format,
                RootLayoutVersion::RefStateMerkleV2,
                &entries,
                Some(&main),
                query,
                true,
            );
            let wrong = authority_head_identity(&genesis_head()).unwrap();
            assert_ne!(wrong, expected);
            assert!(matches!(
                verify_ref_against_head(wrong, query, &envelope),
                Err(VerifiedRefRefusal::HeadMismatch)
            ));
            assert!(matches!(
                verify_ref_against_head(expected, &name(b"refs/heads/other"), &envelope),
                Err(VerifiedRefRefusal::RefMismatch)
            ));
            for invalid in [
                RefName::try_new_one_level(b"HEAD").unwrap(),
                name(b"notes/outside-refs"),
            ] {
                assert!(matches!(
                    verify_ref_against_head(expected, &invalid, &envelope),
                    Err(VerifiedRefRefusal::InvalidReference)
                ));
            }
            let mut bytes = encode_verified_read_envelope(&envelope).unwrap();
            *bytes.last_mut().unwrap() ^= 1;
            assert!(
                decode_verified_ref_envelope(&bytes)
                    .and_then(|value| verify_ref_against_head(expected, query, &value).map(|_| ()))
                    .is_err()
            );
        }
    }
}

#[test]
fn exact_configuration_schema_and_native_object_domain_are_not_interchangeable() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let main = name(b"refs/heads/main");
        let (expected, envelope) = fixture(
            format,
            RootLayoutVersion::RefStateMerkleV2,
            &[(main.clone(), oid(format, 0x11))],
            Some(&main),
            &main,
            true,
        );
        let Some(VerifiedReadConfiguration::RepositoryIncarnationV2_2(configuration)) =
            envelope.exact_configuration()
        else {
            panic!("fixture must retain its exact schema 2.2 configuration")
        };
        let downgraded = RepositoryIncarnationConfigurationBodyV2_1 {
            root_layout: configuration.root_layout,
            object_format: configuration.object_format,
            repository_incarnation_id: configuration.repository_incarnation_id,
            policy_root: configuration.policy_root,
        };
        let alias = VerifiedReadEnvelope::new_with_exact_configuration(
            envelope.head().clone(),
            Some(VerifiedReadConfiguration::RepositoryIncarnationV2_1(
                downgraded,
            )),
            envelope.answer().clone(),
        );
        assert!(matches!(
            verify_ref_against_head(expected, &main, &alias),
            Err(VerifiedRefRefusal::Proof(_))
        ));
        let mismatched = RepositoryIncarnationConfigurationBodyV2_2 {
            object_format: if format == GitHashAlgorithm::Sha1 {
                GitHashAlgorithm::Sha256
            } else {
                GitHashAlgorithm::Sha1
            },
            ..*configuration
        };
        let mut head = envelope.head().clone();
        let id = body_id(&CryptoBodyIdentity, &mismatched).unwrap();
        head.configuration_root = Digest::new(id.algorithm(), *id.digest());
        let new_pin = authority_head_identity(&head).unwrap();
        let contradictory = VerifiedReadEnvelope::new_with_exact_configuration(
            head.clone(),
            Some(VerifiedReadConfiguration::RepositoryIncarnationV2_2(
                mismatched,
            )),
            envelope.answer().clone(),
        );
        assert_eq!(
            verify_envelope(&PinnedAuthorityHead::new(head), &contradictory).unwrap(),
            VerifiedMembership::Ref
        );
        assert!(matches!(
            verify_ref_against_head(new_pin, &main, &contradictory),
            Err(VerifiedRefRefusal::ObjectFormatMismatch)
        ));
    }
}

#[test]
fn a_valid_outcome_membership_is_never_a_ref_presence_or_absence_result() {
    let tx = fgit_codec::harness::tx_id();
    let outcome = TerminalOutcome {
        decision_sequence: DecisionSequence::try_new(1).unwrap(),
        outcome: DecisionOutcome::Committed {
            repository_commit_id: RepositoryCommitId::from_digest(
                IdentityDomain::RepositoryCommitRecord.algorithm().id(),
                CANONICAL_CODEC_VERSION,
                DigestBytes::try_new(&[0x55; 32]).unwrap(),
            ),
        },
    };
    let entries = [(tx, outcome)];
    let mut head = genesis_head();
    head.outcome_index_root = outcome_index_root(&entries).unwrap();
    let expected = authority_head_identity(&head).unwrap();
    let pin = PinnedAuthorityHead::new(head.clone());
    let envelope = VerifiedReadEnvelope::new(
        head,
        None,
        VerifiedReadAnswer::OutcomeMembership {
            tx_id: tx,
            outcome: Box::new(outcome),
            proof: Box::new(outcome_index_proof(&entries, tx, &outcome).unwrap()),
        },
    );
    assert_eq!(
        verify_envelope(&pin, &envelope).unwrap(),
        VerifiedMembership::Outcome
    );
    assert!(matches!(
        verify_ref_against_head(expected, &name(b"refs/heads/main"), &envelope),
        Err(VerifiedRefRefusal::RefAnswerRequired)
    ));
}

#[test]
fn bounded_decoding_and_cancellation_cannot_return_an_unverified_answer() {
    let main = name(b"refs/heads/main");
    let (expected, envelope) = fixture(
        GitHashAlgorithm::Sha256,
        RootLayoutVersion::RefStateMerkleV2,
        &[(main.clone(), oid(GitHashAlgorithm::Sha256, 0x11))],
        Some(&main),
        &main,
        false,
    );
    let bytes = encode_verified_read_envelope(&envelope).unwrap();
    for length in [0, 1, bytes.len() / 2, bytes.len() - 1] {
        assert!(decode_verified_ref_envelope(&bytes[..length]).is_err());
    }
    let mut trailing = bytes;
    trailing.push(0);
    assert!(decode_verified_ref_envelope(&trailing).is_err());
    assert!(matches!(
        decode_verified_ref_envelope(&vec![0; MAX_VERIFIED_REF_FRAME_BYTES + 1]),
        Err(VerifiedRefRefusal::BoundExceeded(_))
    ));
    assert!(matches!(
        verify_ref_against_head_while(expected, &main, &envelope, &|| false),
        Err(VerifiedRefRefusal::Cancelled)
    ));
    let polls = Cell::new(0);
    assert!(matches!(
        verify_ref_against_head_while(expected, &main, &envelope, &|| {
            let previous = polls.get();
            polls.set(previous + 1);
            previous == 0
        }),
        Err(VerifiedRefRefusal::Cancelled)
    ));
    assert!(polls.get() >= 2);
    assert!(verify_ref_against_head(expected, &main, &envelope).is_ok());
}

#[test]
fn configuration_limits_apply_to_in_memory_proofs_and_preserve_bounded_multi_rule_frames() {
    let main = name(b"refs/heads/main");
    let (_, original) = fixture(
        GitHashAlgorithm::Sha256,
        RootLayoutVersion::RefStateMerkleV2,
        &[(main.clone(), oid(GitHashAlgorithm::Sha256, 0x11))],
        Some(&main),
        &main,
        false,
    );
    let with_rules = |rules: Vec<Vec<u8>>| {
        let mut configuration = original.configuration().unwrap().clone();
        configuration.hidden_ref_rules = rules;
        let id = body_id(&CryptoBodyIdentity, &configuration).unwrap();
        let mut head = original.head().clone();
        head.configuration_root = Digest::new(id.algorithm(), *id.digest());
        (
            authority_head_identity(&head).unwrap(),
            VerifiedReadEnvelope::new(head, Some(configuration), original.answer().clone()),
        )
    };
    // The per-string ceiling must not accidentally become a whole-configuration
    // ceiling: several independently bounded rules may exceed 4096 total bytes.
    let (expected, valid) = with_rules(vec![vec![b'a'; 3000], vec![b'b'; 3000]]);
    let bytes = encode_verified_read_envelope(&valid).unwrap();
    assert!(bytes.len() > 4096 && bytes.len() < MAX_VERIFIED_REF_FRAME_BYTES);
    let decoded = decode_verified_ref_envelope(&bytes).unwrap();
    assert!(verify_ref_against_head(expected, &main, &decoded).is_ok());
    for rules in [
        vec![vec![b'x'; 4097]],
        vec![Vec::new(); 4097],
        vec![vec![b'x'; 4096]; 64],
    ] {
        let (expected, oversized) = with_rules(rules);
        assert!(matches!(
            verify_ref_against_head(expected, &main, &oversized),
            Err(VerifiedRefRefusal::BoundExceeded(_))
        ));
        assert!(
            decode_verified_ref_envelope(&encode_verified_read_envelope(&oversized).unwrap())
                .is_err()
        );
    }
}

#[test]
fn authenticated_absence_neighbours_must_use_the_selected_native_object_domain() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let main = name(b"refs/heads/main");
        for query in [name(b"refs/heads/aaa"), name(b"refs/heads/zzz")] {
            let (_, envelope) = fixture(
                format,
                RootLayoutVersion::RefStateMerkleV2,
                &[(main.clone(), oid(format, 0x11))],
                Some(&main),
                &query,
                false,
            );
            let mut configuration = envelope.configuration().unwrap().clone();
            configuration.object_format = if format == GitHashAlgorithm::Sha1 {
                GitHashAlgorithm::Sha256
            } else {
                GitHashAlgorithm::Sha1
            };
            let id = body_id(&CryptoBodyIdentity, &configuration).unwrap();
            let mut head = envelope.head().clone();
            head.configuration_root = Digest::new(id.algorithm(), *id.digest());
            let expected = authority_head_identity(&head).unwrap();
            let pin = PinnedAuthorityHead::new(head.clone());
            let contradictory =
                VerifiedReadEnvelope::new(head, Some(configuration), envelope.answer().clone());
            assert_eq!(
                verify_envelope(&pin, &contradictory).unwrap(),
                VerifiedMembership::RefAbsence
            );
            assert!(matches!(
                verify_ref_against_head(expected, &query, &contradictory),
                Err(VerifiedRefRefusal::ObjectFormatMismatch)
            ));
        }
    }
}
