#![forbid(unsafe_code)]
//! Independent client pins, real canonical encodings and real Merkle witnesses.
//! These tests do not substitute a node, transport or authorization decision.

use std::cell::Cell;

use fgit_authority::authority_head_identity;
use fgit_codec::{
    CryptoBodyIdentity, RepositoryConfigurationBody, RepositoryIncarnationConfigurationBody,
    RepositoryIncarnationConfigurationBodyV2_1, RepositoryIncarnationConfigurationBodyV2_2,
    body_id,
    harness::{commit_record, genesis_head},
};
use fgit_crypto::{
    MerkleProof, object_closure_membership_proof, object_closure_merkle_root,
    object_closure_non_membership_proof, ref_state_merkle_root_v2,
};
use fgit_types::{
    Digest, DigestBytes, GitHashAlgorithm, GitOid, HeadGeneration, PolicyEpoch,
    RepositoryAuthorityHeadId, RepositoryCommitId, RepositoryIncarnationId, RootLayoutVersion,
};
use fgit_verified_read::object::{
    MAX_VERIFIED_OBJECT_FRAME_BYTES, VerifiedObjectRefusal, decode_verified_object_envelope,
    verify_object_against_head, verify_object_against_head_while,
};
use fgit_verified_read::{
    ObjectClosureWitness, ObjectDisclosurePolicy, VerifiedReadAnswerV2, VerifiedReadConfiguration,
    VerifiedReadEnvelopeV2, VerifiedReadRefusal, authorize_object_absence,
    authorize_object_absence_witness, encode_verified_read_envelope_v2,
};

struct Allow;
impl ObjectDisclosurePolicy for Allow {
    fn permits_object_disclosure(&self, _: &GitOid) -> bool {
        true
    }
}

fn oid(format: GitHashAlgorithm, byte: u8) -> GitOid {
    GitOid::from_hex(format, &format!("{byte:02x}").repeat(format.digest_len())).unwrap()
}

fn configuration(format: GitHashAlgorithm, schema: u8) -> (VerifiedReadConfiguration, Digest) {
    let layout = RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2;
    let incarnation = RepositoryIncarnationId::from_bytes([0x53; 16]);
    let value = match schema {
        0 => VerifiedReadConfiguration::RepositoryV1(RepositoryConfigurationBody {
            root_layout: layout,
            object_format: format,
            hidden_ref_rules: vec![],
        }),
        1 => VerifiedReadConfiguration::RepositoryIncarnationV2(
            RepositoryIncarnationConfigurationBody {
                root_layout: layout,
                object_format: format,
                repository_incarnation_id: incarnation,
            },
        ),
        2 => VerifiedReadConfiguration::RepositoryIncarnationV2_1(
            RepositoryIncarnationConfigurationBodyV2_1 {
                root_layout: layout,
                object_format: format,
                repository_incarnation_id: incarnation,
                policy_root: None,
            },
        ),
        3 => VerifiedReadConfiguration::RepositoryIncarnationV2_2(
            RepositoryIncarnationConfigurationBodyV2_2 {
                root_layout: layout,
                object_format: format,
                repository_incarnation_id: incarnation,
                policy_root: None,
                capability_revocation_root: None,
            },
        ),
        _ => unreachable!(),
    };
    let id = match &value {
        VerifiedReadConfiguration::RepositoryV1(body) => {
            body_id(&CryptoBodyIdentity, body).unwrap()
        }
        VerifiedReadConfiguration::RepositoryIncarnationV2(body) => {
            body_id(&CryptoBodyIdentity, body).unwrap()
        }
        VerifiedReadConfiguration::RepositoryIncarnationV2_1(body) => {
            body_id(&CryptoBodyIdentity, body).unwrap()
        }
        VerifiedReadConfiguration::RepositoryIncarnationV2_2(body) => {
            body_id(&CryptoBodyIdentity, body).unwrap()
        }
    };
    (value, Digest::new(id.algorithm(), *id.digest()))
}

fn fixture(
    format: GitHashAlgorithm,
    schema: u8,
    objects: &[GitOid],
    query: GitOid,
    committed: bool,
) -> (RepositoryAuthorityHeadId, VerifiedReadEnvelopeV2) {
    let (configuration, root) = configuration(format, schema);
    let mut head = genesis_head();
    head.configuration_root = root;
    head.ref_root = ref_state_merkle_root_v2(&[], None).unwrap();
    let witness = if committed {
        let mut record = commit_record();
        record.repository_id = head.repository_id;
        record.resulting_ref_root = head.ref_root;
        record.policy_epoch = head.policy_epoch;
        record.object_closure_root = object_closure_merkle_root(objects).unwrap();
        let id = RepositoryCommitId::from_internal_object_id(
            body_id(&CryptoBodyIdentity, &record).unwrap(),
        )
        .unwrap();
        head.latest_committed_rcr_id = Some(id);
        head.latest_repository_sequence = Some(record.repository_sequence);
        ObjectClosureWitness::SelectedCommitRecord(Box::new(record))
    } else {
        assert!(objects.is_empty());
        ObjectClosureWitness::GenesisEmpty
    };
    let answer = if objects.contains(&query) {
        VerifiedReadAnswerV2::ObjectMembership {
            oid: query,
            witness,
            proof: Box::new(object_closure_membership_proof(objects, &query).unwrap()),
        }
    } else {
        let proof = object_closure_non_membership_proof(objects, &query).unwrap();
        authorize_object_absence_witness(&Allow, &proof).unwrap();
        VerifiedReadAnswerV2::AuthorizedObjectAbsence {
            absence: authorize_object_absence(&Allow, query, |_| false).unwrap(),
            witness,
            proof: Box::new(proof),
        }
    };
    (
        authority_head_identity(&head).unwrap(),
        VerifiedReadEnvelopeV2::new_with_exact_configuration(head, Some(configuration), answer),
    )
}

fn replace_answer(
    envelope: &VerifiedReadEnvelopeV2,
    answer: VerifiedReadAnswerV2,
) -> VerifiedReadEnvelopeV2 {
    VerifiedReadEnvelopeV2::new_with_exact_configuration(
        envelope.head().clone(),
        envelope.exact_configuration().cloned(),
        answer,
    )
}

#[test]
fn both_object_domains_all_configuration_schemas_and_absence_intervals_verify() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let objects = [oid(format, 0x22), oid(format, 0x66), oid(format, 0xaa)];
        for schema in 0..4 {
            for byte in [0x11, 0x22, 0x44, 0x66, 0xaa, 0xff] {
                let query = oid(format, byte);
                let (pin, envelope) = fixture(format, schema, &objects, query, true);
                let bytes = encode_verified_read_envelope_v2(&envelope).unwrap();
                let decoded = decode_verified_object_envelope(&bytes).unwrap();
                let verified = verify_object_against_head(pin, query, &decoded).unwrap();
                assert_eq!(verified.source_head, pin);
                assert_eq!(verified.repository_id, envelope.head().repository_id);
                assert_eq!(verified.object_format, format);
                assert_eq!(verified.object_id, query);
                assert_eq!(verified.present, objects.contains(&query));
                assert_eq!(encode_verified_read_envelope_v2(&decoded).unwrap(), bytes);
            }
            for committed in [false, true] {
                let query = oid(format, 0x55);
                let (pin, envelope) = fixture(format, schema, &[], query, committed);
                assert!(
                    !verify_object_against_head(pin, query, &envelope)
                        .unwrap()
                        .present
                );
            }
        }
    }
}

#[test]
fn relay_cannot_choose_a_different_head_object_or_hash_domain() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for present in [false, true] {
            let query = oid(format, 0x22);
            let objects = if present {
                vec![query]
            } else {
                vec![oid(format, 0x66)]
            };
            let (pin, envelope) = fixture(format, 3, &objects, query, true);
            let wrong_pin = authority_head_identity(&genesis_head()).unwrap();
            assert!(matches!(
                verify_object_against_head(wrong_pin, query, &envelope),
                Err(VerifiedObjectRefusal::HeadMismatch)
            ));
            assert!(matches!(
                verify_object_against_head(pin, oid(format, 0x33), &envelope),
                Err(VerifiedObjectRefusal::ObjectMismatch)
            ));
            let other = if format == GitHashAlgorithm::Sha1 {
                GitHashAlgorithm::Sha256
            } else {
                GitHashAlgorithm::Sha1
            };
            assert!(matches!(
                verify_object_against_head(pin, oid(other, 0x22), &envelope),
                Err(VerifiedObjectRefusal::ObjectMismatch)
            ));
        }
    }
}

#[test]
fn cryptographic_witnesses_configuration_and_commit_record_are_not_response_metadata() {
    let format = GitHashAlgorithm::Sha256;
    let query = oid(format, 0x22);
    let (pin, envelope) = fixture(format, 3, &[query, oid(format, 0x66)], query, true);
    let VerifiedReadAnswerV2::ObjectMembership {
        oid,
        witness,
        proof,
    } = envelope.answer().clone()
    else {
        panic!()
    };
    let ObjectClosureWitness::SelectedCommitRecord(mut record) = witness.clone() else {
        panic!()
    };
    record.object_closure_root = object_closure_merkle_root(&[oid]).unwrap();
    let forged = replace_answer(
        &envelope,
        VerifiedReadAnswerV2::ObjectMembership {
            oid,
            witness: ObjectClosureWitness::SelectedCommitRecord(record),
            proof: proof.clone(),
        },
    );
    assert!(matches!(verify_object_against_head(pin, query, &forged),
        Err(VerifiedObjectRefusal::Proof(error)) if *error == VerifiedReadRefusal::ObjectWitnessHeadMismatch));
    let genesis = replace_answer(
        &envelope,
        VerifiedReadAnswerV2::ObjectMembership {
            oid,
            witness: ObjectClosureWitness::GenesisEmpty,
            proof: proof.clone(),
        },
    );
    assert!(verify_object_against_head(pin, query, &genesis).is_err());
    let mut siblings = proof.siblings().to_vec();
    siblings[0] = DigestBytes::try_new(&[0x72; 32]).unwrap();
    let altered = replace_answer(
        &envelope,
        VerifiedReadAnswerV2::ObjectMembership {
            oid,
            witness,
            proof: Box::new(MerkleProof::new(
                proof.index(),
                proof.leaf_count(),
                siblings,
            )),
        },
    );
    assert!(verify_object_against_head(pin, query, &altered).is_err());
    let missing = VerifiedReadEnvelopeV2::new_with_exact_configuration(
        envelope.head().clone(),
        None,
        envelope.answer().clone(),
    );
    assert!(verify_object_against_head(pin, query, &missing).is_err());
    let (other_configuration, _) = configuration(GitHashAlgorithm::Sha1, 3);
    let substituted = VerifiedReadEnvelopeV2::new_with_exact_configuration(
        envelope.head().clone(),
        Some(other_configuration),
        envelope.answer().clone(),
    );
    assert!(
        matches!(verify_object_against_head(pin, query, &substituted),
        Err(VerifiedObjectRefusal::Proof(error)) if *error == VerifiedReadRefusal::ConfigurationRootMismatch)
    );
}

#[test]
fn query_and_every_absence_neighbour_must_match_the_authenticated_object_format() {
    let wrong = oid(GitHashAlgorithm::Sha256, 0x22);
    let (pin, envelope) = fixture(GitHashAlgorithm::Sha1, 3, &[], wrong, false);
    assert!(matches!(
        verify_object_against_head(pin, wrong, &envelope),
        Err(VerifiedObjectRefusal::ObjectFormatMismatch)
    ));
    // The lower-level sorted Merkle verifier admits mixed typed domains. This
    // product verifier additionally enforces the selected repository's domain.
    let query = oid(GitHashAlgorithm::Sha1, 0x11);
    let (pin, envelope) = fixture(GitHashAlgorithm::Sha1, 3, &[wrong], query, true);
    assert!(matches!(
        verify_object_against_head(pin, query, &envelope),
        Err(VerifiedObjectRefusal::ObjectFormatMismatch)
    ));
}

#[test]
fn complete_canonical_frames_and_object_answers_are_required() {
    let query = oid(GitHashAlgorithm::Sha1, 0x22);
    let (_, envelope) = fixture(GitHashAlgorithm::Sha1, 3, &[query], query, true);
    let bytes = encode_verified_read_envelope_v2(&envelope).unwrap();
    for length in [0, 1, bytes.len() / 2, bytes.len() - 1] {
        assert!(decode_verified_object_envelope(&bytes[..length]).is_err());
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(decode_verified_object_envelope(&trailing).is_err());
    assert!(
        decode_verified_object_envelope(&vec![0; MAX_VERIFIED_OBJECT_FRAME_BYTES + 1]).is_err()
    );
    let ref_answer = replace_answer(
        &envelope,
        VerifiedReadAnswerV2::RefMembership {
            name: fgit_types::RefName::try_new(b"refs/heads/main").unwrap(),
            oid: query,
            proof: Box::new(MerkleProof::new(0, 1, vec![])),
        },
    );
    assert!(matches!(
        decode_verified_object_envelope(&encode_verified_read_envelope_v2(&ref_answer).unwrap()),
        Err(VerifiedObjectRefusal::ObjectAnswerRequired)
    ));
}

#[test]
fn in_memory_envelopes_obey_proof_depth_and_configuration_allocation_bounds() {
    let query = oid(GitHashAlgorithm::Sha256, 0x22);
    let (pin, envelope) = fixture(GitHashAlgorithm::Sha256, 0, &[query], query, true);
    let VerifiedReadAnswerV2::ObjectMembership { oid, witness, .. } = envelope.answer().clone()
    else {
        panic!()
    };
    let huge = replace_answer(
        &envelope,
        VerifiedReadAnswerV2::ObjectMembership {
            oid,
            witness,
            proof: Box::new(MerkleProof::new(
                0,
                1,
                vec![DigestBytes::try_new(&[0x11; 32]).unwrap(); 65],
            )),
        },
    );
    assert!(matches!(
        verify_object_against_head(pin, query, &huge),
        Err(VerifiedObjectRefusal::BoundExceeded("object proof depth"))
    ));
    for rules in [
        vec![vec![b'x']; 4097],
        vec![vec![b'x'; 4097]],
        vec![vec![b'x'; 4096]; 65],
    ] {
        let mut configuration = envelope.configuration().unwrap().clone();
        configuration.hidden_ref_rules = rules;
        let oversized = VerifiedReadEnvelopeV2::new(
            envelope.head().clone(),
            Some(configuration),
            envelope.answer().clone(),
        );
        assert!(matches!(
            verify_object_against_head(pin, query, &oversized),
            Err(VerifiedObjectRefusal::BoundExceeded(_))
        ));
    }
}

#[test]
fn policy_successor_and_retained_history_remain_bound_to_the_exact_independent_head() {
    let query = oid(GitHashAlgorithm::Sha256, 0x22);
    let (original_pin, envelope) = fixture(GitHashAlgorithm::Sha256, 3, &[query], query, true);
    let mut successor = envelope.head().clone();
    successor.generation = HeadGeneration::try_new(successor.generation.get() + 1).unwrap();
    successor.policy_epoch = PolicyEpoch::try_new(successor.policy_epoch.get() + 1).unwrap();
    let successor_pin = authority_head_identity(&successor).unwrap();
    let successor = VerifiedReadEnvelopeV2::new_with_exact_configuration(
        successor,
        envelope.exact_configuration().cloned(),
        envelope.answer().clone(),
    );
    assert!(
        verify_object_against_head(successor_pin, query, &successor)
            .unwrap()
            .present
    );
    assert!(matches!(
        verify_object_against_head(original_pin, query, &successor),
        Err(VerifiedObjectRefusal::HeadMismatch)
    ));
    assert!(
        verify_object_against_head(original_pin, query, &envelope)
            .unwrap()
            .present
    );
}

#[test]
fn cancellation_at_every_checkpoint_refuses_without_a_verified_result() {
    let format = GitHashAlgorithm::Sha256;
    for present in [false, true] {
        let query = oid(format, 0x22);
        let objects = if present {
            vec![query]
        } else {
            vec![oid(format, 0x66)]
        };
        let (_, original) = fixture(format, 0, &objects, query, true);
        let mut configuration = original.configuration().unwrap().clone();
        configuration.hidden_ref_rules = vec![
            b"refs/heads/private".to_vec(),
            b"refs/tags/private".to_vec(),
        ];
        let configuration_id = body_id(&CryptoBodyIdentity, &configuration).unwrap();
        let mut head = original.head().clone();
        head.configuration_root =
            Digest::new(configuration_id.algorithm(), *configuration_id.digest());
        let pin = authority_head_identity(&head).unwrap();
        let envelope =
            VerifiedReadEnvelopeV2::new(head, Some(configuration), original.answer().clone());
        let total = Cell::new(0);
        verify_object_against_head_while(pin, query, &envelope, &|| {
            total.set(total.get() + 1);
            true
        })
        .unwrap();
        for allowed in 0..total.get() {
            let polls = Cell::new(0);
            assert!(matches!(
                verify_object_against_head_while(pin, query, &envelope, &|| {
                    let previous = polls.get();
                    polls.set(previous + 1);
                    previous < allowed
                }),
                Err(VerifiedObjectRefusal::Cancelled)
            ));
        }
    }
}

#[test]
fn older_root_layouts_cannot_supply_standalone_authority_bound_object_proofs() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let query = oid(format, 0x22);
        let (_, original) = fixture(format, 0, &[query], query, true);
        for layout in [
            RootLayoutVersion::LegacyWholeBody,
            RootLayoutVersion::RefStateMerkleV1,
            RootLayoutVersion::RefStateAndObjectClosureMerkleV1,
            RootLayoutVersion::RefStateMerkleV2,
            RootLayoutVersion::RefStateAndObjectClosureMerkleV2,
        ] {
            let mut configuration = original.configuration().unwrap().clone();
            configuration.root_layout = layout;
            let id = body_id(&CryptoBodyIdentity, &configuration).unwrap();
            let mut head = original.head().clone();
            head.configuration_root = Digest::new(id.algorithm(), *id.digest());
            let pin = authority_head_identity(&head).unwrap();
            let envelope =
                VerifiedReadEnvelopeV2::new(head, Some(configuration), original.answer().clone());
            assert!(verify_object_against_head(pin, query, &envelope).is_err());
        }
    }
}

#[test]
fn a_valid_ref_proof_cannot_satisfy_an_independently_pinned_object_query() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let query = oid(format, 0x22);
        let (_, original) = fixture(format, 3, &[], query, false);
        let name = fgit_types::RefName::try_new(b"refs/heads/main").unwrap();
        let entries = [(name.clone(), query)];
        let mut head = original.head().clone();
        head.ref_root = ref_state_merkle_root_v2(&entries, Some(&name)).unwrap();
        let pin = authority_head_identity(&head).unwrap();
        let (tip, proof) =
            fgit_crypto::ref_state_membership_proof_v2(&entries, Some(&name), &name).unwrap();
        let envelope = VerifiedReadEnvelopeV2::new_with_exact_configuration(
            head,
            original.exact_configuration().cloned(),
            VerifiedReadAnswerV2::RefMembership {
                name,
                oid: tip,
                proof: Box::new(proof),
            },
        );
        assert_eq!(
            fgit_verified_read::verify_envelope_v2(
                &fgit_verified_read::PinnedAuthorityHead::new(envelope.head().clone()),
                &envelope,
            )
            .unwrap(),
            fgit_verified_read::VerifiedMembership::Ref,
        );
        assert!(matches!(
            verify_object_against_head(pin, query, &envelope),
            Err(VerifiedObjectRefusal::ObjectAnswerRequired),
        ));
    }
}
