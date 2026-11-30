//! Canonical closure witnesses without node, storage, network or Git processes.
use fgit_authority::authority_head_identity;
use fgit_codec::{
    CryptoBodyIdentity, RepositoryIncarnationConfigurationBodyV2_2, body_id,
    harness::{commit_record, genesis_head},
};
use fgit_crypto::{
    object_closure_membership_proof, object_closure_merkle_root,
    object_closure_non_membership_proof, ref_state_merkle_root_v2,
};
use fgit_types::{
    Digest, GitHashAlgorithm, GitOid, RepositoryAuthorityHeadId, RepositoryCommitId, RepositoryId,
    RepositoryIncarnationId, RootLayoutVersion,
};
use fgit_verified_read::{
    ObjectClosureWitness, ObjectDisclosurePolicy, VerifiedReadAnswerV2, VerifiedReadConfiguration,
    VerifiedReadEnvelopeV2, authorize_object_absence, authorize_object_absence_witness,
    encode_verified_read_envelope_v2,
};

pub(super) struct Proof {
    pub head: RepositoryAuthorityHeadId,
    pub repository: RepositoryId,
    pub oid: GitOid,
    pub present: bool,
    pub bytes: Vec<u8>,
}

struct Allow;
impl ObjectDisclosurePolicy for Allow {
    fn permits_object_disclosure(&self, _: &GitOid) -> bool {
        true
    }
}

pub(super) fn proof(format: GitHashAlgorithm, present: bool) -> Proof {
    let oid = GitOid::from_hex(format, &"37".repeat(format.digest_len())).unwrap();
    let other = GitOid::from_hex(format, &"73".repeat(format.digest_len())).unwrap();
    let objects = if present {
        vec![oid, other]
    } else {
        vec![other]
    };
    let configuration = RepositoryIncarnationConfigurationBodyV2_2 {
        root_layout: RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2,
        object_format: format,
        repository_incarnation_id: RepositoryIncarnationId::from_bytes([0x61; 16]),
        policy_root: None,
        capability_revocation_root: None,
    };
    let configuration_id = body_id(&CryptoBodyIdentity, &configuration).unwrap();
    let mut head = genesis_head();
    head.configuration_root = Digest::new(configuration_id.algorithm(), *configuration_id.digest());
    head.ref_root = ref_state_merkle_root_v2(&[], None).unwrap();
    let mut record = commit_record();
    record.repository_id = head.repository_id;
    record.resulting_ref_root = head.ref_root;
    record.policy_epoch = head.policy_epoch;
    record.object_closure_root = object_closure_merkle_root(&objects).unwrap();
    head.latest_committed_rcr_id = Some(
        RepositoryCommitId::from_internal_object_id(body_id(&CryptoBodyIdentity, &record).unwrap())
            .unwrap(),
    );
    head.latest_repository_sequence = Some(record.repository_sequence);
    let witness = ObjectClosureWitness::SelectedCommitRecord(Box::new(record));
    let answer = if present {
        VerifiedReadAnswerV2::ObjectMembership {
            oid,
            witness,
            proof: Box::new(object_closure_membership_proof(&objects, &oid).unwrap()),
        }
    } else {
        let proof = object_closure_non_membership_proof(&objects, &oid).unwrap();
        authorize_object_absence_witness(&Allow, &proof).unwrap();
        VerifiedReadAnswerV2::AuthorizedObjectAbsence {
            absence: authorize_object_absence(&Allow, oid, |_| false).unwrap(),
            witness,
            proof: Box::new(proof),
        }
    };
    let expected = authority_head_identity(&head).unwrap();
    let repository = head.repository_id;
    let envelope = VerifiedReadEnvelopeV2::new_with_exact_configuration(
        head,
        Some(VerifiedReadConfiguration::RepositoryIncarnationV2_2(
            configuration,
        )),
        answer,
    );
    Proof {
        head: expected,
        repository,
        oid,
        present,
        bytes: encode_verified_read_envelope_v2(&envelope).unwrap(),
    }
}
