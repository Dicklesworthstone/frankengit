//! Independent canonical ref proofs, with no node, store, network or Git process.
use fgit_authority::authority_head_identity;
use fgit_codec::{
    CryptoBodyIdentity, RepositoryIncarnationConfigurationBodyV2_2, body_id, harness::genesis_head,
};
use fgit_crypto::{
    ref_state_membership_proof_v2, ref_state_merkle_root_v2, ref_state_non_membership_proof_v2,
};
use fgit_types::{
    Digest, GitHashAlgorithm, GitOid, RefName, RepositoryAuthorityHeadId, RepositoryId,
    RepositoryIncarnationId, RootLayoutVersion,
};
use fgit_verified_read::{
    RefDisclosurePolicy, VerifiedReadAnswer, VerifiedReadConfiguration, VerifiedReadEnvelope,
    authorize_ref_absence, authorize_ref_absence_witness, encode_verified_read_envelope,
};

pub(super) struct Proof {
    pub head: RepositoryAuthorityHeadId,
    pub repository: RepositoryId,
    pub reference: RefName,
    pub oid: Option<GitOid>,
    pub bytes: Vec<u8>,
}

struct Allow;
impl RefDisclosurePolicy for Allow {
    fn permits_ref_disclosure(&self, _: &RefName) -> bool {
        true
    }
}

pub(super) fn proof(format: GitHashAlgorithm, raw: &[u8], present: bool) -> Proof {
    let reference = RefName::try_new(raw).unwrap();
    let existing = if present {
        reference.clone()
    } else {
        RefName::try_new(b"refs/heads/main").unwrap()
    };
    if !present {
        assert_ne!(existing, reference);
    }
    let oid = GitOid::from_hex(format, &"37".repeat(format.digest_len())).unwrap();
    let entries = [(existing.clone(), oid)];
    let configuration = RepositoryIncarnationConfigurationBodyV2_2 {
        root_layout: RootLayoutVersion::RefStateMerkleV2,
        object_format: format,
        repository_incarnation_id: RepositoryIncarnationId::from_bytes([0x61; 16]),
        policy_root: None,
        capability_revocation_root: None,
    };
    let configuration_id = body_id(&CryptoBodyIdentity, &configuration).unwrap();
    let mut head = genesis_head();
    head.configuration_root = Digest::new(configuration_id.algorithm(), *configuration_id.digest());
    head.ref_root = ref_state_merkle_root_v2(&entries, Some(&existing)).unwrap();
    let answer = if present {
        let (_, proof) =
            ref_state_membership_proof_v2(&entries, Some(&existing), &reference).unwrap();
        VerifiedReadAnswer::RefMembership {
            name: reference.clone(),
            oid,
            proof: Box::new(proof),
        }
    } else {
        let proof =
            ref_state_non_membership_proof_v2(&entries, Some(&existing), &reference).unwrap();
        let absence = authorize_ref_absence(&Allow, reference.clone(), |_| false).unwrap();
        authorize_ref_absence_witness(&Allow, &proof).unwrap();
        VerifiedReadAnswer::AuthorizedRefAbsence {
            absence,
            proof: Box::new(proof),
        }
    };
    let expected = authority_head_identity(&head).unwrap();
    let repository = head.repository_id;
    let envelope = VerifiedReadEnvelope::new_with_exact_configuration(
        head,
        Some(VerifiedReadConfiguration::RepositoryIncarnationV2_2(
            configuration,
        )),
        answer,
    );
    Proof {
        head: expected,
        repository,
        reference,
        oid: present.then_some(oid),
        bytes: encode_verified_read_envelope(&envelope).unwrap(),
    }
}
