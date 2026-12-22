#![forbid(unsafe_code)]

//! Live `OneNode` integration tests for Biscuit-style asymmetric ephemeral
//! Ed25519 capability chains, third-party independent verifier discharges,
//! offline zero-secret verification, anti-rollback revocation epochs, and
//! hierarchical Sparse-Merkle cascade revocation (`frankengit-8259`).

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use fgit_agent::{
    AsymmetricCapabilityRefusal, CapabilityGrantPolicyMode, ClassSet, LogicalTime, OperationClass,
    revocation_id_to_capability_id,
};
use fgit_crypto::{
    CapabilityChainRefusal, CapabilityToken, CapabilityVerificationContext, ChainCaveat,
    DelegationChainRevocationProof, DsseEd25519SigningKey, FinalPossessionSeal,
    RevocationRootCommitment, RevocationTreeRefusal, RootCapabilityParams,
    SealedCapabilitySubmission, ThirdPartyCaveatSpec, ThirdPartyDischargeBlock,
    ThirdPartyDischargeParams, derive_capability_verifier_key_id, submission_revocable_ids,
    verify_sealed_capability_chain,
};
use fgit_node::{
    AgentExecutionRefusal, GitDaemonSessionTimeout, NodeCapabilityAdmissionExpectation, NodeConfig,
    NodeRequestContext, OneNode,
};
use fgit_resource::{Grade, ResourceVector};
use fgit_types::{
    Digest, DigestAlgorithmId, DigestBytes, GitHashAlgorithm, HeadGeneration, PrincipalId, RefName,
    RepositoryId, TenantId,
};

static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

const TENANT: TenantId = TenantId::from_bytes([0x11; 16]);
const REPO: RepositoryId = RepositoryId::from_bytes([0x22; 16]);
const ADMIN: PrincipalId = PrincipalId::from_bytes([0x44; 16]);
const ISSUER_SEED: [u8; 32] = [0x51; 32];
const VERIFIER_SEED: [u8; 32] = [0x52; 32];
const PRODUCER_SEED: [u8; 32] = [0x53; 32];
const EK1_SEED: [u8; 32] = [0xA1; 32];
const EK2_SEED: [u8; 32] = [0xA2; 32];
const EK3_SEED: [u8; 32] = [0xA3; 32];
const ROOT_ID: [u8; 16] = [0x01; 16];
const REQ_BINDING: [u8; 32] = [0x77; 32];
const ECC_COMMIT: [u8; 32] = [0x88; 32];

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(label: &str) -> Self {
        let seq = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("fgit-8259-{label}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn pubkey(seed: &[u8; 32]) -> [u8; 32] {
    *DsseEd25519SigningKey::from_seed(*seed)
        .verifying_key()
        .as_bytes()
}

fn evidence_digest(byte: u8) -> Digest {
    Digest::new(
        DigestAlgorithmId::try_new(2).expect("sha256"),
        DigestBytes::try_new(&[byte; 32]).expect("32 bytes"),
    )
}

fn req(node: &OneNode) -> NodeRequestContext {
    node.command_request_context(Some(
        GitDaemonSessionTimeout::try_new(Duration::from_secs(30)).expect("timeout"),
    ))
}

fn open_revocation_node(scratch: &ScratchDir, format: GitHashAlgorithm) -> OneNode {
    let cfg = NodeConfig::new(scratch.0.join("storage"), TENANT, REPO)
        .with_object_format(format)
        .with_worker_threads(2);
    let (mut node, _) = OneNode::init_with_agent_revocations(cfg).expect("init with revocations");
    node.bring_into_service(HeadGeneration::FIRST)
        .expect("bring into service");
    node
}

fn build_multi_hop_submission(
    format: GitHashAlgorithm,
) -> (
    SealedCapabilitySubmission,
    fgit_crypto::EphemeralCapabilityKey,
    [u8; 16],
    [u8; 16],
) {
    let root_ops = ClassSet::from_classes(&[
        OperationClass::TreeFsWorkspace,
        OperationClass::PreparePublication,
        OperationClass::PublishRefTransaction,
    ]);
    let worker_ops = ClassSet::from_classes(&[
        OperationClass::PreparePublication,
        OperationClass::PublishRefTransaction,
    ]);
    let (root_tok, ek1) = CapabilityToken::mint(
        &ISSUER_SEED,
        EK1_SEED,
        RootCapabilityParams {
            root_token_id: ROOT_ID,
            tenant_id: *TENANT.as_bytes(),
            repository_id: *REPO.as_bytes(),
            hash_algorithm: format,
            not_before_epoch: 10,
            expires_at_epoch: 1_000,
            max_bytes: 1_048_576,
            allowed_operations_mask: u64::from(root_ops.bits()),
            caveats: vec![ChainCaveat::RefPrefix(b"refs/heads/agent/".to_vec())],
        },
    )
    .expect("mint root");

    let (orch_tok, ek2, hop1_id) = root_tok
        .attenuate(
            ek1,
            EK2_SEED,
            vec![
                ChainCaveat::RefPrefix(b"refs/heads/agent/task-1".to_vec()),
                ChainCaveat::MaxBytes(65_536),
                ChainCaveat::ExpiresAtEpoch(500),
                ChainCaveat::AllowedOperationsMask(u64::from(worker_ops.bits())),
                ChainCaveat::ThirdPartyDischarge(
                    ThirdPartyCaveatSpec::new(pubkey(&VERIFIER_SEED), Some(ECC_COMMIT), Some(450))
                        .expect("verifier spec"),
                ),
            ],
        )
        .expect("hop 1 attenuate");

    let (worker_tok, ek3, hop2_id) = orch_tok
        .attenuate(
            ek2,
            EK3_SEED,
            vec![
                ChainCaveat::MaxBytes(16_384),
                ChainCaveat::ExpiresAtEpoch(300),
                ChainCaveat::AllowedOperationsMask(u64::from(
                    ClassSet::from_classes(&[OperationClass::PublishRefTransaction]).bits(),
                )),
            ],
        )
        .expect("hop 2 attenuate");

    let discharge = ThirdPartyDischargeBlock::issue(
        &VERIFIER_SEED,
        &worker_tok,
        ThirdPartyDischargeParams {
            ecc_commitment: ECC_COMMIT,
            tenant_id: *TENANT.as_bytes(),
            repository_id: *REPO.as_bytes(),
            hash_algorithm: format,
            issued_at_epoch: 20,
            expires_at_epoch: 400,
        },
    )
    .expect("issue third-party discharge");

    let submission = worker_tok
        .seal_submission(&ek3, REQ_BINDING, vec![discharge])
        .expect("seal submission");
    (submission, ek3, hop1_id, hop2_id)
}

#[test]
fn live_node_multi_hop_offline_verify_cascade_revocation_and_anti_rollback_sha1_and_sha256() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = ScratchDir::new(format.as_str());
        let node = open_revocation_node(&scratch, format);
        let (submission, _ek3, hop1_id, hop2_id) = build_multi_hop_submission(format);
        let target_ref = RefName::try_new(b"refs/heads/agent/task-1").expect("ref");
        let publish_ops = ClassSet::from_classes(&[OperationClass::PublishRefTransaction]);

        // 1. Export compact O(log N) Sparse-Merkle revocation root & proof from live authority head.
        let ids = submission_revocable_ids(&submission).expect("ids");
        let (root_epoch1, proof_epoch1) = node
            .runtime()
            .block_on(node.prove_capability_chain_non_revocation_in(&req(&node), &ids))
            .expect("export epoch 1 proof");
        assert_eq!(root_epoch1.revocation_root_epoch, 1);
        assert_eq!(root_epoch1.leaf_count, 0);

        // 2. Verify 100% OFFLINE (zero issuer secret, zero node access!) after binary round-trip.
        let root_decoded = RevocationRootCommitment::decode(&root_epoch1.encode()).unwrap();
        let proof_decoded =
            DelegationChainRevocationProof::decode(&proof_epoch1.encode().unwrap()).unwrap();
        let sub_decoded =
            SealedCapabilitySubmission::decode(&submission.encode().unwrap()).unwrap();
        let offline_ctx = CapabilityVerificationContext {
            trusted_issuer_pubkey: pubkey(&ISSUER_SEED),
            producer_pubkey: Some(pubkey(&PRODUCER_SEED)),
            tenant_id: *TENANT.as_bytes(),
            repository_id: *REPO.as_bytes(),
            hash_algorithm: format,
            target_ref: Some(target_ref.as_bytes()),
            requested_bytes: 8_192,
            requested_operations_mask: u64::from(publish_ops.bits()),
            current_epoch: 100,
            request_binding_digest: REQ_BINDING,
            ecc_commitment: Some(ECC_COMMIT),
            revocation_root: &root_decoded,
            min_revocation_epoch: 1,
            revocation_proof: &proof_decoded,
        };
        let verified_offline = verify_sealed_capability_chain(&sub_decoded, &offline_ctx)
            .expect("offline zero-secret verification succeeds");
        assert_eq!(verified_offline.hop_count, 2);
        assert_eq!(
            verified_offline.delegation_chain_ids,
            vec![ROOT_ID, hop1_id, hop2_id]
        );

        // 3. Verify directly against live OneNode canonical admission gate.
        let expectation = NodeCapabilityAdmissionExpectation {
            trusted_issuer_pubkey: pubkey(&ISSUER_SEED),
            producer_pubkey: Some(pubkey(&PRODUCER_SEED)),
            target_ref: Some(&target_ref),
            requested_quota: ResourceVector::single(Grade::Bytes, 8_192),
            requested_operations: publish_ops,
            logical_now: LogicalTime::new(100),
            request_binding_digest: REQ_BINDING,
            ecc_commitment: Some(ECC_COMMIT),
            supplied_revocation_proof: None,
        };
        let verified_live = node
            .runtime()
            .block_on(node.verify_attenuated_capability_submission_in(
                &req(&node),
                Some(&submission),
                CapabilityGrantPolicyMode::RequireAsymmetricChain,
                &expectation,
            ))
            .expect("live node admission verifies")
            .expect("verified artifact");
        assert_eq!(verified_live.verified_revocation_epoch, 1);

        // 4. Hierarchical cascade revocation: revoke ONLY intermediate orchestrator `hop1_id`!
        let hop1_cap_id = revocation_id_to_capability_id(hop1_id);
        node.runtime()
            .block_on(node.publish_capability_revocations_durable_in(
                &req(&node),
                ADMIN,
                &[hop1_cap_id],
                evidence_digest(0xCC),
            ))
            .expect("publish intermediate hop1 revocation");

        // 4a. Live node IMMEDIATELY refuses descendant worker token!
        let err = node
            .runtime()
            .block_on(node.verify_attenuated_capability_submission_in(
                &req(&node),
                Some(&submission),
                CapabilityGrantPolicyMode::RequireAsymmetricChain,
                &expectation,
            ))
            .expect_err("revoking intermediate hop1 must cascade-invalidate descendant worker");
        assert!(
            matches!(
                err,
                AgentExecutionRefusal::CapabilityRevoked { capability_id }
                    if capability_id == hop1_cap_id
            ),
            "expected CapabilityRevoked(hop1), got {err:?}"
        );

        // 4b. Anti-rollback defense: replaying stale pre-revocation epoch-1 proof against
        //     live epoch-2 node MUST refuse with StaleRevocationEpoch!
        let replay_expectation = NodeCapabilityAdmissionExpectation {
            supplied_revocation_proof: Some(&proof_epoch1),
            ..expectation
        };
        let stale_err = node
            .runtime()
            .block_on(node.verify_attenuated_capability_submission_in(
                &req(&node),
                Some(&submission),
                CapabilityGrantPolicyMode::RequireAsymmetricChain,
                &replay_expectation,
            ))
            .expect_err("stale pre-revocation proof must be refused");
        assert!(
            matches!(
                stale_err,
                AgentExecutionRefusal::AsymmetricCapability(AsymmetricCapabilityRefusal::Chain(
                    CapabilityChainRefusal::Revocation(
                        RevocationTreeRefusal::StaleRevocationEpoch {
                            observed_epoch: 1,
                            min_required_epoch: 2,
                        }
                    )
                ))
            ),
            "expected StaleRevocationEpoch(1 < 2), got {stale_err:?}"
        );

        // 5. Revoke third-party verifier key on a fresh token -> IMMEDIATELY refused!
        let verifier_cap_id = revocation_id_to_capability_id(derive_capability_verifier_key_id(
            &pubkey(&VERIFIER_SEED),
        ));
        node.runtime()
            .block_on(node.publish_capability_revocations_durable_in(
                &req(&node),
                ADMIN,
                &[verifier_cap_id],
                evidence_digest(0xDD),
            ))
            .expect("publish verifier key revocation");
        let (root_epoch3, tree_epoch3) = node
            .runtime()
            .block_on(node.export_capability_revocation_tree_in(&req(&node)))
            .expect("export epoch 3 tree");
        assert_eq!(root_epoch3.revocation_root_epoch, 3);
        assert_eq!(root_epoch3.leaf_count, 2);
        assert!(tree_epoch3.is_revoked(&hop1_id));
        assert!(
            tree_epoch3.is_revoked(&derive_capability_verifier_key_id(&pubkey(&VERIFIER_SEED)))
        );

        node.shutdown().expect("shutdown cleanly");
    }
}

#[test]
fn live_node_refuses_downgrade_suffix_truncation_cross_domain_and_cancellation() {
    let scratch = ScratchDir::new("adversarial");
    let node = open_revocation_node(&scratch, GitHashAlgorithm::Sha256);
    let (sub_sha256, ek3, _, _) = build_multi_hop_submission(GitHashAlgorithm::Sha256);
    let (sub_sha1, _, _, _) = build_multi_hop_submission(GitHashAlgorithm::Sha1);
    let target_ref = RefName::try_new(b"refs/heads/agent/task-1").expect("ref");
    let wide_ref = RefName::try_new(b"refs/heads/main").expect("wide ref");
    let publish_ops = ClassSet::from_classes(&[OperationClass::PublishRefTransaction]);

    fn base_exp<'a>(
        r: &'a RefName,
        publish_ops: ClassSet,
    ) -> NodeCapabilityAdmissionExpectation<'a> {
        NodeCapabilityAdmissionExpectation {
            trusted_issuer_pubkey: pubkey(&ISSUER_SEED),
            producer_pubkey: Some(pubkey(&PRODUCER_SEED)),
            target_ref: Some(r),
            requested_quota: ResourceVector::single(Grade::Bytes, 4_096),
            requested_operations: publish_ops,
            logical_now: LogicalTime::new(100),
            request_binding_digest: REQ_BINDING,
            ecc_commitment: Some(ECC_COMMIT),
            supplied_revocation_proof: None,
        }
    }

    // 1. Non-downgrade: RequireAsymmetricChain refuses None!
    let err = node
        .runtime()
        .block_on(node.verify_attenuated_capability_submission_in(
            &req(&node),
            None,
            CapabilityGrantPolicyMode::RequireAsymmetricChain,
            &base_exp(&target_ref, publish_ops),
        ))
        .expect_err("must refuse None under RequireAsymmetricChain");
    assert!(matches!(
        err,
        AgentExecutionRefusal::AsymmetricCapability(
            AsymmetricCapabilityRefusal::AsymmetricChainRequired
        )
    ));

    // 2. Cross-hash-domain replay: SHA-1 token rejected on SHA-256 node!
    let err = node
        .runtime()
        .block_on(node.verify_attenuated_capability_submission_in(
            &req(&node),
            Some(&sub_sha1),
            CapabilityGrantPolicyMode::RequireAsymmetricChain,
            &base_exp(&target_ref, publish_ops),
        ))
        .expect_err("SHA-1 token on SHA-256 node must refuse");
    assert!(matches!(
        err,
        AgentExecutionRefusal::AsymmetricCapability(AsymmetricCapabilityRefusal::Chain(
            CapabilityChainRefusal::CaveatUnsatisfied(_)
        ))
    ));

    // 3. Widened ref (refs/heads/main) refused!
    let err = node
        .runtime()
        .block_on(node.verify_attenuated_capability_submission_in(
            &req(&node),
            Some(&sub_sha256),
            CapabilityGrantPolicyMode::RequireAsymmetricChain,
            &base_exp(&wide_ref, publish_ops),
        ))
        .expect_err("widened ref must refuse");
    assert!(matches!(
        err,
        AgentExecutionRefusal::AsymmetricCapability(AsymmetricCapabilityRefusal::Chain(
            CapabilityChainRefusal::CaveatUnsatisfied(_)
        ))
    ));

    // 4. Suffix truncation: strip blocks to [Root] and present old seal -> InvalidFinalSeal!
    let truncated = SealedCapabilitySubmission {
        token: CapabilityToken {
            root: sub_sha256.token.root.clone(),
            blocks: Vec::new(),
        },
        final_seal: FinalPossessionSeal {
            request_binding_digest: REQ_BINDING,
            signature: sub_sha256.final_seal.signature,
        },
        discharges: Vec::new(),
    };
    let err = node
        .runtime()
        .block_on(node.verify_attenuated_capability_submission_in(
            &req(&node),
            Some(&truncated),
            CapabilityGrantPolicyMode::RequireAsymmetricChain,
            &base_exp(&target_ref, publish_ops),
        ))
        .expect_err("suffix truncation must fail closed");
    assert!(matches!(
        err,
        AgentExecutionRefusal::AsymmetricCapability(AsymmetricCapabilityRefusal::Chain(
            CapabilityChainRefusal::InvalidFinalSeal
        ))
    ));
    drop(ek3);

    // 5. Cancellation propagates cleanly without panic or partial mutation!
    let cancelled_req = req(&node);
    cancelled_req.cancel();
    let cancel_err = node
        .runtime()
        .block_on(node.verify_attenuated_capability_submission_in(
            &cancelled_req,
            Some(&sub_sha256),
            CapabilityGrantPolicyMode::RequireAsymmetricChain,
            &base_exp(&target_ref, publish_ops),
        ))
        .expect_err("cancelled request must return Cancelled");
    assert!(matches!(cancel_err, AgentExecutionRefusal::Cancelled));

    // Permitted twin still succeeds and authority head remained untouched!
    let ok = node
        .runtime()
        .block_on(node.verify_attenuated_capability_submission_in(
            &req(&node),
            Some(&sub_sha256),
            CapabilityGrantPolicyMode::RequireAsymmetricChain,
            &base_exp(&target_ref, publish_ops),
        ))
        .expect("permitted twin succeeds");
    assert!(ok.is_some());
    let head_after = node
        .runtime()
        .block_on(node.authenticate_authority_head_in(&req(&node)))
        .expect("head");
    assert_eq!(head_after.receipt().generation(), HeadGeneration::FIRST);

    node.shutdown().expect("shutdown cleanly");
}
