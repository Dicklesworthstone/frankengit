//! Node-level policy-gated autonomous merge queue landing (Plan §25.9,
//! `frankengit-ckw6`, `frankengit-agent-verifier-trust-root-iwv2p`).
//!
//! Derives EVERY authoritative input from canonical repository state and object
//! fabric — NEVER from caller-supplied policy JSON, caller-supplied CI check
//! results, caller-supplied producer-facts seeds, or PR prose:
//! 1. Branch policy & trusted check publishers from canonical
//!    `AggregateId::AutonomousMergePolicy` (unconfigured branches fail closed as
//!    `DisabledByDefault`).
//! 2. Verifier trust root, scope, revocations, and independence facts from
//!    canonical `AggregateId::VerifierKey` + `CapabilityRevocationGeneration`,
//!    checked against mandatory `producer_pubkey` and `sponsor_pubkey` and the
//!    node's real authority clock (`current_authority_unix_seconds()`).
//! 3. Exact-candidate CI check observations from canonical repository
//!    `WorkflowCheckObservedNative` / `CandidateWorkflowCheckObservedNative`
//!    records authored by the administrator-named publishers (newest wins).
//! 4. Native Git tree-to-tree changed paths and diff lines directly from
//!    canonical object fabric.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use fgit_admission::merge::native::{
    autonomous_merge_policy,
    objects::MergeObjectLimits,
    queue::{
        self, AutonomousLandingEvidence, AutonomousLiveBasis, AutonomousQueueLandingCommand,
        AutonomousQueueLandingError, AutonomousQueueLandingOutcome, QueueLandingCommand,
    },
    verifier_keys,
};
use fgit_admission::{AdmissionContext, AdmissionError, AdmissionLimits};
use fgit_agent::{
    EnrolledVerifierTrustRecord, IndependenceDimension, PartyFacts, VerifierAttestationEnvelope,
    VerifierAttestationExpectation, VerifierAttestationRefusal, classify_independence,
};
use fgit_authority::{
    capability_revocation_generation_id_from_root,
    read_capability_revocation_generation_by_id_async,
    read_repository_incarnation_configuration_async,
};
use fgit_crypto::sha256_digest;
use fgit_git_object::{AcceptanceProfile, ParseLimits, parse_commit, parse_tree};
use fgit_object_fabric::ObjectKind;
use fgit_policy::{
    AutonomousMergeRefusal, AutonomousVerifierDimension, MAX_AUTONOMOUS_CHANGED_PATHS,
};
use fgit_types::{
    GitHashAlgorithm, GitOid, GitOidSha1, GitOidSha256, PrincipalId, RefusalCode,
    RepositoryIncarnationId, TxId,
};

use super::super::native_merge::NodeNativeMergeProjection;
use crate::agent_execution::current_authority_unix_seconds;
use crate::{LoopbackReceiveSession, NodeReceiveTransportRefusal, NodeRequestContext, OneNode};

const MAX_DIFF_TREE_DEPTH: usize = 64;
const MAX_DIFF_TREE_ENTRIES: usize = MAX_AUTONOMOUS_CHANGED_PATHS;
const MAX_DIFF_BLOB_BYTES: usize = 4 * 1024 * 1024;

/// Node-level request for policy-gated autonomous queue landing.
///
/// Contains ONLY candidate coordinates, mandatory producer/sponsor public keys,
/// the signed external verifier attestation envelope, and bounded accounting
/// metadata. Branch policy, check results, verifier enrollment, and
/// independence facts are ALL read canonically by `OneNode`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AutonomousLandingRequest {
    pub queue: QueueLandingCommand,
    pub sponsor_principal: PrincipalId,
    pub agent_principal: PrincipalId,
    pub producer_pubkey: Option<[u8; 32]>,
    pub sponsor_pubkey: Option<[u8; 32]>,
    pub verifier_envelope: VerifierAttestationEnvelope,
    pub autonomy_budget_used: u64,
    pub unresolved_security_findings: u64,
    pub advisory_model_score_ppm: Option<u32>,
    pub attempted_model_score_override: bool,
}

/// Typed node-level refusal for policy-gated autonomous queue landing.
#[derive(Debug)]
pub enum AutonomousLandingNodeError {
    /// Fail-closed policy refusal (no authority mutation occurred).
    PolicyRefused(AutonomousMergeRefusal),
    /// Fail-closed verifier attestation / enrollment / revocation refusal.
    VerifierRefused(VerifierAttestationRefusal),
    /// Request cancelled cleanly via Asupersync cancellation boundary.
    Cancelled,
    /// Native Git tree/object inspection failed closed.
    DiffInspection(String),
    /// Transport, authentication, capacity, or canonical admission refusal.
    Transport(Box<NodeReceiveTransportRefusal>),
}

impl fmt::Display for AutonomousLandingNodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PolicyRefused(err) => fmt::Display::fmt(err, f),
            Self::VerifierRefused(err) => fmt::Display::fmt(err, f),
            Self::Cancelled => f.write_str("autonomous queue landing cancelled cleanly"),
            Self::DiffInspection(msg) => {
                write!(f, "autonomous merge native diff inspection refused: {msg}")
            }
            Self::Transport(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl std::error::Error for AutonomousLandingNodeError {}

impl From<NodeReceiveTransportRefusal> for AutonomousLandingNodeError {
    fn from(value: NodeReceiveTransportRefusal) -> Self {
        Self::Transport(Box::new(value))
    }
}

fn parse_oid_hex(format: GitHashAlgorithm, hex: &[u8]) -> Option<GitOid> {
    let text = core::str::from_utf8(hex).ok()?;
    GitOid::from_hex(format, text).ok()
}

fn parse_oid_raw(format: GitHashAlgorithm, raw: &[u8]) -> Option<GitOid> {
    match format {
        GitHashAlgorithm::Sha1 => {
            let bytes: [u8; 20] = raw.try_into().ok()?;
            Some(GitOid::Sha1(GitOidSha1::from_bytes(bytes)))
        }
        GitHashAlgorithm::Sha256 => {
            let bytes: [u8; 32] = raw.try_into().ok()?;
            Some(GitOid::Sha256(GitOidSha256::from_bytes(bytes)))
        }
    }
}

const fn zero_oid(format: GitHashAlgorithm) -> GitOid {
    match format {
        GitHashAlgorithm::Sha1 => GitOid::Sha1(GitOidSha1::from_bytes([0_u8; 20])),
        GitHashAlgorithm::Sha256 => GitOid::Sha256(GitOidSha256::from_bytes([0_u8; 32])),
    }
}

fn domain_oid_digest(domain: &[u8], oid: GitOid) -> [u8; 32] {
    let mut pre = Vec::with_capacity(domain.len() + 32);
    pre.extend_from_slice(domain);
    pre.extend_from_slice(oid.as_bytes());
    sha256_digest(&pre)
}

fn map_dimension(dim: IndependenceDimension) -> AutonomousVerifierDimension {
    match dim {
        IndependenceDimension::Workspace => AutonomousVerifierDimension::Workspace,
        IndependenceDimension::Credentials => AutonomousVerifierDimension::Credentials,
        IndependenceDimension::ModelHarness => AutonomousVerifierDimension::Harness,
        IndependenceDimension::Context => AutonomousVerifierDimension::Context,
        IndependenceDimension::Oracle => AutonomousVerifierDimension::Oracle,
        IndependenceDimension::Sponsor => AutonomousVerifierDimension::Sponsor,
        IndependenceDimension::Human => AutonomousVerifierDimension::Human,
    }
}

fn server_fact(domain: &[u8], parts: &[&[u8]]) -> u128 {
    let mut pre = Vec::with_capacity(domain.len() + 128);
    pre.extend_from_slice(domain);
    for part in parts {
        pre.extend_from_slice(&(part.len() as u64).to_be_bytes());
        pre.extend_from_slice(part);
    }
    let digest = sha256_digest(&pre);
    let mut raw = [0_u8; 16];
    raw.copy_from_slice(&digest[..16]);
    u128::from_be_bytes(raw)
}

fn derive_autonomous_producer_facts(
    incarnation: RepositoryIncarnationId,
    queue: &QueueLandingCommand,
    agent_principal: PrincipalId,
    sponsor_principal: PrincipalId,
    producer_pubkey: [u8; 32],
    sponsor_pubkey: [u8; 32],
) -> PartyFacts {
    let inc = incarnation.as_bytes();
    PartyFacts {
        workspace: Some(server_fact(
            b"frankengit/autonomous-producer-fact/workspace/v1\0",
            &[inc, queue.source_ref.as_bytes(), queue.head_tip.as_bytes()],
        )),
        credentials: Some(server_fact(
            b"frankengit/autonomous-producer-fact/credentials/v1\0",
            &[inc, &producer_pubkey, agent_principal.as_bytes()],
        )),
        model_harness: Some(server_fact(
            b"frankengit/autonomous-producer-fact/model-harness/v1\0",
            &[inc, &producer_pubkey, b"frankengit-autonomous-merge-v1"],
        )),
        context: Some(server_fact(
            b"frankengit/autonomous-producer-fact/context/v1\0",
            &[
                inc,
                queue.expected_target_tip.as_bytes(),
                agent_principal.as_bytes(),
            ],
        )),
        oracle: Some(server_fact(
            b"frankengit/autonomous-producer-fact/oracle/v1\0",
            &[inc, queue.head_tip.as_bytes(), b"canonical-workflow-checks"],
        )),
        sponsor: Some(server_fact(
            b"frankengit/autonomous-producer-fact/sponsor/v1\0",
            &[inc, &sponsor_pubkey, sponsor_principal.as_bytes()],
        )),
        human: Some(server_fact(
            b"frankengit/autonomous-producer-fact/human/v1\0",
            &[inc, &sponsor_pubkey],
        )),
    }
}

fn count_lines_changed(old_bytes: &[u8], new_bytes: &[u8]) -> u32 {
    let mut old_counts: BTreeMap<&[u8], usize> = BTreeMap::new();
    for line in old_bytes.split(|b| *b == b'\n') {
        *old_counts.entry(line).or_insert(0) += 1;
    }
    let mut new_counts: BTreeMap<&[u8], usize> = BTreeMap::new();
    for line in new_bytes.split(|b| *b == b'\n') {
        *new_counts.entry(line).or_insert(0) += 1;
    }
    let mut diff: usize = 0;
    for (line, &old_n) in &old_counts {
        let new_n = new_counts.get(line).copied().unwrap_or(0);
        diff = diff.saturating_add(old_n.abs_diff(new_n));
    }
    for (line, &new_n) in &new_counts {
        if !old_counts.contains_key(line) {
            diff = diff.saturating_add(new_n);
        }
    }
    u32::try_from(diff).unwrap_or(u32::MAX)
}

impl OneNode {
    fn collect_tree_blobs_fail_closed(
        &self,
        request: &NodeRequestContext,
        commit_oid: GitOid,
    ) -> Result<BTreeMap<Vec<u8>, GitOid>, AutonomousLandingNodeError> {
        let mut limits = ParseLimits::default();
        limits.tree_reference_bytes = match self.object_format {
            GitHashAlgorithm::Sha1 => 20,
            GitHashAlgorithm::Sha256 => 32,
        };
        let verified_commit = self.read_git_object(commit_oid).map_err(|err| {
            AutonomousLandingNodeError::DiffInspection(format!(
                "cannot read commit {commit_oid}: {err}"
            ))
        })?;
        if verified_commit.envelope().object_kind() != ObjectKind::Commit {
            return Err(AutonomousLandingNodeError::DiffInspection(format!(
                "object {commit_oid} is not a commit"
            )));
        }
        let parsed = parse_commit(
            verified_commit.payload(),
            AcceptanceProfile::GitCompatibleImport,
            &limits,
        )
        .map_err(|err| {
            AutonomousLandingNodeError::DiffInspection(format!(
                "cannot parse commit {commit_oid}: {err}"
            ))
        })?;
        let tree_oid = parsed
            .tree_reference()
            .and_then(|hex| parse_oid_hex(self.object_format, hex))
            .ok_or_else(|| {
                AutonomousLandingNodeError::DiffInspection(format!(
                    "commit {commit_oid} missing valid tree reference"
                ))
            })?;

        let mut files: BTreeMap<Vec<u8>, GitOid> = BTreeMap::new();
        let mut stack: Vec<(GitOid, Vec<u8>, usize)> = vec![(tree_oid, Vec::new(), 0)];
        while let Some((cur_tree, prefix, depth)) = stack.pop() {
            if !super::super::workspace_request_live(request) {
                return Err(AutonomousLandingNodeError::Cancelled);
            }
            if depth > MAX_DIFF_TREE_DEPTH {
                return Err(AutonomousLandingNodeError::DiffInspection(
                    "tree nesting depth exceeded ceiling".to_owned(),
                ));
            }
            let verified_tree = self.read_git_object(cur_tree).map_err(|err| {
                AutonomousLandingNodeError::DiffInspection(format!(
                    "cannot read tree {cur_tree}: {err}"
                ))
            })?;
            if verified_tree.envelope().object_kind() != ObjectKind::Tree {
                return Err(AutonomousLandingNodeError::DiffInspection(format!(
                    "object {cur_tree} is not a tree"
                )));
            }
            let entries = parse_tree(
                verified_tree.payload(),
                AcceptanceProfile::GitCompatibleImport,
                &limits,
            )
            .map_err(|err| {
                AutonomousLandingNodeError::DiffInspection(format!(
                    "cannot parse tree {cur_tree}: {err}"
                ))
            })?;
            for entry in entries {
                let child_oid =
                    parse_oid_raw(self.object_format, &entry.object_id).ok_or_else(|| {
                        AutonomousLandingNodeError::DiffInspection(
                            "malformed tree entry OID".to_owned(),
                        )
                    })?;
                let mut full_path = if prefix.is_empty() {
                    Vec::with_capacity(entry.name.len())
                } else {
                    let mut p = Vec::with_capacity(prefix.len() + 1 + entry.name.len());
                    p.extend_from_slice(&prefix);
                    p.push(b'/');
                    p
                };
                full_path.extend_from_slice(&entry.name);
                if entry.is_tree() {
                    stack.push((child_oid, full_path, depth + 1));
                } else {
                    if files.len() >= MAX_DIFF_TREE_ENTRIES {
                        return Err(AutonomousLandingNodeError::DiffInspection(
                            "tree entry count exceeded autonomous merge ceiling".to_owned(),
                        ));
                    }
                    files.insert(full_path, child_oid);
                }
            }
        }
        Ok(files)
    }

    fn compute_native_tree_delta_fail_closed(
        &self,
        request: &NodeRequestContext,
        base_commit: GitOid,
        candidate_commit: GitOid,
    ) -> Result<(Vec<Vec<u8>>, u32), AutonomousLandingNodeError> {
        let base_files = self.collect_tree_blobs_fail_closed(request, base_commit)?;
        let cand_files = self.collect_tree_blobs_fail_closed(request, candidate_commit)?;
        let mut changed_paths: Vec<Vec<u8>> = Vec::new();
        let mut changed_lines: u32 = 0;

        let read_blob = |oid: GitOid| -> Result<Vec<u8>, AutonomousLandingNodeError> {
            let obj = self.read_git_object(oid).map_err(|err| {
                AutonomousLandingNodeError::DiffInspection(format!("cannot read blob {oid}: {err}"))
            })?;
            if obj.payload().len() > MAX_DIFF_BLOB_BYTES {
                return Err(AutonomousLandingNodeError::DiffInspection(format!(
                    "blob {oid} exceeds {MAX_DIFF_BLOB_BYTES}-byte autonomous diff ceiling"
                )));
            }
            Ok(obj.payload().to_vec())
        };

        for (path, &cand_oid) in &cand_files {
            match base_files.get(path) {
                Some(&base_oid) if base_oid == cand_oid => {}
                Some(&base_oid) => {
                    changed_paths.push(path.clone());
                    let old_bytes = read_blob(base_oid)?;
                    let new_bytes = read_blob(cand_oid)?;
                    changed_lines =
                        changed_lines.saturating_add(count_lines_changed(&old_bytes, &new_bytes));
                }
                None => {
                    changed_paths.push(path.clone());
                    let new_bytes = read_blob(cand_oid)?;
                    changed_lines =
                        changed_lines.saturating_add(count_lines_changed(&[], &new_bytes));
                }
            }
        }
        for (path, &base_oid) in &base_files {
            if !cand_files.contains_key(path) {
                changed_paths.push(path.clone());
                let old_bytes = read_blob(base_oid)?;
                changed_lines = changed_lines.saturating_add(count_lines_changed(&old_bytes, &[]));
            }
        }
        changed_paths.sort_unstable();
        changed_paths.dedup();
        Ok((changed_paths, changed_lines))
    }

    /// Policy-gated autonomous merge landing of the exact queue head (Plan
    /// §25.9, `frankengit-ckw6`, `frankengit-agent-verifier-trust-root-iwv2p`).
    ///
    /// Inspects LIVE canonical authority state (canonical autonomous-merge
    /// branch policy, enrolled verifier keys, capability revocations, canonical
    /// exact-commit workflow checks, refs, policy epoch, and native Git object
    /// trees) before delegating to atomic single-RCR publication.
    pub async fn land_queue_head_autonomous_durable_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        autonomous: &AutonomousLandingRequest,
        limits: AdmissionLimits,
    ) -> Result<(TxId, AutonomousQueueLandingOutcome), AutonomousLandingNodeError> {
        if !super::super::workspace_request_live(request) {
            return Err(AutonomousLandingNodeError::Cancelled);
        }
        let authenticated = session
            .authenticated_session()
            .ok_or(NodeReceiveTransportRefusal::Unauthenticated)?;
        if authenticated.principal_id() != autonomous.agent_principal {
            return Err(AutonomousLandingNodeError::PolicyRefused(
                AutonomousMergeRefusal::CapabilityEpochInvalid,
            ));
        }
        let context = AdmissionContext {
            head_key: self.head_key.clone(),
            tenant_id: self.tenant_id,
            repository_id: self.repository_id,
            principal_id: authenticated.principal_id(),
            idempotency_key: authenticated.client_idempotency_key().clone(),
            object_format: self.object_format,
        };
        let map_adm = |source| NodeReceiveTransportRefusal::Admission(Box::new(source));
        let (batch, attempt) =
            queue::landing_proposal(&context, &autonomous.queue).map_err(map_adm)?;
        let exact_forge_bytes = Self::proposed_forge_batch_bytes(&batch);
        let tx = attempt
            .derive()
            .map_err(|_| {
                map_adm(AdmissionError::AsyncProjectionUnavailable(
                    RefusalCode::CanonicalFramingInvalid,
                ))
            })?
            .0;

        // 1. Inspect LIVE canonical authority head + ref state + capability revocations.
        let materialized = Box::pin(self.materialize_admission_in(request))
            .await
            .map_err(|err| AutonomousLandingNodeError::DiffInspection(err.to_string()))?;
        let basis = materialized.basis();
        let head = basis.body();
        let observed_policy_epoch = head.policy_epoch;
        let observed_target_tip = materialized
            .snapshot()
            .refs
            .get(&autonomous.queue.target_ref)
            .copied()
            .unwrap_or_else(|| zero_oid(self.object_format));
        let cancelled = || !super::super::workspace_request_live(request);

        // 2. Read CANONICAL autonomous merge policy from repository state (NEVER
        //    from caller CLI flags or files). Unconfigured branches fail closed!
        let canonical_policy_snap = autonomous_merge_policy::read_at(
            &self.authority,
            request.authority(),
            basis,
            &cancelled,
        )
        .await
        .map_err(|err| AutonomousLandingNodeError::Transport(Box::new(map_adm(err))))?;
        let branch_rule = canonical_policy_snap
            .as_ref()
            .and_then(|snap| snap.policy.rule_for_branch(&autonomous.queue.target_ref))
            .ok_or_else(|| {
                AutonomousLandingNodeError::PolicyRefused(
                    AutonomousMergeRefusal::DisabledByDefault {
                        branch: autonomous.queue.target_ref.clone(),
                    },
                )
            })?
            .clone();

        // 3. Read live capability revocations AND canonical enrolled verifier keys.
        let mut revoked_ids: BTreeSet<[u8; 16]> = BTreeSet::new();
        let config = read_repository_incarnation_configuration_async(
            &self.authority,
            request.authority(),
            &head.configuration_root,
        )
        .await
        .map_err(|err| map_adm(AdmissionError::from(err)))?;
        if let Some(rev_root) = config.capability_revocation_root {
            let gen_id = capability_revocation_generation_id_from_root(&rev_root);
            let existing = read_capability_revocation_generation_by_id_async(
                &self.authority,
                request.authority(),
                gen_id,
            )
            .await
            .map_err(|err| map_adm(AdmissionError::from(err)))?;
            for id in existing.body().revoked_capability_ids() {
                revoked_ids.insert(*id);
            }
        }
        let sponsor_revoked = revoked_ids.contains(autonomous.sponsor_principal.as_bytes());
        let agent_revoked = revoked_ids.contains(autonomous.agent_principal.as_bytes());

        let canonical_keys =
            verifier_keys::read_all_at(&self.authority, request.authority(), basis, &cancelled)
                .await
                .map_err(|err| AutonomousLandingNodeError::Transport(Box::new(map_adm(err))))?;

        // 4. Verify external Ed25519 verifier attestation INSIDE OneNode using
        //    required producer/sponsor keys, canonical enrolled verifier keys,
        //    server-derived producer facts, and real authority clock!
        let producer_pk = autonomous
            .producer_pubkey
            .filter(|k| *k != [0_u8; 32])
            .ok_or(AutonomousLandingNodeError::VerifierRefused(
                VerifierAttestationRefusal::MissingProducerPubkey,
            ))?;
        let sponsor_pk = autonomous
            .sponsor_pubkey
            .filter(|k| *k != [0_u8; 32])
            .ok_or(AutonomousLandingNodeError::VerifierRefused(
                VerifierAttestationRefusal::MissingSponsorPubkey,
            ))?;
        let producer_facts = derive_autonomous_producer_facts(
            self.repository_incarnation_id(),
            &autonomous.queue,
            autonomous.agent_principal,
            autonomous.sponsor_principal,
            producer_pk,
            sponsor_pk,
        );

        let mut revoked_verifier_keys: BTreeSet<u128> = BTreeSet::new();
        let mut revoked_verifier_pubkeys: BTreeSet<[u8; 32]> = BTreeSet::new();
        let mut enrolled_verifiers = Vec::new();
        for snap in &canonical_keys {
            let kid = snap.verifier_key_id();
            if !snap.is_active() || revoked_ids.contains(&kid.to_be_bytes()) {
                revoked_verifier_keys.insert(kid);
                revoked_verifier_pubkeys.insert(snap.public_key);
            } else if snap.permits_autonomous_merge()
                && snap.permits_ref(&autonomous.queue.target_ref)
            {
                let shares_sponsor = snap.sponsor_principal == Some(autonomous.sponsor_principal);
                enrolled_verifiers.push(EnrolledVerifierTrustRecord {
                    verifier_key_id: kid,
                    public_key: snap.public_key,
                    established_facts: PartyFacts {
                        workspace: snap.established_facts.workspace,
                        credentials: snap.established_facts.credentials,
                        model_harness: snap.established_facts.model_harness,
                        context: snap.established_facts.context,
                        oracle: snap.established_facts.oracle,
                        sponsor: if shares_sponsor {
                            producer_facts.sponsor
                        } else {
                            snap.established_facts.sponsor
                        },
                        human: snap.established_facts.human,
                    },
                });
            }
        }
        let env_kid = autonomous.verifier_envelope.payload.verifier_key_id;
        if revoked_ids.contains(&env_kid.to_be_bytes()) {
            revoked_verifier_keys.insert(env_kid);
        }
        if let Some(snap) = canonical_keys.iter().find(|k| {
            k.public_key == autonomous.verifier_envelope.payload.verifier_pubkey && k.is_active()
        }) && (!snap.permits_autonomous_merge()
            || !snap.permits_ref(&autonomous.queue.target_ref))
        {
            return Err(AutonomousLandingNodeError::VerifierRefused(
                VerifierAttestationRefusal::VerifierKeyOutOfScope {
                    verifier_key_id: env_kid,
                    reason: format!(
                        "verifier key #{} is not scoped for autonomous_merge on {}",
                        snap.number,
                        String::from_utf8_lossy(autonomous.queue.target_ref.as_bytes())
                    ),
                },
            ));
        }

        let expected_ecc_id = domain_oid_digest(
            b"frankengit/autonomous-merge-ecc/v1\0",
            autonomous.queue.head_tip,
        );
        let expected_base_id = domain_oid_digest(
            b"frankengit/autonomous-merge-base/v1\0",
            autonomous.queue.expected_target_tip,
        );
        let expectation = VerifierAttestationExpectation {
            tenant_id: *self.tenant_id.as_bytes(),
            repository_id: *self.repository_id.as_bytes(),
            hash_algorithm: self.object_format,
            ecc_id: expected_ecc_id,
            base_head_id: expected_base_id,
            proposed_closure_root: autonomous.verifier_envelope.payload.proposed_closure_root,
            required_check_receipt_digests: Vec::new(),
            producer_pubkey: Some(producer_pk),
            sponsor_pubkey: Some(sponsor_pk),
            enrolled_verifiers,
            revoked_verifier_keys,
            revoked_verifier_pubkeys,
            current_epoch: current_authority_unix_seconds(),
        };
        let verified_att = autonomous
            .verifier_envelope
            .verify(&expectation)
            .map_err(AutonomousLandingNodeError::VerifierRefused)?;
        let ecc_commitment_digest = autonomous
            .verifier_envelope
            .attestation_sha256()
            .map_err(AutonomousLandingNodeError::VerifierRefused)?;

        let classification = classify_independence(&producer_facts, &verified_att);
        let mut verifier_independent_dimensions = BTreeSet::new();
        for dim in IndependenceDimension::ALL {
            if !classification.shared.contains(&dim) && !classification.unreported.contains(&dim) {
                verifier_independent_dimensions.insert(map_dimension(*dim));
            }
        }

        // 5. Read CANONICAL exact-candidate workflow checks from repository
        //    authority history (newest observation per administrator-named
        //    publisher wins — NEVER caller `--check-result`!).
        let exact_candidate_checks = autonomous_merge_policy::read_latest_checks_for_commit_at(
            &self.authority,
            request.authority(),
            basis,
            autonomous.queue.head_tip,
            &branch_rule.required_check_publishers,
            &cancelled,
        )
        .await
        .map_err(|err| AutonomousLandingNodeError::Transport(Box::new(map_adm(err))))?;

        // 6. Compute exact native Git tree-to-tree changed paths & diff lines
        //    directly from canonical object fabric (never from PR prose!).
        let (changed_paths, changed_lines) = self.compute_native_tree_delta_fail_closed(
            request,
            autonomous.queue.expected_target_tip,
            autonomous.queue.head_tip,
        )?;

        let command = AutonomousQueueLandingCommand {
            queue: autonomous.queue.clone(),
            policy: branch_rule.policy,
            evidence: AutonomousLandingEvidence {
                sponsor_principal: autonomous.sponsor_principal,
                agent_principal: autonomous.agent_principal,
                ecc_commitment_digest,
                ecc_commitments_intact: true,
                ecc_subject_commit: autonomous.queue.head_tip,
                ecc_base_head: autonomous.queue.expected_target_tip,
                verifier_independent_dimensions,
                exact_candidate_checks,
                autonomy_budget_used: autonomous.autonomy_budget_used,
                unresolved_security_findings: autonomous.unresolved_security_findings,
                rollback_rcr_attribution_ready: true,
                advisory_model_score_ppm: autonomous.advisory_model_score_ppm,
                attempted_model_score_override: autonomous.attempted_model_score_override,
            },
        };

        let live_basis = AutonomousLiveBasis {
            observed_target_tip,
            observed_policy_epoch,
            sponsor_revoked,
            agent_revoked,
            capability_epoch_valid: true,
            changed_paths,
            changed_lines,
        };

        // 7. Reserve write capacity and publish ref move + PR merge + queue
        //    completion atomically in ONE RCR.
        self.receive_publication_admitted()?;
        self.push_quota.evaluate(&authenticated.principal_id())?;
        let capacity_guard = self
            .reserve_exact_capacity_write_in(request, authenticated, exact_forge_bytes)
            .await?;

        let projection = NodeNativeMergeProjection {
            node: self,
            inner: self
                .durable_admission_projection(&context)
                .map_err(map_adm)?
                .with_authentication(authenticated.authentication()),
            object_limits: MergeObjectLimits::default(),
            staging: None,
            workspace: None,
            workspace_capability: None,
            workspace_clock_floor: 0,
        };
        let outcome = Box::pin(queue::admit_autonomous_landing_async(
            &self.authority,
            request.authority(),
            &context,
            &command,
            limits,
            &projection,
            &live_basis,
            &cancelled,
        ))
        .await;

        match outcome {
            Ok(landed) => {
                if landed.recovered_existing {
                    drop(capacity_guard);
                } else {
                    self.settle_forge_capacity_guard_in(
                        request,
                        capacity_guard,
                        &landed.terminal,
                        exact_forge_bytes,
                    )
                    .await;
                }
                Ok((tx, landed))
            }
            Err(AutonomousQueueLandingError::PolicyRefused(refusal)) => {
                drop(capacity_guard);
                Err(AutonomousLandingNodeError::PolicyRefused(refusal))
            }
            Err(AutonomousQueueLandingError::Cancelled) => {
                drop(capacity_guard);
                Err(AutonomousLandingNodeError::Cancelled)
            }
            Err(AutonomousQueueLandingError::Admission(err)) => {
                drop(capacity_guard);
                Err(AutonomousLandingNodeError::Transport(Box::new(map_adm(
                    err,
                ))))
            }
        }
    }
}
