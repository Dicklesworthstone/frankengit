//! Node-level policy-gated autonomous merge queue landing (Plan §25.9,
//! `frankengit-ckw6`).
//!
//! Derives live target tip, live policy epoch, live canonical sponsor/agent/
//! verifier-key revocation state, and native Git tree-to-tree changed paths +
//! diff lines directly from canonical authority and object fabric — NEVER from
//! PR prose or caller-supplied summaries.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use fgit_admission::merge::native::{
    objects::MergeObjectLimits,
    queue::{
        self, AutonomousLiveBasis, AutonomousQueueLandingCommand, AutonomousQueueLandingError,
        AutonomousQueueLandingOutcome,
    },
};
use fgit_admission::{AdmissionContext, AdmissionError, AdmissionLimits};
use fgit_authority::{
    capability_revocation_generation_id_from_root,
    read_capability_revocation_generation_by_id_async,
    read_repository_incarnation_configuration_async,
};
use fgit_git_object::{AcceptanceProfile, ParseLimits, parse_commit, parse_tree};
use fgit_object_fabric::ObjectKind;
use fgit_policy::{AutonomousMergeRefusal, MAX_AUTONOMOUS_CHANGED_PATHS};
use fgit_types::{GitHashAlgorithm, GitOid, GitOidSha1, GitOidSha256, RefusalCode, TxId};

use super::super::native_merge::NodeNativeMergeProjection;
use crate::{LoopbackReceiveSession, NodeReceiveTransportRefusal, NodeRequestContext, OneNode};

const MAX_DIFF_TREE_DEPTH: usize = 64;
const MAX_DIFF_TREE_ENTRIES: usize = MAX_AUTONOMOUS_CHANGED_PATHS;
const MAX_DIFF_BLOB_BYTES: usize = 4 * 1024 * 1024;

/// Node-level request binding an [`AutonomousQueueLandingCommand`] with an
/// optional external Ed25519 verifier key identifier to check against the
/// repository's live canonical revocation registry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AutonomousLandingRequest {
    pub command: AutonomousQueueLandingCommand,
    pub verifier_key_id: Option<u128>,
}

/// Typed node-level refusal for policy-gated autonomous queue landing.
#[derive(Debug)]
pub enum AutonomousLandingNodeError {
    /// Fail-closed policy refusal (no authority mutation occurred).
    PolicyRefused(AutonomousMergeRefusal),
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
                let child_oid = parse_oid_raw(self.object_format, &entry.object_id).ok_or_else(
                    || {
                        AutonomousLandingNodeError::DiffInspection(
                            "malformed tree entry OID".to_owned(),
                        )
                    },
                )?;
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
    /// §25.9, `frankengit-ckw6`).
    ///
    /// Inspects LIVE canonical authority state (refs, policy epoch, capability
    /// revocations) and native Git object trees before delegating to atomic
    /// single-RCR publication (`admit_autonomous_landing_async`).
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
        if authenticated.principal_id() != autonomous.command.evidence.agent_principal {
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
            queue::landing_proposal(&context, &autonomous.command.queue).map_err(map_adm)?;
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
        let head = materialized.basis().body();
        let observed_policy_epoch = head.policy_epoch;
        let observed_target_tip = materialized
            .snapshot()
            .refs
            .get(&autonomous.command.queue.target_ref)
            .copied()
            .unwrap_or_else(|| zero_oid(self.object_format));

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
        let sponsor_revoked =
            revoked_ids.contains(autonomous.command.evidence.sponsor_principal.as_bytes());
        let agent_revoked =
            revoked_ids.contains(autonomous.command.evidence.agent_principal.as_bytes());
        let verifier_key_revoked = autonomous
            .verifier_key_id
            .is_some_and(|kid| revoked_ids.contains(&kid.to_be_bytes()));

        // 2. Compute exact native Git tree-to-tree changed paths & diff lines
        //    directly from canonical object fabric (never from PR prose!).
        let (changed_paths, changed_lines) = self.compute_native_tree_delta_fail_closed(
            request,
            autonomous.command.queue.expected_target_tip,
            autonomous.command.queue.head_tip,
        )?;

        let live_basis = AutonomousLiveBasis {
            observed_target_tip,
            observed_policy_epoch,
            sponsor_revoked,
            agent_revoked,
            capability_epoch_valid: !verifier_key_revoked,
            changed_paths,
            changed_lines,
        };

        // 3. Reserve write capacity only after live policy basis passes OR
        //    recover an already-decided transaction cleanly with zero leaks.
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
        let cancelled = || !super::super::workspace_request_live(request);
        let outcome = Box::pin(queue::admit_autonomous_landing_async(
            &self.authority,
            request.authority(),
            &context,
            &autonomous.command,
            limits,
            &projection,
            &live_basis,
            &cancelled,
        ))
        .await;

        match outcome {
            Ok(landed) => {
                if !landed.recovered_existing {
                    self.settle_forge_capacity_guard_in(
                        request,
                        capacity_guard,
                        &landed.terminal,
                        exact_forge_bytes,
                    )
                    .await;
                } else {
                    drop(capacity_guard);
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
