//! Canonical, typed evidence bodies for one admitted decision.
//!
//! These bodies are deliberately derived from the exact admission context,
//! authenticated basis, request, and evaluated normal form.  Callers cannot
//! supply a bare root: the node stages these bodies under their recomputed
//! content identities before an RCR can quote them.

use fgit_chronicle::PublicationBasis;
use fgit_codec::{CanonicalBody, CodecRefusal, CryptoBodyIdentity, Decoder, Encoder, body_id};
use fgit_txn::{
    TransactionFoldReport, canonical_fold_bytes, canonical_forge_effect_bytes,
    canonical_outbox_effect_bytes, canonical_retention_effect_bytes,
};
use fgit_types::{
    Digest, DomainTag, PolicyEpoch, PrincipalId, PrincipalSnapshotId, RefusalCode,
    RepositoryAuthorityHeadId, RepositoryId, SchemaFamily, TenantId, TxId,
};

use crate::AdmissionContext;

#[path = "policy_evidence.rs"]
mod policy_decision;
pub use policy_decision::{
    ActivatedPolicyDecisionEvidence, ActorPolicyDecisionEvidence,
    AgentAuthenticationPolicyDecisionEvidence, AuthenticationPolicyDecisionEvidence,
    EvaluatedPolicyDecisionEvidence, PolicyDecisionRecord, PrincipalKindPolicyDecisionEvidence,
    RefPolicyEvaluation, RefPolicyInput, RefPolicyPublication,
    TeamAuthenticationPolicyDecisionEvidence, TimedAuthenticationPolicyDecisionEvidence,
    current_policy_instant,
};
#[path = "principal_snapshot.rs"]
mod principal_snapshot;
pub use principal_snapshot::{
    AdmissionAuthentication, AgentAuthentication, AgentPrincipalSnapshot,
    AuthenticatedPrincipalSnapshot, PrincipalSnapshotIdentity, PrincipalSnapshotRecord,
};

#[path = "default_branch/evidence.rs"]
pub(crate) mod head_change;

/// Stable refusal-record detail for a refusal supported by
/// [`RefusalEvidence`].
///
/// The terminal code and policy epoch are separate typed fields of the
/// refusal record; this text only identifies the durable evidence mechanism
/// and therefore cannot vary by caller input.
pub const DURABLE_REFUSAL_EVIDENCE_DETAIL: &str = "durable canonical refusal evidence";

/// Immutable principal identity and configuration basis for one admission decision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrincipalSnapshot {
    tenant_id: TenantId,
    repository_id: RepositoryId,
    principal_id: PrincipalId,
    configuration_root: Digest,
}

impl PrincipalSnapshot {
    const fn from_context(context: &AdmissionContext, basis: &PublicationBasis) -> Self {
        Self {
            tenant_id: context.tenant_id,
            repository_id: context.repository_id,
            principal_id: context.principal_id,
            configuration_root: basis.body().configuration_root,
        }
    }

    /// Repository that scopes this immutable snapshot.
    #[must_use]
    pub const fn repository_id(&self) -> RepositoryId {
        self.repository_id
    }
}

impl CanonicalBody for PrincipalSnapshot {
    const DOMAIN: DomainTag = DomainTag::from_static("frankengit/principal-snapshot/v1");
    const SCHEMA_FAMILY: SchemaFamily = SchemaFamily::from_static("principal-snapshot");
    const SCHEMA_MAJOR: u16 = 1;
    const SCHEMA_MINOR: u16 = 0;

    fn write_payload(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        out.write_opaque_id(self.tenant_id.as_bytes());
        out.write_opaque_id(self.repository_id.as_bytes());
        out.write_opaque_id(self.principal_id.as_bytes());
        out.write_digest(&self.configuration_root)
    }

    fn read_payload(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        Ok(Self {
            tenant_id: TenantId::from_bytes(input.read_opaque_id("principal_snapshot.tenant")?),
            repository_id: RepositoryId::from_bytes(
                input.read_opaque_id("principal_snapshot.repository")?,
            ),
            principal_id: PrincipalId::from_bytes(
                input.read_opaque_id("principal_snapshot.principal")?,
            ),
            configuration_root: input.read_digest()?,
        })
    }
}

/// Policy decision evidence bound to the exact request and authority basis.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyDecisionEvidence {
    tx_id: TxId,
    request_digest: Digest,
    principal_snapshot_id: PrincipalSnapshotId,
    policy_epoch: PolicyEpoch,
}

impl PolicyDecisionEvidence {
    #[must_use]
    pub(crate) const fn new(
        tx_id: TxId,
        request_digest: Digest,
        principal_snapshot_id: PrincipalSnapshotId,
        policy_epoch: PolicyEpoch,
    ) -> Self {
        Self {
            tx_id,
            request_digest,
            principal_snapshot_id,
            policy_epoch,
        }
    }

    #[must_use]
    pub const fn tx_id(&self) -> TxId {
        self.tx_id
    }

    #[must_use]
    pub const fn request_digest(&self) -> Digest {
        self.request_digest
    }

    #[must_use]
    pub const fn principal_snapshot_id(&self) -> PrincipalSnapshotId {
        self.principal_snapshot_id
    }

    #[must_use]
    pub const fn policy_epoch(&self) -> PolicyEpoch {
        self.policy_epoch
    }
}

impl CanonicalBody for PolicyDecisionEvidence {
    const DOMAIN: DomainTag = DomainTag::from_static("frankengit/admission-policy-decision/v1");
    const SCHEMA_FAMILY: SchemaFamily = SchemaFamily::from_static("admission-policy-decision");
    const SCHEMA_MAJOR: u16 = 1;
    const SCHEMA_MINOR: u16 = 0;

    fn write_payload(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        out.write_internal_object_id(self.tx_id.as_internal_object_id())?;
        out.write_digest(&self.request_digest)?;
        out.write_internal_object_id(self.principal_snapshot_id.as_internal_object_id())?;
        out.write_scalar(self.policy_epoch.get());
        Ok(())
    }

    fn read_payload(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        Ok(Self {
            tx_id: TxId::from_internal_object_id(input.read_internal_object_id()?)
                .map_err(CodecRefusal::from)?,
            request_digest: input.read_digest()?,
            principal_snapshot_id: PrincipalSnapshotId::from_internal_object_id(
                input.read_internal_object_id()?,
            )
            .map_err(CodecRefusal::from)?,
            policy_epoch: PolicyEpoch::try_new(input.read_scalar("policy_epoch")?)
                .map_err(CodecRefusal::from)?,
        })
    }
}

/// Invariant witness bytes generated by the transaction evaluator.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvariantEvidence {
    fold_bytes: Vec<u8>,
}

/// Forge evidence for the forge partition of the target-disjoint normal form.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForgeEventBatch {
    effect_bytes: Vec<u8>,
}

impl ForgeEventBatch {
    /// The canonical empty forge partition used by ref-only transactions.
    pub(crate) fn empty() -> Result<Self, CodecRefusal> {
        Ok(Self {
            effect_bytes: canonical_forge_effect_bytes(
                &fgit_reference::effect::NetEffects::default(),
            )?,
        })
    }

    /// Reports whether this evidence records the canonical empty forge partition.
    pub fn is_empty(&self) -> Result<bool, CodecRefusal> {
        Ok(self.effect_bytes == Self::empty()?.effect_bytes)
    }
}

/// Outbox evidence for the outbox partition of the target-disjoint normal form.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OutboxEffectBatch {
    effect_bytes: Vec<u8>,
}

impl OutboxEffectBatch {
    /// The canonical empty outbox partition used by non-outbox transactions.
    pub(crate) fn empty() -> Result<Self, CodecRefusal> {
        Ok(Self {
            effect_bytes: canonical_outbox_effect_bytes(
                &fgit_reference::effect::NetEffects::default(),
            )?,
        })
    }
}

/// Retention evidence for the retention partition of the target-disjoint normal form.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RetentionDelta {
    effect_bytes: Vec<u8>,
}

macro_rules! bytes_body {
    ($body:ident, $domain:literal, $family:literal, $field:literal, $member:ident) => {
        impl CanonicalBody for $body {
            const DOMAIN: DomainTag = DomainTag::from_static($domain);
            const SCHEMA_FAMILY: SchemaFamily = SchemaFamily::from_static($family);
            const SCHEMA_MAJOR: u16 = 1;
            const SCHEMA_MINOR: u16 = 0;

            fn write_payload(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
                out.write_bytes($field, &self.$member)
            }

            fn read_payload(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
                Ok(Self {
                    $member: input.read_bytes($field)?.to_vec(),
                })
            }
        }
    };
}

bytes_body!(
    InvariantEvidence,
    "frankengit/admission-invariant-evidence/v1",
    "admission-invariant-evidence",
    "invariant_evidence.fold",
    fold_bytes
);
bytes_body!(
    ForgeEventBatch,
    "frankengit/forge-event-evidence/v1",
    "forge-event-evidence",
    "forge_event_batch.effects",
    effect_bytes
);
bytes_body!(
    OutboxEffectBatch,
    "frankengit/outbox-effect-batch/v1",
    "outbox-effect-batch",
    "outbox_effect_batch.effects",
    effect_bytes
);
bytes_body!(
    RetentionDelta,
    "frankengit/retention-delta/v1",
    "retention-delta",
    "retention_delta.effects",
    effect_bytes
);

/// Immutable evidence for one terminal refusal at one exact authority basis.
///
/// This is intentionally not a [`fgit_codec::RefusalRecordBody`]. The refusal
/// record quotes this body's root, so using the record itself here would make
/// the commitment circular. The snapshot identity binds the authenticated
/// principal and configuration, while the head identity binds the exact
/// authority basis on which the policy code was evaluated.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RefusalEvidence {
    principal_snapshot_id: PrincipalSnapshotId,
    basis_head_id: RepositoryAuthorityHeadId,
    tx_id: TxId,
    policy_epoch: PolicyEpoch,
    code: RefusalCode,
}

impl RefusalEvidence {
    #[must_use]
    pub const fn principal_snapshot_id(&self) -> PrincipalSnapshotId {
        self.principal_snapshot_id
    }
    #[must_use]
    pub const fn basis_head_id(&self) -> RepositoryAuthorityHeadId {
        self.basis_head_id
    }
    #[must_use]
    pub const fn tx_id(&self) -> TxId {
        self.tx_id
    }
    #[must_use]
    pub const fn policy_epoch(&self) -> PolicyEpoch {
        self.policy_epoch
    }
    #[must_use]
    pub const fn code(&self) -> RefusalCode {
        self.code
    }
}

impl CanonicalBody for RefusalEvidence {
    const DOMAIN: DomainTag = DomainTag::from_static("frankengit/admission-refusal-evidence/v1");
    const SCHEMA_FAMILY: SchemaFamily = SchemaFamily::from_static("admission-refusal-evidence");
    const SCHEMA_MAJOR: u16 = 1;
    const SCHEMA_MINOR: u16 = 0;

    fn write_payload(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        out.write_internal_object_id(self.principal_snapshot_id.as_internal_object_id())?;
        out.write_internal_object_id(self.basis_head_id.as_internal_object_id())?;
        out.write_internal_object_id(self.tx_id.as_internal_object_id())?;
        out.write_scalar(self.policy_epoch.get());
        out.write_scalar(self.code.code_point());
        Ok(())
    }

    fn read_payload(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        Ok(Self {
            principal_snapshot_id: PrincipalSnapshotId::from_internal_object_id(
                input.read_internal_object_id()?,
            )
            .map_err(CodecRefusal::from)?,
            basis_head_id: RepositoryAuthorityHeadId::from_internal_object_id(
                input.read_internal_object_id()?,
            )
            .map_err(CodecRefusal::from)?,
            tx_id: TxId::from_internal_object_id(input.read_internal_object_id()?)
                .map_err(CodecRefusal::from)?,
            policy_epoch: PolicyEpoch::try_new(input.read_scalar("policy_epoch")?)
                .map_err(CodecRefusal::from)?,
            code: RefusalCode::from_code_point(input.read_scalar("refusal_code")?)
                .map_err(CodecRefusal::from)?,
        })
    }
}

/// Immutable bodies needed to materialize one durable terminal refusal.
///
/// The principal snapshot is staged beside its referring refusal-evidence
/// body. This keeps the refusal root derivable from typed bytes while also
/// leaving an independently identifiable configuration/principal witness.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RefusalEvidenceBodies {
    principal_snapshot: PrincipalSnapshotRecord,
    refusal_evidence: RefusalEvidence,
}

impl RefusalEvidenceBodies {
    /// Derives the complete refusal witness from the authenticated context,
    /// exact basis, terminal transaction identity, and evaluated refusal.
    pub fn derive(
        context: &AdmissionContext,
        basis: &PublicationBasis,
        tx_id: TxId,
        code: RefusalCode,
    ) -> Result<Self, RefusalCode> {
        Self::derive_snapshot(context, basis, tx_id, code, None)
    }

    /// Derive a refusal receipt with the authentication established by the host.
    /// This never changes the sealed transaction identity.
    pub fn derive_with_authentication(
        context: &AdmissionContext,
        basis: &PublicationBasis,
        tx_id: TxId,
        code: RefusalCode,
        authentication: AdmissionAuthentication,
    ) -> Result<Self, RefusalCode> {
        Self::derive_snapshot(context, basis, tx_id, code, Some(authentication))
    }

    fn derive_snapshot(
        context: &AdmissionContext,
        basis: &PublicationBasis,
        tx_id: TxId,
        code: RefusalCode,
        authentication: Option<AdmissionAuthentication>,
    ) -> Result<Self, RefusalCode> {
        let principal_snapshot =
            PrincipalSnapshotRecord::from_context(context, basis, authentication);
        principal_snapshot.verify_context(context, basis)?;
        let principal_snapshot_id = principal_snapshot_id(&principal_snapshot)?;
        Ok(Self {
            refusal_evidence: RefusalEvidence {
                principal_snapshot_id,
                basis_head_id: basis.id(),
                tx_id,
                policy_epoch: basis.body().policy_epoch,
                code,
            },
            principal_snapshot,
        })
    }

    #[must_use]
    pub const fn principal_snapshot(&self) -> &PrincipalSnapshotRecord {
        &self.principal_snapshot
    }

    #[must_use]
    pub const fn refusal_evidence(&self) -> &RefusalEvidence {
        &self.refusal_evidence
    }
}

/// All immutable evidence bodies required for one committing decision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecisionEvidenceBodies {
    principal_snapshot: PrincipalSnapshotRecord,
    policy_decision: PolicyDecisionRecord,
    invariant_evidence: InvariantEvidence,
    forge_event_batch: ForgeEventBatch,
    outbox_effect_batch: OutboxEffectBatch,
    retention_delta: RetentionDelta,
}

impl DecisionEvidenceBodies {
    /// Derives every body from the exact typed admission inputs.
    pub fn derive(
        context: &AdmissionContext,
        basis: &PublicationBasis,
        request: &fgit_reference::intent::TransactionRequest,
        fold: &TransactionFoldReport,
    ) -> Result<Self, RefusalCode> {
        Self::derive_snapshot(context, basis, request, fold, None)
    }

    /// Derive schema-1.1 principal evidence from an authentication-bound host.
    /// Authentication is a decision receipt; it is not part of the request seal.
    pub fn derive_with_authentication(
        context: &AdmissionContext,
        basis: &PublicationBasis,
        request: &fgit_reference::intent::TransactionRequest,
        fold: &TransactionFoldReport,
        authentication: AdmissionAuthentication,
    ) -> Result<Self, RefusalCode> {
        Self::derive_snapshot(context, basis, request, fold, Some(authentication))
    }

    fn derive_snapshot(
        context: &AdmissionContext,
        basis: &PublicationBasis,
        request: &fgit_reference::intent::TransactionRequest,
        fold: &TransactionFoldReport,
        authentication: Option<AdmissionAuthentication>,
    ) -> Result<Self, RefusalCode> {
        let effects = fold
            .effects()
            .ok_or(RefusalCode::ConflictingSemanticEffects)?;
        let principal_snapshot =
            PrincipalSnapshotRecord::from_context(context, basis, authentication);
        principal_snapshot.verify_context(context, basis)?;
        let principal_snapshot_id = principal_snapshot_id(&principal_snapshot)?;
        Ok(Self {
            policy_decision: PolicyDecisionRecord::Legacy(PolicyDecisionEvidence {
                tx_id: request.tx_id,
                request_digest: request.canonical_request_digest,
                principal_snapshot_id,
                policy_epoch: basis.body().policy_epoch,
            }),
            invariant_evidence: InvariantEvidence {
                fold_bytes: canonical_fold_bytes(request, fold)
                    .map_err(|_| RefusalCode::CanonicalFramingInvalid)?,
            },
            forge_event_batch: ForgeEventBatch {
                effect_bytes: canonical_forge_effect_bytes(effects)
                    .map_err(|_| RefusalCode::CanonicalFramingInvalid)?,
            },
            outbox_effect_batch: OutboxEffectBatch {
                effect_bytes: canonical_outbox_effect_bytes(effects)
                    .map_err(|_| RefusalCode::CanonicalFramingInvalid)?,
            },
            retention_delta: RetentionDelta {
                effect_bytes: canonical_retention_effect_bytes(effects)
                    .map_err(|_| RefusalCode::CanonicalFramingInvalid)?,
            },
            principal_snapshot,
        })
    }

    /// Reassembles bodies after the durable store decoded and authenticated
    /// each separate body frame.  There is intentionally no constructor from
    /// roots: every root used by admission must first be recomputed from one
    /// of these concrete canonical bodies.
    #[must_use]
    pub fn from_decoded(
        principal_snapshot: impl Into<PrincipalSnapshotRecord>,
        policy_decision: PolicyDecisionRecord,
        invariant_evidence: InvariantEvidence,
        forge_event_batch: ForgeEventBatch,
        outbox_effect_batch: OutboxEffectBatch,
        retention_delta: RetentionDelta,
    ) -> Self {
        Self {
            principal_snapshot: principal_snapshot.into(),
            policy_decision,
            invariant_evidence,
            forge_event_batch,
            outbox_effect_batch,
            retention_delta,
        }
    }

    #[must_use]
    pub const fn principal_snapshot(&self) -> &PrincipalSnapshotRecord {
        &self.principal_snapshot
    }
    #[must_use]
    pub const fn policy_decision(&self) -> &PolicyDecisionRecord {
        &self.policy_decision
    }

    /// Checks the exact request, fold and authority binding while retaining the
    /// recorded policy version. Historical evidence is never upgraded in place.
    pub fn verify_decision(
        &self,
        context: &AdmissionContext,
        basis: &PublicationBasis,
        request: &fgit_reference::intent::TransactionRequest,
        fold: &TransactionFoldReport,
    ) -> Result<(), RefusalCode> {
        self.principal_snapshot.verify_context(context, basis)?;
        // Replay the receipt actually recorded with the terminal outcome. A
        // retry's new transport or credential cannot rewrite historical facts.
        let mut expected = Self::derive_snapshot(
            context,
            basis,
            request,
            fold,
            self.principal_snapshot.authentication(),
        )?;
        if self.policy_decision.base() != expected.policy_decision.base() {
            return Err(RefusalCode::EvidenceInvalid);
        }
        if self.policy_decision.authentication().is_some()
            && self.policy_decision.authentication() != self.principal_snapshot.authentication()
        {
            return Err(RefusalCode::EvidenceInvalid);
        }
        self.policy_decision.verify_decision(context, basis, fold)?;
        expected.policy_decision = self.policy_decision.clone();
        if expected != *self {
            return Err(RefusalCode::EvidenceInvalid);
        }
        Ok(())
    }

    /// Only the authority-reading protection gate can attach an evaluated
    /// profile. A caller cannot promote a bare snapshot/root into this record.
    pub(crate) fn record_ref_policies(
        &mut self,
        context: &AdmissionContext,
        basis: &PublicationBasis,
        current: &crate::CanonicalRefState,
        layout: fgit_types::RootLayoutVersion,
        fold: &TransactionFoldReport,
        review_branches: Vec<fgit_types::RefName>,
    ) -> Result<(), RefusalCode> {
        self.record_ref_policies_with_basis_root(
            context,
            basis,
            current,
            layout,
            None,
            fold,
            review_branches,
        )
    }

    pub(crate) fn record_ref_policies_with_basis_root(
        &mut self,
        context: &AdmissionContext,
        basis: &PublicationBasis,
        current: &crate::CanonicalRefState,
        layout: fgit_types::RootLayoutVersion,
        known_ref_basis_root: Option<Digest>,
        fold: &TransactionFoldReport,
        review_branches: Vec<fgit_types::RefName>,
    ) -> Result<(), RefusalCode> {
        let record = EvaluatedPolicyDecisionEvidence::evaluate_with_basis_root(
            self.policy_decision.base().clone(),
            context,
            basis,
            current,
            layout,
            known_ref_basis_root,
            fold,
            review_branches,
        )?;
        self.policy_decision = PolicyDecisionRecord::Evaluated(Box::new(record));
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn record_activated_policy(
        &mut self,
        context: &AdmissionContext,
        basis: &PublicationBasis,
        current: &crate::CanonicalRefState,
        layout: fgit_types::RootLayoutVersion,
        fold: &TransactionFoldReport,
        review_branches: Vec<fgit_types::RefName>,
        snapshot: fgit_policy::PolicySnapshot,
        publication: RefPolicyPublication,
    ) -> Result<(), RefusalCode> {
        self.record_activated_policy_at(
            context,
            basis,
            current,
            layout,
            fold,
            review_branches,
            snapshot,
            publication,
            None,
        )
    }

    #[cfg(test)]
    pub(crate) fn record_activated_policy_at(
        &mut self,
        context: &AdmissionContext,
        basis: &PublicationBasis,
        current: &crate::CanonicalRefState,
        layout: fgit_types::RootLayoutVersion,
        fold: &TransactionFoldReport,
        review_branches: Vec<fgit_types::RefName>,
        snapshot: fgit_policy::PolicySnapshot,
        publication: RefPolicyPublication,
        evaluated_at: Option<fgit_policy::PolicyInstant>,
    ) -> Result<(), RefusalCode> {
        self.record_activated_policy_at_with_teams(
            context,
            basis,
            current,
            layout,
            fold,
            review_branches,
            snapshot,
            publication,
            evaluated_at,
            None,
        )
    }

    pub(crate) fn record_activated_policy_at_with_teams(
        &mut self,
        context: &AdmissionContext,
        basis: &PublicationBasis,
        current: &crate::CanonicalRefState,
        layout: fgit_types::RootLayoutVersion,
        fold: &TransactionFoldReport,
        review_branches: Vec<fgit_types::RefName>,
        snapshot: fgit_policy::PolicySnapshot,
        publication: RefPolicyPublication,
        evaluated_at: Option<fgit_policy::PolicyInstant>,
        actor_teams: Option<std::collections::BTreeSet<fgit_policy::LabelName>>,
    ) -> Result<(), RefusalCode> {
        let profile = fgit_policy::reference_profile::classify(&snapshot)
            .map_err(|_| RefusalCode::EvidenceInvalid)?;
        if profile
            == fgit_policy::reference_profile::ReferencePolicyProfile::ReferenceTeamMembershipV1
        {
            let authentication = self
                .principal_snapshot
                .authentication()
                .ok_or(RefusalCode::EvidenceMissing)?;
            let teams = actor_teams.ok_or(RefusalCode::EvidenceMissing)?;
            let record = TeamAuthenticationPolicyDecisionEvidence::evaluate(
                self.policy_decision.base().clone(),
                context,
                basis,
                current,
                layout,
                fold,
                review_branches,
                snapshot,
                publication,
                authentication,
                teams,
            )?;
            self.policy_decision =
                PolicyDecisionRecord::TeamAuthenticationActivated(Box::new(record));
            return Ok(());
        }
        if profile == fgit_policy::reference_profile::ReferencePolicyProfile::ReferenceTimeWindowV1
        {
            let authentication = self
                .principal_snapshot
                .authentication()
                .ok_or(RefusalCode::EvidenceMissing)?;
            let evaluated_at = match evaluated_at {
                Some(instant) => instant,
                None => current_policy_instant()?,
            };
            let record = TimedAuthenticationPolicyDecisionEvidence::evaluate(
                self.policy_decision.base().clone(),
                context,
                basis,
                current,
                layout,
                fold,
                review_branches,
                snapshot,
                publication,
                authentication,
                evaluated_at,
            )?;
            self.policy_decision =
                PolicyDecisionRecord::TimedAuthenticationActivated(Box::new(record));
            return Ok(());
        }
        if profile
            == fgit_policy::reference_profile::ReferencePolicyProfile::ReferencePrincipalKindV1
        {
            let Some(AdmissionAuthentication::AgentCredential(agent)) =
                self.principal_snapshot.authentication()
            else {
                // Transport authentication and an asserted ID establish no
                // human, machine or service kind. Unknown cannot mean false.
                return Err(RefusalCode::EvidenceMissing);
            };
            let record = PrincipalKindPolicyDecisionEvidence::evaluate(
                self.policy_decision.base().clone(),
                context,
                basis,
                current,
                layout,
                fold,
                review_branches,
                snapshot,
                publication,
                agent,
            )?;
            self.policy_decision = PolicyDecisionRecord::PrincipalKindActivated(Box::new(record));
            return Ok(());
        }
        if profile
            == fgit_policy::reference_profile::ReferencePolicyProfile::ReferenceAuthenticationV1
        {
            let authentication = self
                .principal_snapshot
                .authentication()
                .ok_or(RefusalCode::EvidenceMissing)?;
            if let AdmissionAuthentication::AgentCredential(agent) = authentication {
                let record = AgentAuthenticationPolicyDecisionEvidence::evaluate(
                    self.policy_decision.base().clone(),
                    context,
                    basis,
                    current,
                    layout,
                    fold,
                    review_branches,
                    snapshot,
                    publication,
                    agent,
                )?;
                self.policy_decision =
                    PolicyDecisionRecord::AgentAuthenticationActivated(Box::new(record));
                return Ok(());
            }
            let record = AuthenticationPolicyDecisionEvidence::evaluate(
                self.policy_decision.base().clone(),
                context,
                basis,
                current,
                layout,
                fold,
                review_branches,
                snapshot,
                publication,
                authentication,
            )?;
            self.policy_decision = PolicyDecisionRecord::AuthenticationActivated(Box::new(record));
            return Ok(());
        }
        if profile == fgit_policy::reference_profile::ReferencePolicyProfile::ReferenceActorIdV1 {
            let record = ActorPolicyDecisionEvidence::evaluate(
                self.policy_decision.base().clone(),
                context,
                basis,
                current,
                layout,
                fold,
                review_branches,
                snapshot,
                publication,
            )?;
            self.policy_decision = PolicyDecisionRecord::ActorActivated(Box::new(record));
            return Ok(());
        }
        let record = ActivatedPolicyDecisionEvidence::evaluate(
            self.policy_decision.base().clone(),
            context,
            basis,
            current,
            layout,
            fold,
            review_branches,
            snapshot,
            publication,
        )?;
        self.policy_decision = PolicyDecisionRecord::Activated(Box::new(record));
        Ok(())
    }
    #[must_use]
    pub const fn invariant_evidence(&self) -> &InvariantEvidence {
        &self.invariant_evidence
    }
    #[must_use]
    pub const fn forge_event_batch(&self) -> &ForgeEventBatch {
        &self.forge_event_batch
    }
    #[must_use]
    pub const fn outbox_effect_batch(&self) -> &OutboxEffectBatch {
        &self.outbox_effect_batch
    }
    #[must_use]
    pub const fn retention_delta(&self) -> &RetentionDelta {
        &self.retention_delta
    }
}

/// Domain-pinned identity of a principal snapshot body.
pub fn principal_snapshot_id(
    body: &(impl PrincipalSnapshotIdentity + ?Sized),
) -> Result<PrincipalSnapshotId, RefusalCode> {
    body.snapshot_id()
}

/// Domain-pinned root of any immutable evidence body.
pub fn evidence_root<Body: CanonicalBody>(body: &Body) -> Result<Digest, RefusalCode> {
    let identity =
        body_id(&CryptoBodyIdentity, body).map_err(|_| RefusalCode::CanonicalFramingInvalid)?;
    Ok(Digest::new(identity.algorithm(), *identity.digest()))
}

#[cfg(test)]
mod tests {
    use fgit_authority::HeadKey;
    use fgit_chronicle::PublicationBasis;
    use fgit_codec::harness::{digest_of, head_id, tx_id};
    use fgit_codec::{RepositoryAuthorityHeadBody, decode_body, encode_body};
    use fgit_reference::effect::{FoldOutcome, FoldReport, NetEffects};
    use fgit_reference::intent::{DurabilityProfile, IdempotencyKey, TransactionRequest};
    use fgit_types::{
        GitHashAlgorithm, HeadGeneration, PolicyEpoch, PrincipalId, RegistryEpoch, SchemaFamily,
        SchemaId,
    };

    use super::*;

    pub(super) fn fixture() -> (
        AdmissionContext,
        PublicationBasis,
        TransactionRequest,
        TransactionFoldReport,
    ) {
        let tenant_id = TenantId::from_bytes([0x11; 16]);
        let repository_id = RepositoryId::from_bytes([0x22; 16]);
        let principal_id = PrincipalId::from_bytes([0x33; 16]);
        let context = AdmissionContext {
            head_key: HeadKey::new(b"evidence-fixture-head".to_vec())
                .expect("fixed bounded head key"),
            tenant_id,
            repository_id,
            principal_id,
            idempotency_key: fgit_authority::IdempotencyKey::new(b"evidence-session".to_vec())
                .expect("fixed bounded authority idempotency key"),
            object_format: GitHashAlgorithm::Sha1,
        };
        let basis = PublicationBasis::new(
            head_id(),
            RepositoryAuthorityHeadBody {
                repository_id,
                generation: HeadGeneration::FIRST,
                predecessor_head_id: None,
                decision_tail_id: None,
                latest_decision_sequence: None,
                latest_committed_rcr_id: None,
                latest_repository_sequence: None,
                ref_root: digest_of(1),
                forge_position_root: digest_of(2),
                outcome_index_root: digest_of(3),
                retention_root: digest_of(4),
                outbox_root: digest_of(5),
                configuration_root: digest_of(6),
                policy_epoch: PolicyEpoch::FIRST,
                format_registry_epoch: RegistryEpoch::FIRST,
                last_checkpoint_id: None,
            },
        );
        let request = TransactionRequest {
            tx_id: tx_id(),
            tenant: tenant_id,
            repository: repository_id,
            principal: principal_id,
            schema: SchemaId::new(SchemaFamily::from_static("evidence-fixture"), 1, 0),
            idempotency_key: IdempotencyKey::new(
                fgit_types::AsciiSlug::try_new("test", b"evidence-request")
                    .expect("fixed idempotency label"),
            ),
            canonical_request_digest: digest_of(7),
            statements: Vec::new(),
            promised_closure: std::collections::BTreeSet::default(),
            atomic: true,
            durability: DurabilityProfile::CanonicalSource,
        };
        let fold = FoldReport {
            outcome: FoldOutcome::Folded(NetEffects::default()),
            mappings: Vec::new(),
        };
        (context, basis, request, fold)
    }

    #[test]
    fn decision_bodies_are_canonical_round_trips_with_distinct_roots() {
        let (context, basis, request, fold) = fixture();
        let first = DecisionEvidenceBodies::derive(&context, &basis, &request, &fold)
            .expect("empty folded decision has complete evidence bodies");
        let second = DecisionEvidenceBodies::derive(&context, &basis, &request, &fold)
            .expect("derivation is deterministic");
        assert_eq!(first, second, "same decision derives identical body values");

        let snapshot_frame = first
            .principal_snapshot()
            .encode()
            .expect("snapshot frames");
        let policy_frame = first.policy_decision().encode().expect("policy frames");
        let invariant_frame = encode_body(first.invariant_evidence()).expect("invariant frames");
        let forge_frame = encode_body(first.forge_event_batch()).expect("forge frames");
        let outbox_frame = encode_body(first.outbox_effect_batch()).expect("outbox frames");
        let retention_frame = encode_body(first.retention_delta()).expect("retention frames");

        assert_eq!(
            PrincipalSnapshotRecord::decode(&snapshot_frame, fgit_codec::DecodeLimits::DEFAULT)
                .expect("snapshot frame decodes"),
            first.principal_snapshot().clone()
        );
        assert_eq!(
            PolicyDecisionRecord::decode(&policy_frame, fgit_codec::DecodeLimits::DEFAULT)
                .expect("policy frame decodes"),
            first.policy_decision().clone()
        );
        assert_eq!(
            decode_body::<InvariantEvidence>(&invariant_frame, fgit_codec::DecodeLimits::DEFAULT)
                .expect("invariant frame decodes"),
            first.invariant_evidence().clone()
        );
        assert_eq!(
            decode_body::<ForgeEventBatch>(&forge_frame, fgit_codec::DecodeLimits::DEFAULT)
                .expect("forge frame decodes"),
            first.forge_event_batch().clone()
        );
        assert_eq!(
            decode_body::<OutboxEffectBatch>(&outbox_frame, fgit_codec::DecodeLimits::DEFAULT)
                .expect("outbox frame decodes"),
            first.outbox_effect_batch().clone()
        );
        assert_eq!(
            decode_body::<RetentionDelta>(&retention_frame, fgit_codec::DecodeLimits::DEFAULT)
                .expect("retention frame decodes"),
            first.retention_delta().clone()
        );

        let forge_root = evidence_root(first.forge_event_batch()).expect("forge root derives");
        let outbox_root = evidence_root(first.outbox_effect_batch()).expect("outbox root derives");
        let retention_root =
            evidence_root(first.retention_delta()).expect("retention root derives");
        assert_ne!(
            forge_root, outbox_root,
            "forge and outbox domains are separate"
        );
        assert_ne!(
            forge_root, retention_root,
            "forge and retention domains are separate"
        );
        assert_ne!(
            outbox_root, retention_root,
            "outbox and retention domains are separate"
        );
    }

    #[test]
    fn aborted_fold_never_mints_commit_evidence_bodies() {
        let (context, basis, request, mut fold) = fixture();
        fold.outcome = FoldOutcome::Aborted {
            code: RefusalCode::ExpectedOldRefMismatch,
            at: fgit_reference::intent::IntentAddress {
                statement: fgit_reference::intent::StatementIndex(0),
                intent: fgit_reference::intent::IntentIndex(0),
            },
        };
        assert_eq!(
            DecisionEvidenceBodies::derive(&context, &basis, &request, &fold),
            Err(RefusalCode::ConflictingSemanticEffects),
            "a terminal refusal must use the refusal-evidence path, never a committing body set"
        );
    }

    #[test]
    fn refusal_evidence_is_a_distinct_canonical_basis_bound_body() {
        let (context, basis, request, _) = fixture();
        let first = RefusalEvidenceBodies::derive(
            &context,
            &basis,
            request.tx_id,
            RefusalCode::ExpectedOldRefMismatch,
        )
        .expect("typed refusal derives its witness");
        let second = RefusalEvidenceBodies::derive(
            &context,
            &basis,
            request.tx_id,
            RefusalCode::ExpectedOldRefMismatch,
        )
        .expect("same refusal derives the same witness");
        let different_code = RefusalEvidenceBodies::derive(
            &context,
            &basis,
            request.tx_id,
            RefusalCode::NonFastForwardRefused,
        )
        .expect("a distinct terminal code derives a distinct witness");
        let mut different_head_body = basis.body().clone();
        different_head_body.configuration_root = digest_of(8);
        let different_basis = PublicationBasis::new(
            fgit_types::RepositoryAuthorityHeadId::from_internal_object_id(
                body_id(&CryptoBodyIdentity, &different_head_body)
                    .expect("fixed authority head body identifies"),
            )
            .expect("authority-head identity has its pinned domain"),
            different_head_body,
        );
        let different_basis_witness = RefusalEvidenceBodies::derive(
            &context,
            &different_basis,
            request.tx_id,
            RefusalCode::ExpectedOldRefMismatch,
        )
        .expect("a distinct authenticated basis derives a witness");

        let frame = encode_body(first.refusal_evidence()).expect("refusal evidence frames");
        assert_eq!(
            decode_body::<RefusalEvidence>(&frame, fgit_codec::DecodeLimits::DEFAULT)
                .expect("refusal evidence frame decodes"),
            first.refusal_evidence().clone()
        );
        assert_eq!(first, second, "same refusal derivation is deterministic");
        assert_ne!(
            evidence_root(first.refusal_evidence()).expect("first refusal root"),
            evidence_root(different_code.refusal_evidence()).expect("different-code root"),
            "the supporting evidence commits the terminal refusal code"
        );
        assert_ne!(
            evidence_root(first.refusal_evidence()).expect("first refusal root"),
            evidence_root(different_basis_witness.refusal_evidence())
                .expect("different-basis root"),
            "the supporting evidence commits the exact authenticated basis"
        );
        assert_ne!(
            evidence_root(first.refusal_evidence()).expect("refusal root"),
            {
                let id = first.principal_snapshot().id().expect("snapshot root");
                Digest::new(
                    id.as_internal_object_id().algorithm(),
                    *id.as_internal_object_id().digest(),
                )
            },
            "refusal evidence uses a domain distinct from its principal witness"
        );
    }

    #[test]
    fn authenticated_decisions_replay_recorded_provenance_and_preserve_request_identity() {
        let (context, basis, request, fold) = fixture();
        let legacy = DecisionEvidenceBodies::derive(&context, &basis, &request, &fold).unwrap();
        let mut roots = vec![legacy.principal_snapshot().id().unwrap()];
        for authentication in [
            AdmissionAuthentication::OperatorAssertion,
            AdmissionAuthentication::HttpToken,
            AdmissionAuthentication::SshDeployKey,
        ] {
            let bodies = DecisionEvidenceBodies::derive_with_authentication(
                &context,
                &basis,
                &request,
                &fold,
                authentication,
            )
            .unwrap();
            bodies
                .verify_decision(&context, &basis, &request, &fold)
                .unwrap();
            assert_eq!(
                bodies.policy_decision.base().tx_id,
                legacy.policy_decision.base().tx_id
            );
            assert_eq!(
                bodies.policy_decision.base().request_digest,
                legacy.policy_decision.base().request_digest
            );
            assert_eq!(bodies.invariant_evidence, legacy.invariant_evidence);
            assert_eq!(
                bodies.policy_decision.base().principal_snapshot_id,
                bodies.principal_snapshot().id().unwrap()
            );
            assert!(!roots.contains(&bodies.principal_snapshot().id().unwrap()));
            roots.push(bodies.principal_snapshot().id().unwrap());

            let restored = DecisionEvidenceBodies::from_decoded(
                PrincipalSnapshotRecord::decode(
                    &bodies.principal_snapshot().encode().unwrap(),
                    fgit_codec::DecodeLimits::DEFAULT,
                )
                .unwrap(),
                PolicyDecisionRecord::decode(
                    &bodies.policy_decision().encode().unwrap(),
                    fgit_codec::DecodeLimits::DEFAULT,
                )
                .unwrap(),
                bodies.invariant_evidence.clone(),
                bodies.forge_event_batch.clone(),
                bodies.outbox_effect_batch.clone(),
                bodies.retention_delta.clone(),
            );
            // Readback needs only the recorded witness and its original basis;
            // it never needs the old secret or the retry's authentication.
            restored
                .verify_decision(&context, &basis, &request, &fold)
                .unwrap();
            assert_eq!(restored, bodies);

            let mut substituted = bodies.clone();
            substituted.principal_snapshot = legacy.principal_snapshot.clone();
            assert_eq!(
                substituted.verify_decision(&context, &basis, &request, &fold),
                Err(RefusalCode::EvidenceInvalid)
            );
        }
    }

    #[test]
    fn authenticated_snapshot_cannot_move_across_principal_repository_tenant_or_configuration() {
        let (context, basis, request, fold) = fixture();
        let bodies = DecisionEvidenceBodies::derive_with_authentication(
            &context,
            &basis,
            &request,
            &fold,
            AdmissionAuthentication::HttpToken,
        )
        .unwrap();
        let mut wrong_principal = context.clone();
        wrong_principal.principal_id = PrincipalId::from_bytes([0x99; 16]);
        let mut wrong_repository = context.clone();
        wrong_repository.repository_id = RepositoryId::from_bytes([0x99; 16]);
        let mut wrong_tenant = context.clone();
        wrong_tenant.tenant_id = TenantId::from_bytes([0x99; 16]);
        for wrong in [&wrong_principal, &wrong_repository, &wrong_tenant] {
            assert_eq!(
                bodies.verify_decision(wrong, &basis, &request, &fold),
                Err(RefusalCode::EvidenceInvalid)
            );
        }
        let mut changed = basis.body().clone();
        changed.configuration_root = digest_of(99);
        let changed_basis = PublicationBasis::new(basis.id(), changed);
        assert_eq!(
            bodies.verify_decision(&context, &changed_basis, &request, &fold),
            Err(RefusalCode::EvidenceInvalid)
        );
    }

    #[test]
    fn authenticated_refusal_binds_provenance_without_changing_the_terminal_transaction() {
        let (context, basis, request, _) = fixture();
        let legacy = RefusalEvidenceBodies::derive(
            &context,
            &basis,
            request.tx_id,
            RefusalCode::ProtectedRefTransitionDenied,
        )
        .unwrap();
        let authenticated = RefusalEvidenceBodies::derive_with_authentication(
            &context,
            &basis,
            request.tx_id,
            RefusalCode::ProtectedRefTransitionDenied,
            AdmissionAuthentication::HttpToken,
        )
        .unwrap();
        assert_eq!(
            authenticated.refusal_evidence.tx_id,
            legacy.refusal_evidence.tx_id
        );
        assert_eq!(
            authenticated.refusal_evidence.basis_head_id,
            legacy.refusal_evidence.basis_head_id
        );
        assert_eq!(
            authenticated.refusal_evidence.code,
            legacy.refusal_evidence.code
        );
        assert_eq!(
            authenticated.refusal_evidence.principal_snapshot_id,
            authenticated.principal_snapshot().id().unwrap()
        );
        assert_ne!(
            evidence_root(authenticated.refusal_evidence()).unwrap(),
            evidence_root(legacy.refusal_evidence()).unwrap()
        );
        assert_eq!(
            authenticated.principal_snapshot().authentication(),
            Some(AdmissionAuthentication::HttpToken)
        );
    }

    #[test]
    fn authenticated_policy_cannot_substitute_an_equally_strong_credential_method() {
        use fgit_reference::effect::FoldBasis;
        use fgit_reference::intent::{Intent, RefIntent, Statement};
        use fgit_reference::refs::ExpectedRefState;
        use fgit_types::{GitOid, GitOidSha1, MismatchPolicy, RefName, RootLayoutVersion};
        use std::collections::{BTreeMap, BTreeSet};

        let (context, basis, mut request, _) = fixture();
        let current = crate::CanonicalRefState::default();
        request.statements = vec![Statement {
            intents: vec![Intent::Ref(RefIntent::Update {
                name: RefName::try_new(b"refs/tags/authenticated").unwrap(),
                expected: ExpectedRefState::Absent,
                new: GitOid::Sha1(GitOidSha1::from_bytes([0x55; 20])),
                force: false,
            })],
            mismatch_policy: MismatchPolicy::TxnAbort,
        }];
        let fold = fgit_txn::IntentEvaluator::new().evaluate(
            FoldBasis {
                refs: current.refs(),
                forge_positions: &BTreeMap::new(),
                retention: &BTreeSet::new(),
                outbox: &BTreeMap::new(),
            },
            &request,
        );
        let policy = fgit_forge::event::protection::compile_ref_policy(
            "policy credential { rule writers { when actor.authentication >= single_factor then allow } default deny \"credential required\" }",
        ).unwrap();
        let mut bodies = DecisionEvidenceBodies::derive_with_authentication(
            &context,
            &basis,
            &request,
            &fold,
            AdmissionAuthentication::HttpToken,
        )
        .unwrap();
        for method in [
            AdmissionAuthentication::HttpToken,
            AdmissionAuthentication::SshDeployKey,
        ] {
            // Each policy body independently replays to Allow and names the
            // correct principal snapshot ID. The enclosing receipt must also
            // prove that its authentication method is the snapshot's method.
            let record = AuthenticationPolicyDecisionEvidence::evaluate(
                bodies.policy_decision.base().clone(),
                &context,
                &basis,
                &current,
                RootLayoutVersion::LegacyWholeBody,
                &fold,
                Vec::new(),
                policy.clone(),
                RefPolicyPublication::Direct,
                method,
            )
            .unwrap();
            record.replay().unwrap();
            bodies.policy_decision =
                PolicyDecisionRecord::AuthenticationActivated(Box::new(record));
            assert_eq!(
                bodies.verify_decision(&context, &basis, &request, &fold),
                if method == AdmissionAuthentication::HttpToken {
                    Ok(())
                } else {
                    Err(RefusalCode::EvidenceInvalid)
                },
            );
        }
    }
}
