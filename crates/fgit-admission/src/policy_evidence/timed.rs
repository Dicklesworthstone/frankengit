//! Exact schema 1.7: timed authentication policy decision evidence.
//!
//! Records the exact attempt-pinned `PolicyInstant` (whole Unix seconds read
//! once from the host clock at admission) alongside the authentication method
//! and compiled policy snapshot. Replaying this record uses the stored instant
//! and never re-reads the wall clock.

use super::{
    ActivatedPolicyDecisionEvidence, AdmissionAuthentication, EvaluatedPolicyDecisionEvidence,
    MAX_FRAME_BYTES, PolicyDecisionEvidence, Profile, RefPolicyEvaluation, RefPolicyPublication,
    invalid,
};
use crate::{AdmissionContext, CanonicalRefState};
use fgit_chronicle::PublicationBasis;
use fgit_codec::{CanonicalBody, CodecRefusal, Decoder, Encoder, encode_body};
use fgit_policy::{PolicyInstant, PolicySnapshot};
use fgit_txn::TransactionFoldReport;
use fgit_types::{DomainTag, RefName, RefusalCode, RootLayoutVersion, SchemaFamily};

/// Timed authentication policy receipt (schema 1.7).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TimedAuthenticationPolicyDecisionEvidence(
    pub(super) ActivatedPolicyDecisionEvidence,
    AdmissionAuthentication,
    PolicyInstant,
);

impl TimedAuthenticationPolicyDecisionEvidence {
    #[must_use]
    pub const fn authentication(&self) -> AdmissionAuthentication {
        self.1
    }

    #[must_use]
    pub const fn evaluated_at(&self) -> PolicyInstant {
        self.2
    }

    #[must_use]
    pub const fn publication(&self) -> RefPolicyPublication {
        self.0.publication()
    }

    #[must_use]
    pub const fn evaluation(&self) -> &RefPolicyEvaluation {
        self.0.evaluation()
    }

    #[must_use]
    pub const fn references(&self) -> &EvaluatedPolicyDecisionEvidence {
        self.0.references()
    }

    pub(crate) fn evaluate(
        base: PolicyDecisionEvidence,
        context: &AdmissionContext,
        basis: &PublicationBasis,
        current: &CanonicalRefState,
        layout: RootLayoutVersion,
        fold: &TransactionFoldReport,
        review_branches: Vec<RefName>,
        snapshot: PolicySnapshot,
        publication: RefPolicyPublication,
        authentication: AdmissionAuthentication,
        evaluated_at: PolicyInstant,
    ) -> Result<Self, RefusalCode> {
        if authentication.agent_provenance().is_some() || evaluated_at.seconds() == 0 {
            return Err(RefusalCode::EvidenceInvalid);
        }
        let value = Self(
            ActivatedPolicyDecisionEvidence::evaluate_for_at(
                Profile::RepositoryTimeWindowV1,
                base,
                context,
                basis,
                current,
                layout,
                fold,
                review_branches,
                snapshot,
                publication,
                Some(authentication),
                Some(evaluated_at),
            )?,
            authentication,
            evaluated_at,
        );
        let bytes = encode_body(&value).map_err(|_| RefusalCode::CanonicalFramingInvalid)?;
        if bytes.len() > MAX_FRAME_BYTES {
            return Err(RefusalCode::ResourceBudgetExceeded);
        }
        Ok(value)
    }

    pub fn replay(&self) -> Result<(), RefusalCode> {
        if self.0.evaluation().profile != Profile::RepositoryTimeWindowV1
            || self.0.authentication != Some(self.authentication())
            || self.0.evaluated_at != Some(self.evaluated_at())
            || self.authentication().agent_provenance().is_some()
            || self.evaluated_at().seconds() == 0
        {
            return Err(RefusalCode::EvidenceInvalid);
        }
        self.0.replay()
    }

    pub fn verify_provenance(
        &self,
        basis: &PublicationBasis,
        current: &CanonicalRefState,
        layout: RootLayoutVersion,
        review_branches: &[RefName],
        selected: &PolicySnapshot,
    ) -> Result<(), RefusalCode> {
        self.0
            .verify_provenance(basis, current, layout, review_branches, selected)?;
        self.replay()
    }

    pub(super) fn verify_decision(
        &self,
        context: &AdmissionContext,
        basis: &PublicationBasis,
        fold: &TransactionFoldReport,
    ) -> Result<(), RefusalCode> {
        self.0.verify_decision(context, basis, fold)?;
        self.replay()
    }
}

impl CanonicalBody for TimedAuthenticationPolicyDecisionEvidence {
    const DOMAIN: DomainTag = PolicyDecisionEvidence::DOMAIN;
    const SCHEMA_FAMILY: SchemaFamily = PolicyDecisionEvidence::SCHEMA_FAMILY;
    const SCHEMA_MAJOR: u16 = 1;
    const SCHEMA_MINOR: u16 = 7;

    fn write_payload(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        if self.0.authentication != Some(self.authentication())
            || self.0.evaluated_at != Some(self.evaluated_at())
            || self.authentication().agent_provenance().is_some()
            || self.evaluated_at().seconds() == 0
        {
            return Err(invalid("policy_decision.timed_authentication"));
        }
        self.0.write_fields(out, Profile::RepositoryTimeWindowV1)?;
        out.write_scalar(self.authentication().code_point());
        out.write_scalar(self.evaluated_at().seconds());
        Ok(())
    }

    fn read_payload(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let mut fields = ActivatedPolicyDecisionEvidence::read_fields_unverified(
            input,
            Profile::RepositoryTimeWindowV1,
        )?;
        let authentication = AdmissionAuthentication::from_code_point(
            input.read_scalar::<u64>("policy_decision.authentication")?,
        )?;
        let evaluated_at =
            PolicyInstant::from_seconds(input.read_scalar::<u64>("policy_decision.evaluated_at")?);
        if evaluated_at.seconds() == 0 {
            return Err(invalid("policy_decision.evaluated_at"));
        }
        fields.authentication = Some(authentication);
        fields.evaluated_at = Some(evaluated_at);
        let value = Self(fields, authentication, evaluated_at);
        value
            .replay()
            .map_err(|_| invalid("policy_decision.timed_authentication_replay"))?;
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::{DecisionEvidenceBodies, PolicyDecisionRecord};
    use fgit_codec::{DecodeLimits, read_frame_header};
    use fgit_types::{GitHashAlgorithm, GitOid, GitOidSha1, GitOidSha256};

    const MFA_WINDOW_POLICY: &str = r#"policy mfa_window {
      aggregate unix-seconds
      rule allow_mfa_in_window {
        when actor.authentication >= multi_factor
             and aggregate.unix-seconds >= 1700000000
             and aggregate.unix-seconds < 1800000000
        then allow
      }
      default deny "mfa and live window required"
    }"#;

    const OTHER_WINDOW_POLICY: &str = r#"policy other_window {
      aggregate unix-seconds
      rule allow_wider_window {
        when actor.authentication >= multi_factor
             and aggregate.unix-seconds >= 1600000000
             and aggregate.unix-seconds < 1900000000
        then allow
      }
      default deny "wider window"
    }"#;

    #[test]
    fn timed_mfa_policy_decision_replays_stored_instant_and_detects_snapshot_substitution() {
        let selected =
            fgit_forge::event::protection::compile_ref_policy(MFA_WINDOW_POLICY).unwrap();
        let other = fgit_forge::event::protection::compile_ref_policy(OTHER_WINDOW_POLICY).unwrap();
        for algorithm in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let oid = match algorithm {
                GitHashAlgorithm::Sha1 => GitOid::Sha1(GitOidSha1::from_bytes([0x22; 20])),
                GitHashAlgorithm::Sha256 => GitOid::Sha256(GitOidSha256::from_bytes([0x22; 32])),
            };
            let (context, basis, current, request, fold) = super::super::tests::folded(
                algorithm,
                RefName::try_new(b"refs/heads/release").unwrap(),
                RefName::try_new(b"refs/heads/main").unwrap(),
                None,
                Some(oid),
            );
            let live_instant = PolicyInstant::from_seconds(1_750_000_000);

            // Token-only (SingleFactor) inside window -> refused!
            let mut token_bodies = DecisionEvidenceBodies::derive_with_authentication(
                &context,
                &basis,
                &request,
                &fold,
                AdmissionAuthentication::HttpToken,
            )
            .unwrap();
            assert_eq!(
                token_bodies.record_activated_policy_at(
                    &context,
                    &basis,
                    &current,
                    RootLayoutVersion::LegacyWholeBody,
                    &fold,
                    Vec::new(),
                    selected.clone(),
                    RefPolicyPublication::Direct,
                    Some(live_instant),
                ),
                Err(RefusalCode::ProtectedRefTransitionDenied)
            );

            // MFA outside window -> refused!
            let mut expired_bodies = DecisionEvidenceBodies::derive_with_authentication(
                &context,
                &basis,
                &request,
                &fold,
                AdmissionAuthentication::HttpMultiFactor,
            )
            .unwrap();
            assert_eq!(
                expired_bodies.record_activated_policy_at(
                    &context,
                    &basis,
                    &current,
                    RootLayoutVersion::LegacyWholeBody,
                    &fold,
                    Vec::new(),
                    selected.clone(),
                    RefPolicyPublication::Direct,
                    Some(PolicyInstant::from_seconds(1_850_000_000)),
                ),
                Err(RefusalCode::ProtectedRefTransitionDenied)
            );

            // MFA inside window -> admitted with schema 1.7 carrying snapshot ID and instant!
            let mut bodies = DecisionEvidenceBodies::derive_with_authentication(
                &context,
                &basis,
                &request,
                &fold,
                AdmissionAuthentication::HttpMultiFactor,
            )
            .unwrap();
            bodies
                .record_activated_policy_at(
                    &context,
                    &basis,
                    &current,
                    RootLayoutVersion::LegacyWholeBody,
                    &fold,
                    Vec::new(),
                    selected.clone(),
                    RefPolicyPublication::Direct,
                    Some(live_instant),
                )
                .unwrap();
            let PolicyDecisionRecord::TimedAuthenticationActivated(record) =
                bodies.policy_decision()
            else {
                panic!("expected TimedAuthenticationActivated");
            };
            assert_eq!(
                record.authentication(),
                AdmissionAuthentication::HttpMultiFactor
            );
            assert_eq!(record.evaluated_at(), live_instant);
            assert_eq!(record.evaluation().snapshot_id(), selected.id());
            assert_eq!(
                bodies.policy_decision().activated_snapshot_id(),
                Some(selected.id())
            );
            assert_eq!(bodies.policy_decision().evaluated_at(), Some(live_instant));

            // Provenance matches exact snapshot and rejects substituted snapshot.
            record
                .verify_provenance(
                    &basis,
                    &current,
                    RootLayoutVersion::LegacyWholeBody,
                    &[],
                    &selected,
                )
                .unwrap();
            assert_eq!(
                record.verify_provenance(
                    &basis,
                    &current,
                    RootLayoutVersion::LegacyWholeBody,
                    &[],
                    &other,
                ),
                Err(RefusalCode::EvidenceInvalid)
            );

            // Round-trip encode/decode verifies schema minor 7 and replay using stored instant.
            let frame = bodies.policy_decision().encode().unwrap();
            assert_eq!(
                read_frame_header(&frame, DecodeLimits::DEFAULT)
                    .unwrap()
                    .0
                    .schema
                    .minor(),
                7
            );
            let decoded = PolicyDecisionRecord::decode(&frame, DecodeLimits::DEFAULT).unwrap();
            assert_eq!(&decoded, bodies.policy_decision());
            bodies
                .verify_decision(&context, &basis, &request, &fold)
                .unwrap();

            // Tampering evaluated_at to an instant outside the window fails replay during decode!
            let mut tampered = frame.clone();
            let end = tampered.len();
            tampered[end - 8..].copy_from_slice(&1_850_000_000_u64.to_be_bytes());
            assert!(PolicyDecisionRecord::decode(&tampered, DecodeLimits::DEFAULT).is_err());
        }
    }
}
