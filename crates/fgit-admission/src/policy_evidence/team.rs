//! Exact schema 1.8: team-membership authentication policy decision evidence.
//!
//! Records the authenticated principal's exact canonical team labels observed at
//! the deciding `PublicationBasis`, alongside the authentication method and
//! compiled policy snapshot. Replaying this record uses the stored team set and
//! never consults mutable current org/team state.

use std::collections::BTreeSet;

use super::{
    ActivatedPolicyDecisionEvidence, AdmissionAuthentication, EvaluatedPolicyDecisionEvidence,
    MAX_FRAME_BYTES, PolicyDecisionEvidence, Profile, RefPolicyEvaluation, RefPolicyPublication,
    invalid, read_bounded_sequence,
};
use crate::{AdmissionContext, CanonicalRefState};
use fgit_chronicle::PublicationBasis;
use fgit_codec::{CanonicalBody, CodecRefusal, Decoder, Encoder, encode_body};
use fgit_policy::{LabelName, PolicySnapshot, reference_profile::MAX_TEAM_LABELS};
use fgit_txn::TransactionFoldReport;
use fgit_types::{DomainTag, RefName, RefusalCode, RootLayoutVersion, SchemaFamily};

/// Team-membership authentication policy receipt (schema 1.8).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TeamAuthenticationPolicyDecisionEvidence(
    pub(super) ActivatedPolicyDecisionEvidence,
    AdmissionAuthentication,
    BTreeSet<LabelName>,
);

impl TeamAuthenticationPolicyDecisionEvidence {
    #[must_use]
    pub const fn authentication(&self) -> AdmissionAuthentication {
        self.1
    }

    #[must_use]
    pub const fn actor_teams(&self) -> &BTreeSet<LabelName> {
        &self.2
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
        actor_teams: BTreeSet<LabelName>,
    ) -> Result<Self, RefusalCode> {
        if authentication.agent_provenance().is_some() {
            return Err(RefusalCode::EvidenceInvalid);
        }
        if actor_teams.len() > MAX_TEAM_LABELS {
            return Err(RefusalCode::ResourceBudgetExceeded);
        }
        let value = Self(
            ActivatedPolicyDecisionEvidence::evaluate_for_at_with_teams(
                Profile::RepositoryTeamMembershipV1,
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
                None,
                Some(actor_teams.clone()),
            )?,
            authentication,
            actor_teams,
        );
        let bytes = encode_body(&value).map_err(|_| RefusalCode::CanonicalFramingInvalid)?;
        if bytes.len() > MAX_FRAME_BYTES {
            return Err(RefusalCode::ResourceBudgetExceeded);
        }
        Ok(value)
    }

    pub fn replay(&self) -> Result<(), RefusalCode> {
        if self.0.evaluation().profile != Profile::RepositoryTeamMembershipV1
            || self.0.authentication != Some(self.authentication())
            || self.0.evaluated_at.is_some()
            || self.0.actor_teams.as_ref() != Some(self.actor_teams())
            || self.authentication().agent_provenance().is_some()
            || self.actor_teams().len() > MAX_TEAM_LABELS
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
        expected_teams: &BTreeSet<LabelName>,
    ) -> Result<(), RefusalCode> {
        if self.actor_teams() != expected_teams {
            return Err(RefusalCode::EvidenceInvalid);
        }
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

impl CanonicalBody for TeamAuthenticationPolicyDecisionEvidence {
    const DOMAIN: DomainTag = PolicyDecisionEvidence::DOMAIN;
    const SCHEMA_FAMILY: SchemaFamily = PolicyDecisionEvidence::SCHEMA_FAMILY;
    const SCHEMA_MAJOR: u16 = 1;
    const SCHEMA_MINOR: u16 = 8;

    fn write_payload(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        if self.0.authentication != Some(self.authentication())
            || self.0.evaluated_at.is_some()
            || self.0.actor_teams.as_ref() != Some(self.actor_teams())
            || self.authentication().agent_provenance().is_some()
            || self.actor_teams().len() > MAX_TEAM_LABELS
        {
            return Err(invalid("policy_decision.team_authentication"));
        }
        self.0
            .write_fields(out, Profile::RepositoryTeamMembershipV1)?;
        out.write_scalar(self.authentication().code_point());
        let teams: Vec<LabelName> = self.actor_teams().iter().copied().collect();
        out.write_sequence("policy_decision.actor_teams", &teams, |out, label| {
            out.write_text("policy_decision.actor_team", label.as_str())
        })
    }

    fn read_payload(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let mut fields = ActivatedPolicyDecisionEvidence::read_fields_unverified(
            input,
            Profile::RepositoryTeamMembershipV1,
        )?;
        let authentication = AdmissionAuthentication::from_code_point(
            input.read_scalar::<u64>("policy_decision.authentication")?,
        )?;
        let raw_teams = read_bounded_sequence(
            input,
            "policy_decision.actor_teams",
            MAX_TEAM_LABELS,
            |input| {
                let text = input.read_text("policy_decision.actor_team")?;
                LabelName::try_new(text.as_bytes())
                    .map_err(|_| invalid("policy_decision.actor_team"))
            },
        )?;
        if !raw_teams.windows(2).all(|pair| pair[0] < pair[1]) {
            return Err(invalid("policy_decision.actor_teams_order"));
        }
        let actor_teams: BTreeSet<LabelName> = raw_teams.into_iter().collect();
        fields.authentication = Some(authentication);
        fields.actor_teams = Some(actor_teams.clone());
        let value = Self(fields, authentication, actor_teams);
        value
            .replay()
            .map_err(|_| invalid("policy_decision.team_authentication_replay"))?;
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::{DecisionEvidenceBodies, PolicyDecisionRecord};
    use fgit_codec::{DecodeLimits, read_frame_header};
    use fgit_types::{GitHashAlgorithm, GitOid, GitOidSha1, GitOidSha256};

    const TEAM_POLICY: &str = r#"policy team_gate {
      rule allow_maintainers {
        when actor.authentication >= single_factor
             and actor.teams contains acme/maintainers
        then allow
      }
      default deny "acme/maintainers team required"
    }"#;

    const OTHER_TEAM_POLICY: &str = r#"policy other_team_gate {
      rule allow_release {
        when actor.authentication >= single_factor
             and actor.teams contains acme/release
        then allow
      }
      default deny "acme/release team required"
    }"#;

    #[test]
    fn team_membership_policy_decision_replays_stored_teams_and_detects_tampering() {
        let selected = fgit_forge::event::protection::compile_ref_policy(TEAM_POLICY).unwrap();
        let other = fgit_forge::event::protection::compile_ref_policy(OTHER_TEAM_POLICY).unwrap();
        let maintainers = LabelName::from_static("acme/maintainers");
        let contributors = LabelName::from_static("acme/contributors");
        let empty = BTreeSet::new();
        let member = BTreeSet::from([contributors, maintainers]);
        let wrong_member = BTreeSet::from([contributors]);

        for algorithm in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let oid = match algorithm {
                GitHashAlgorithm::Sha1 => GitOid::Sha1(GitOidSha1::from_bytes([0x44; 20])),
                GitHashAlgorithm::Sha256 => GitOid::Sha256(GitOidSha256::from_bytes([0x44; 32])),
            };
            let (context, basis, current, request, fold) = super::super::tests::folded(
                algorithm,
                RefName::try_new(b"refs/heads/release").unwrap(),
                RefName::try_new(b"refs/heads/main").unwrap(),
                None,
                Some(oid),
            );

            // Non-member with HTTP token -> refused.
            let mut non_member = DecisionEvidenceBodies::derive_with_authentication(
                &context,
                &basis,
                &request,
                &fold,
                AdmissionAuthentication::HttpToken,
            )
            .unwrap();
            assert_eq!(
                non_member.record_activated_policy_at_with_teams(
                    &context,
                    &basis,
                    &current,
                    RootLayoutVersion::LegacyWholeBody,
                    &fold,
                    Vec::new(),
                    selected.clone(),
                    RefPolicyPublication::Direct,
                    None,
                    Some(wrong_member.clone()),
                ),
                Err(RefusalCode::ProtectedRefTransitionDenied)
            );

            // Member with operator assertion (AuthenticationStrength::None) -> refused.
            let mut op_member = DecisionEvidenceBodies::derive_with_authentication(
                &context,
                &basis,
                &request,
                &fold,
                AdmissionAuthentication::OperatorAssertion,
            )
            .unwrap();
            assert_eq!(
                op_member.record_activated_policy_at_with_teams(
                    &context,
                    &basis,
                    &current,
                    RootLayoutVersion::LegacyWholeBody,
                    &fold,
                    Vec::new(),
                    selected.clone(),
                    RefPolicyPublication::Direct,
                    None,
                    Some(member.clone()),
                ),
                Err(RefusalCode::ProtectedRefTransitionDenied)
            );

            // Member with HTTP token -> admitted with schema 1.8 carrying exact team set.
            let mut bodies = DecisionEvidenceBodies::derive_with_authentication(
                &context,
                &basis,
                &request,
                &fold,
                AdmissionAuthentication::HttpToken,
            )
            .unwrap();
            bodies
                .record_activated_policy_at_with_teams(
                    &context,
                    &basis,
                    &current,
                    RootLayoutVersion::LegacyWholeBody,
                    &fold,
                    Vec::new(),
                    selected.clone(),
                    RefPolicyPublication::Direct,
                    None,
                    Some(member.clone()),
                )
                .unwrap();
            let PolicyDecisionRecord::TeamAuthenticationActivated(record) =
                bodies.policy_decision()
            else {
                panic!("expected TeamAuthenticationActivated");
            };
            assert_eq!(record.authentication(), AdmissionAuthentication::HttpToken);
            assert_eq!(record.actor_teams(), &member);
            assert_eq!(bodies.policy_decision().actor_teams(), Some(&member));
            assert_eq!(
                bodies.policy_decision().profile_name(),
                "reference_team_membership_v1"
            );

            // Provenance checks exact snapshot AND exact canonical teams.
            record
                .verify_provenance(
                    &basis,
                    &current,
                    RootLayoutVersion::LegacyWholeBody,
                    &[],
                    &selected,
                    &member,
                )
                .unwrap();
            assert_eq!(
                record.verify_provenance(
                    &basis,
                    &current,
                    RootLayoutVersion::LegacyWholeBody,
                    &[],
                    &other,
                    &member,
                ),
                Err(RefusalCode::EvidenceInvalid)
            );
            assert_eq!(
                record.verify_provenance(
                    &basis,
                    &current,
                    RootLayoutVersion::LegacyWholeBody,
                    &[],
                    &selected,
                    &empty,
                ),
                Err(RefusalCode::EvidenceInvalid)
            );

            // Round-trip encode/decode verifies schema minor 8 and replay.
            let frame = bodies.policy_decision().encode().unwrap();
            assert_eq!(
                read_frame_header(&frame, DecodeLimits::DEFAULT)
                    .unwrap()
                    .0
                    .schema
                    .minor(),
                8
            );
            let decoded = PolicyDecisionRecord::decode(&frame, DecodeLimits::DEFAULT).unwrap();
            assert_eq!(&decoded, bodies.policy_decision());
            bodies
                .verify_decision(&context, &basis, &request, &fold)
                .unwrap();
        }
    }
}
