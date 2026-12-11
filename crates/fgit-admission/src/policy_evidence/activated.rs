//! Exact schema 1.2: the authority-selected repository DSL and its decision.
use std::collections::BTreeSet;

use super::{
    AdmissionAuthentication, EvaluatedPolicyDecisionEvidence, MAX_FRAME_BYTES, MAX_SNAPSHOT_BYTES,
    MAX_TRACE_BYTES, PolicyDecisionEvidence, Profile, RefPolicyEvaluation, bound, invalid,
};
use crate::{AdmissionContext, CanonicalRefState};
use fgit_chronicle::PublicationBasis;
use fgit_codec::{
    CanonicalBody, CodecRefusal, DecodeLimits, Decoder, Encoder, decode_body, encode_body,
};
use fgit_policy::{Decision, LabelName, PolicyInstant, PolicySnapshot, PolicySnapshotId};
use fgit_txn::TransactionFoldReport;
use fgit_types::{DomainTag, RefName, RefusalCode, RootLayoutVersion, SchemaFamily};

/// The review gate is different for direct writes and native merges. Both
/// evaluate the same activated repository policy over their exact ref effects.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RefPolicyPublication {
    Direct,
    NativeMerge,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActivatedPolicyDecisionEvidence {
    pub(super) references: EvaluatedPolicyDecisionEvidence,
    publication: RefPolicyPublication,
    evaluation: RefPolicyEvaluation,
    pub(super) authentication: Option<AdmissionAuthentication>,
    pub(super) evaluated_at: Option<PolicyInstant>,
    pub(super) actor_teams: Option<BTreeSet<LabelName>>,
}
impl ActivatedPolicyDecisionEvidence {
    #[must_use]
    pub const fn publication(&self) -> RefPolicyPublication {
        self.publication
    }
    #[must_use]
    pub const fn evaluation(&self) -> &RefPolicyEvaluation {
        &self.evaluation
    }
    #[must_use]
    pub const fn references(&self) -> &EvaluatedPolicyDecisionEvidence {
        &self.references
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
    ) -> Result<Self, RefusalCode> {
        let value = Self::evaluate_for(
            Profile::RepositoryRefV1,
            base,
            context,
            basis,
            current,
            layout,
            fold,
            review_branches,
            snapshot,
            publication,
            None,
        )?;
        let bytes = encode_body(&value).map_err(|_| RefusalCode::CanonicalFramingInvalid)?;
        if bytes.len() > MAX_FRAME_BYTES {
            return Err(RefusalCode::ResourceBudgetExceeded);
        }
        Ok(value)
    }

    pub(super) fn evaluate_for(
        profile: Profile,
        base: PolicyDecisionEvidence,
        context: &AdmissionContext,
        basis: &PublicationBasis,
        current: &CanonicalRefState,
        layout: RootLayoutVersion,
        fold: &TransactionFoldReport,
        review_branches: Vec<RefName>,
        snapshot: PolicySnapshot,
        publication: RefPolicyPublication,
        authentication: Option<AdmissionAuthentication>,
    ) -> Result<Self, RefusalCode> {
        Self::evaluate_for_at(
            profile,
            base,
            context,
            basis,
            current,
            layout,
            fold,
            review_branches,
            snapshot,
            publication,
            authentication,
            None,
        )
    }

    pub(super) fn evaluate_for_at(
        profile: Profile,
        base: PolicyDecisionEvidence,
        context: &AdmissionContext,
        basis: &PublicationBasis,
        current: &CanonicalRefState,
        layout: RootLayoutVersion,
        fold: &TransactionFoldReport,
        review_branches: Vec<RefName>,
        snapshot: PolicySnapshot,
        publication: RefPolicyPublication,
        authentication: Option<AdmissionAuthentication>,
        evaluated_at: Option<PolicyInstant>,
    ) -> Result<Self, RefusalCode> {
        Self::evaluate_for_at_with_teams(
            profile,
            base,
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
            None,
        )
    }

    pub(super) fn evaluate_for_at_with_teams(
        profile: Profile,
        base: PolicyDecisionEvidence,
        context: &AdmissionContext,
        basis: &PublicationBasis,
        current: &CanonicalRefState,
        layout: RootLayoutVersion,
        fold: &TransactionFoldReport,
        review_branches: Vec<RefName>,
        snapshot: PolicySnapshot,
        publication: RefPolicyPublication,
        authentication: Option<AdmissionAuthentication>,
        evaluated_at: Option<PolicyInstant>,
        actor_teams: Option<BTreeSet<LabelName>>,
    ) -> Result<Self, RefusalCode> {
        let references = EvaluatedPolicyDecisionEvidence::evaluate(
            base,
            context,
            basis,
            current,
            layout,
            fold,
            match publication {
                RefPolicyPublication::Direct => review_branches,
                RefPolicyPublication::NativeMerge => Vec::new(),
            },
        )?;
        let evaluation = RefPolicyEvaluation::evaluate_with_authentication_at_and_teams(
            profile,
            snapshot,
            references.principal,
            references.base.principal_snapshot_id,
            references.subjects(profile)?,
            authentication,
            evaluated_at,
            actor_teams.as_ref(),
        )?;
        let value = Self {
            references,
            publication,
            evaluation,
            authentication,
            evaluated_at,
            actor_teams,
        };
        value.verify_decision(context, basis, fold)?;
        Ok(value)
    }

    pub fn replay(&self) -> Result<(), RefusalCode> {
        self.references.replay()?;
        if !matches!(
            (
                self.evaluation.profile,
                self.authentication,
                self.evaluated_at,
                self.actor_teams.is_some()
            ),
            (
                Profile::RepositoryRefV1 | Profile::RepositoryActorIdV1,
                None,
                None,
                false
            ) | (Profile::RepositoryAuthenticationV1, Some(_), None, false)
                | (
                    Profile::RepositoryPrincipalKindV1,
                    Some(AdmissionAuthentication::AgentCredential(_)),
                    None,
                    false
                )
                | (Profile::RepositoryTimeWindowV1, Some(_), Some(_), false)
                | (Profile::RepositoryTeamMembershipV1, Some(_), None, true)
        ) || (self.publication == RefPolicyPublication::NativeMerge
            && !self.references.review_branches.is_empty())
        {
            return Err(RefusalCode::EvidenceInvalid);
        }
        let actual = RefPolicyEvaluation::evaluate_with_authentication_at_and_teams(
            self.evaluation.profile,
            self.evaluation.snapshot.clone(),
            self.references.principal,
            self.references.base.principal_snapshot_id,
            self.references.subjects(self.evaluation.profile)?,
            self.authentication,
            self.evaluated_at,
            self.actor_teams.as_ref(),
        )?;
        if actual != self.evaluation {
            return Err(RefusalCode::EvidenceInvalid);
        }
        Ok(())
    }

    /// A self-consistent allowing snapshot is insufficient: it must be the
    /// exact snapshot selected by the original authenticated forge frontier.
    pub fn verify_provenance(
        &self,
        basis: &PublicationBasis,
        current: &CanonicalRefState,
        layout: RootLayoutVersion,
        review_branches: &[RefName],
        selected: &PolicySnapshot,
    ) -> Result<(), RefusalCode> {
        if selected != &self.evaluation.snapshot {
            return Err(RefusalCode::EvidenceInvalid);
        }
        self.references.verify_provenance(
            basis,
            current,
            layout,
            match self.publication {
                RefPolicyPublication::Direct => review_branches,
                RefPolicyPublication::NativeMerge => &[],
            },
        )?;
        self.replay()
    }

    pub(super) fn verify_decision(
        &self,
        context: &AdmissionContext,
        basis: &PublicationBasis,
        fold: &TransactionFoldReport,
    ) -> Result<(), RefusalCode> {
        self.references.verify_decision(context, basis, fold)?;
        if self.publication == RefPolicyPublication::NativeMerge {
            let effects = fold.effects().ok_or(RefusalCode::EvidenceInvalid)?;
            let target = native_merge_target(&effects.forge)?;
            if self.references.inputs.len() != 1
                || self.references.inputs[0].name() != target
                || self.references.inputs[0].next.is_none()
            {
                return Err(RefusalCode::EvidenceInvalid);
            }
        }
        self.replay()
    }
}

/// Retain the ordinary one-PR normal form, or accept precisely one additional
/// queue stream with its two same-target lifecycle meanings. Native admission
/// separately binds those meanings to the exact formed/merged/landed payloads
/// and sealed guards; unrelated metadata can never borrow merge authorization.
fn native_merge_target(
    forge: &std::collections::BTreeMap<
        fgit_reference::intent::ForgeStreamId,
        Vec<fgit_reference::intent::ForgeEventKind>,
    >,
) -> Result<&RefName, RefusalCode> {
    use fgit_reference::intent::ForgeEventKind;
    let mut merged = None;
    let mut queued = None;
    for (stream, events) in forge {
        match events.as_slice() {
            [
                ForgeEventKind::PullRequestMerged {
                    pull_request,
                    target,
                },
            ] if stream.label() == pull_request.label() && merged.is_none() => {
                merged = Some(target);
            }
            [
                first @ ForgeEventKind::MergeQueueChanged { queue, target },
                second,
            ] if stream.label() == queue.label() && first == second && queued.is_none() => {
                queued = Some(target);
            }
            _ => return Err(RefusalCode::EvidenceInvalid),
        }
    }
    let target = merged.ok_or(RefusalCode::EvidenceInvalid)?;
    if queued.is_some_and(|queue_target| queue_target != target) {
        return Err(RefusalCode::EvidenceInvalid);
    }
    Ok(target)
}

#[cfg(test)]
mod merge_shape_tests {
    use super::*;
    use fgit_reference::intent::{ForgeEntityId, ForgeEventKind, ForgeStreamId};
    use fgit_types::AsciiSlug;
    use std::collections::BTreeMap;

    #[test]
    fn native_policy_accepts_only_one_merge_and_its_exact_same_target_queue_pair() {
        let target = RefName::try_new(b"refs/heads/main").unwrap();
        let pull = ForgeEntityId::new(AsciiSlug::from_static("pull-request/1"));
        let queue = ForgeEntityId::new(AsciiSlug::from_static("queue/1"));
        let merged = ForgeEventKind::PullRequestMerged {
            pull_request: pull,
            target: target.clone(),
        };
        let changed = ForgeEventKind::MergeQueueChanged {
            queue,
            target: target.clone(),
        };
        let single = BTreeMap::from([(ForgeStreamId::new(pull.label()), vec![merged.clone()])]);
        assert_eq!(native_merge_target(&single), Ok(&target));
        let mut landing = single;
        landing.insert(
            ForgeStreamId::new(queue.label()),
            vec![changed.clone(), changed.clone()],
        );
        assert_eq!(native_merge_target(&landing), Ok(&target));
        for change in 0..7 {
            let mut invalid = landing.clone();
            match change {
                0 => {
                    invalid
                        .get_mut(&ForgeStreamId::new(queue.label()))
                        .unwrap()
                        .pop();
                }
                1 => {
                    invalid
                        .get_mut(&ForgeStreamId::new(queue.label()))
                        .unwrap()
                        .push(changed.clone());
                }
                2 => {
                    invalid.insert(
                        ForgeStreamId::new(queue.label()),
                        vec![
                            ForgeEventKind::MergeQueueChanged {
                                queue,
                                target: RefName::try_new(b"refs/heads/other").unwrap(),
                            },
                            changed.clone(),
                        ],
                    );
                }
                3 => {
                    invalid.insert(
                        ForgeStreamId::new(AsciiSlug::from_static("pull-request/2")),
                        vec![merged.clone()],
                    );
                }
                4 => {
                    invalid.remove(&ForgeStreamId::new(queue.label()));
                    invalid.insert(
                        ForgeStreamId::new(AsciiSlug::from_static("queue/2")),
                        vec![changed.clone(), changed.clone()],
                    );
                }
                5 => {
                    invalid.remove(&ForgeStreamId::new(pull.label()));
                }
                _ => {
                    let other = ForgeEntityId::new(AsciiSlug::from_static("queue/2"));
                    invalid.insert(
                        ForgeStreamId::new(other.label()),
                        vec![
                            ForgeEventKind::MergeQueueChanged {
                                queue: other,
                                target: target.clone(),
                            },
                            ForgeEventKind::MergeQueueChanged {
                                queue: other,
                                target: target.clone(),
                            },
                        ],
                    );
                }
            }
            assert_eq!(
                native_merge_target(&invalid),
                Err(RefusalCode::EvidenceInvalid)
            );
        }
    }
}

impl ActivatedPolicyDecisionEvidence {
    pub(super) fn write_fields(
        &self,
        out: &mut Encoder,
        profile: Profile,
    ) -> Result<(), CodecRefusal> {
        if self.evaluation.profile != profile
            || !profile.accepts(&self.evaluation.snapshot)
            || matches!(
                profile,
                Profile::RepositoryAuthenticationV1
                    | Profile::RepositoryPrincipalKindV1
                    | Profile::RepositoryTimeWindowV1
                    | Profile::RepositoryTeamMembershipV1
            ) != self.authentication.is_some()
            || (profile == Profile::RepositoryTimeWindowV1) != self.evaluated_at.is_some()
            || (profile == Profile::RepositoryTeamMembershipV1) != self.actor_teams.is_some()
        {
            return Err(invalid("policy_decision.activated_profile"));
        }
        let references = encode_body(&self.references)?;
        bound(
            "policy_decision.references",
            references.len(),
            MAX_FRAME_BYTES,
        )?;
        out.write_bytes("policy_decision.references", &references)?;
        out.write_raw_byte(match self.publication {
            RefPolicyPublication::Direct => 1,
            RefPolicyPublication::NativeMerge => 2,
        });
        out.write_internal_object_id(self.evaluation.snapshot_id().as_internal_object_id())?;
        let frame = self.evaluation.snapshot.encode()?;
        bound("policy_decision.snapshot", frame.len(), MAX_SNAPSHOT_BYTES)?;
        out.write_bytes("policy_decision.snapshot", &frame)?;
        out.write_raw_byte(self.evaluation.decision.code_point());
        bound(
            "policy_decision.trace",
            self.evaluation.trace.len(),
            MAX_TRACE_BYTES,
        )?;
        out.write_text("policy_decision.trace", &self.evaluation.trace)
    }

    pub(super) fn read_fields(
        input: &mut Decoder<'_>,
        profile: Profile,
        authentication: Option<AdmissionAuthentication>,
    ) -> Result<Self, CodecRefusal> {
        let mut value = Self::read_fields_unverified(input, profile)?;
        value.authentication = authentication;
        value
            .replay()
            .map_err(|_| invalid("policy_decision.activated_replay"))?;
        Ok(value)
    }

    // Schema 1.4 appends authentication to these historical fields. Its reader
    // must consume that suffix before replay; no unchecked value escapes the
    // exact-version CanonicalBody decoder.
    pub(super) fn read_fields_unverified(
        input: &mut Decoder<'_>,
        profile: Profile,
    ) -> Result<Self, CodecRefusal> {
        let frame = input.read_bytes("policy_decision.references")?;
        bound("policy_decision.references", frame.len(), MAX_FRAME_BYTES)?;
        let mut limits = input.limits();
        limits.depth = limits.depth.saturating_sub(1);
        let references = decode_body::<EvaluatedPolicyDecisionEvidence>(frame, limits)?;
        if encode_body(&references)? != frame {
            return Err(invalid("policy_decision.references"));
        }
        let publication = match input.read_raw_byte("policy_decision.publication")? {
            1 => RefPolicyPublication::Direct,
            2 => RefPolicyPublication::NativeMerge,
            _ => return Err(invalid("policy_decision.publication")),
        };
        let id = PolicySnapshotId::from_internal_object_id(input.read_internal_object_id()?)?;
        let frame = input.read_bytes("policy_decision.snapshot")?;
        bound("policy_decision.snapshot", frame.len(), MAX_SNAPSHOT_BYTES)?;
        let snapshot = PolicySnapshot::decode(
            frame,
            DecodeLimits {
                frame_bytes: (MAX_SNAPSHOT_BYTES as u64).min(limits.frame_bytes),
                // Canonical framing counts the complete snapshot payload as
                // one byte string; replay independently bounds its literals.
                byte_string_bytes: (MAX_SNAPSHOT_BYTES as u64).min(limits.byte_string_bytes),
                elements: 4096.min(limits.elements),
                depth: 32.min(limits.depth),
            },
        )?;
        if snapshot.id() != id || snapshot.encode()? != frame {
            return Err(invalid("policy_decision.snapshot_identity"));
        }
        let decision = Decision::from_code_point(input.read_raw_byte("policy_decision.verdict")?)
            .ok_or_else(|| invalid("policy_decision.verdict"))?;
        let trace = input.read_text("policy_decision.trace")?;
        bound("policy_decision.trace", trace.len(), MAX_TRACE_BYTES)?;
        Ok(Self {
            references,
            publication,
            evaluation: RefPolicyEvaluation {
                profile,
                snapshot,
                decision,
                trace: trace.to_owned(),
            },
            authentication: None,
            evaluated_at: None,
            actor_teams: None,
        })
    }
}

impl CanonicalBody for ActivatedPolicyDecisionEvidence {
    const DOMAIN: DomainTag = PolicyDecisionEvidence::DOMAIN;
    const SCHEMA_FAMILY: SchemaFamily = PolicyDecisionEvidence::SCHEMA_FAMILY;
    const SCHEMA_MAJOR: u16 = 1;
    const SCHEMA_MINOR: u16 = 2;

    fn write_payload(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.write_fields(out, Profile::RepositoryRefV1)
    }
    fn read_payload(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        Self::read_fields(input, Profile::RepositoryRefV1, None)
    }
}
