//! The closed factual profile for canonically activated repository ref policy.
//!
//! Admission knows native ref names, scopes and create/delete/update shape. It
//! additionally binds explicit authentication provenance when supplied by the
//! admission owner. It does not thereby know ancestry, accepted evidence,
//! aggregates or force intent. Inspect every predicate before activation, even
//! an unreachable arm: absence is not a false fact an author may negate.

use crate::program::{MAX_SET_ELEMENTS, MAX_TEXT_LITERAL_LEN, Predicate, Selector};
use crate::{
    AuthenticationStrength, LabelName, PolicyEvaluation, PolicyInputRefusal, PolicyInstant,
    PolicySnapshot, RefUpdateFact, RefUpdateKind,
};
use fgit_types::PrincipalId;
use std::collections::BTreeSet;

/// Maximum canonical team labels supplied to one `ReferenceTeamMembershipV1` evaluation.
pub const MAX_TEAM_LABELS: usize = 64;

/// The sole declared aggregate admitted by [`ReferencePolicyProfile::ReferenceTimeWindowV1`]:
/// whole Unix seconds pinned once from the host clock at the deciding attempt and
/// recorded inside the RCR policy decision evidence for deterministic replay.
pub const UNIX_SECONDS_AGGREGATE: &str = "unix-seconds";

pub const MAX_REFERENCE_POLICY_BYTES: usize = 64 * 1024;
pub const MAX_REFERENCE_POLICY_RULES: usize = 64;
pub const MAX_REFERENCE_POLICY_PREDICATES: usize = 4096;
/// Leave room for the canonical event/decision envelopes around the program.
pub const MAX_REFERENCE_POLICY_DEPTH: u32 = 16;
pub const MAX_REFERENCE_POLICY_EVALUATION_WORK: usize = 1_000_000;
pub const MAX_REFERENCE_POLICY_TRACE_BYTES: usize = 2 * 1024 * 1024;

/// Closed factual profiles. Historical ref-only decisions never learn new
/// facts; the actor profile additionally observes only the principal identifier
/// bound to the sealed transaction. Authentication has a separately activated
/// profile. The principal-kind profile observes an authenticated agent kind;
/// none of these profiles observes membership or infers a kind from an ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReferencePolicyProfile {
    ReferenceFactsV1,
    ReferenceActorIdV1,
    ReferenceAuthenticationV1,
    ReferencePrincipalKindV1,
    ReferenceTimeWindowV1,
    ReferenceTeamMembershipV1,
}
impl ReferencePolicyProfile {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ReferenceFactsV1 => "reference_facts_v1",
            Self::ReferenceActorIdV1 => "reference_actor_id_v1",
            Self::ReferenceAuthenticationV1 => "reference_authentication_v1",
            Self::ReferencePrincipalKindV1 => "reference_principal_kind_v1",
            Self::ReferenceTimeWindowV1 => "reference_time_window_v1",
            Self::ReferenceTeamMembershipV1 => "reference_team_membership_v1",
        }
    }
}

/// Select the smallest supported profile. Forge event and evidence versions
/// retain this choice; an old ref-only record cannot acquire actor semantics
/// merely because its reader was upgraded.
pub fn classify(
    snapshot: &PolicySnapshot,
) -> Result<ReferencePolicyProfile, ReferencePolicyRefusal> {
    for profile in [
        ReferencePolicyProfile::ReferenceFactsV1,
        ReferencePolicyProfile::ReferenceActorIdV1,
        ReferencePolicyProfile::ReferenceAuthenticationV1,
        ReferencePolicyProfile::ReferencePrincipalKindV1,
        ReferencePolicyProfile::ReferenceTimeWindowV1,
        ReferencePolicyProfile::ReferenceTeamMembershipV1,
    ] {
        match validate_for(profile, snapshot) {
            Ok(_) => return Ok(profile),
            Err(ReferencePolicyRefusal::UnsupportedFacts) => {}
            Err(error) => return Err(error),
        }
    }
    Err(ReferencePolicyRefusal::UnsupportedFacts)
}

/// The complete available facts for the authentication profile. There is no
/// principal kind, membership, snapshot selector, clock, evidence or aggregate
/// to fill with compatibility defaults. The caller authenticates these facts;
/// policy evaluation itself performs no authentication.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthenticatedReferenceInput {
    principal: PrincipalId,
    authentication: AuthenticationStrength,
    updates: Vec<RefUpdateFact>,
}

impl AuthenticatedReferenceInput {
    pub fn try_new(
        principal: PrincipalId,
        authentication: AuthenticationStrength,
        updates: Vec<RefUpdateFact>,
    ) -> Result<Self, PolicyInputRefusal> {
        if updates.len() > crate::basis::MAX_SUBJECTS {
            return Err(PolicyInputRefusal::CountExceeded {
                field: "updates",
                observed: updates.len(),
                limit: crate::basis::MAX_SUBJECTS,
            });
        }
        let mut names = BTreeSet::new();
        for update in &updates {
            if !structural(update.kind()) {
                return Err(PolicyInputRefusal::ReferenceUpdateKindUnsupported {
                    name: update.name().as_bytes().to_vec(),
                    kind: update.kind(),
                });
            }
            if !names.insert(update.name()) {
                return Err(PolicyInputRefusal::DuplicateSubject {
                    name: update.name().as_bytes().to_vec(),
                });
            }
        }
        drop(names);
        Ok(Self {
            principal,
            authentication,
            updates,
        })
    }

    #[must_use]
    pub const fn principal(&self) -> PrincipalId {
        self.principal
    }

    #[must_use]
    pub const fn authentication(&self) -> AuthenticationStrength {
        self.authentication
    }

    #[must_use]
    pub fn updates(&self) -> &[RefUpdateFact] {
        &self.updates
    }
}

/// Facts established by an authenticated native agent credential. The caller
/// must verify that credential and bind its agent to this principal before
/// constructing the input. A sponsor does not change the agent's kind, and
/// possession of this credential establishes single-factor authentication only.
/// There are no constructors for unproved human, machine or service kinds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentReferenceInput(AuthenticatedReferenceInput);

impl AgentReferenceInput {
    pub fn try_new(
        principal: PrincipalId,
        updates: Vec<RefUpdateFact>,
    ) -> Result<Self, PolicyInputRefusal> {
        AuthenticatedReferenceInput::try_new(
            principal,
            AuthenticationStrength::SingleFactor,
            updates,
        )
        .map(Self)
    }

    #[must_use]
    pub const fn principal(&self) -> PrincipalId {
        self.0.principal()
    }

    #[must_use]
    pub fn updates(&self) -> &[RefUpdateFact] {
        self.0.updates()
    }
}

/// Evaluate the separately versioned principal-kind profile with a known
/// authenticated agent. Missing membership, clocks and evidence remain absent,
/// including in negated or unreachable predicates and with no ref subjects.
pub fn evaluate_agent(
    snapshot: &PolicySnapshot,
    input: &AgentReferenceInput,
) -> Result<PolicyEvaluation, ReferencePolicyRefusal> {
    validate_evaluation_for(
        ReferencePolicyProfile::ReferencePrincipalKindV1,
        snapshot,
        input.updates().iter().map(RefUpdateFact::name),
    )?;
    Ok(crate::eval::evaluate_agent_reference(snapshot, input))
}

/// Facts for the timed authentication profile: authenticated principal,
/// credential strength, structural ref updates, and the attempt-pinned Unix
/// instant supplied by the host clock (and stored inside the RCR for replay).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TimedAuthenticatedReferenceInput {
    authenticated: AuthenticatedReferenceInput,
    evaluated_at: PolicyInstant,
}

impl TimedAuthenticatedReferenceInput {
    pub fn try_new(
        principal: PrincipalId,
        authentication: AuthenticationStrength,
        updates: Vec<RefUpdateFact>,
        evaluated_at: PolicyInstant,
    ) -> Result<Self, PolicyInputRefusal> {
        if evaluated_at.seconds() == 0 {
            return Err(PolicyInputRefusal::EvaluationInstantZero);
        }
        let authenticated =
            AuthenticatedReferenceInput::try_new(principal, authentication, updates)?;
        Ok(Self {
            authenticated,
            evaluated_at,
        })
    }

    #[must_use]
    pub const fn principal(&self) -> PrincipalId {
        self.authenticated.principal()
    }

    #[must_use]
    pub const fn authentication(&self) -> AuthenticationStrength {
        self.authenticated.authentication()
    }

    #[must_use]
    pub fn updates(&self) -> &[RefUpdateFact] {
        self.authenticated.updates()
    }

    #[must_use]
    pub const fn evaluated_at(&self) -> PolicyInstant {
        self.evaluated_at
    }
}

/// Validate the whole program, even with no subjects, before the ordinary
/// policy engine can inspect any restricted fact. Missing facts cannot become
/// successful predicates through negation or a short-circuited branch.
pub fn evaluate_authenticated(
    snapshot: &PolicySnapshot,
    input: &AuthenticatedReferenceInput,
) -> Result<PolicyEvaluation, ReferencePolicyRefusal> {
    validate_evaluation_for(
        ReferencePolicyProfile::ReferenceAuthenticationV1,
        snapshot,
        input.updates().iter().map(RefUpdateFact::name),
    )?;
    Ok(crate::eval::evaluate_authenticated_reference(
        snapshot, input,
    ))
}

/// Evaluate the timed authentication profile against a caller-pinned attempt
/// instant (`aggregate unix-seconds`), without reading any ambient clock.
pub fn evaluate_timed_authenticated(
    snapshot: &PolicySnapshot,
    input: &TimedAuthenticatedReferenceInput,
) -> Result<PolicyEvaluation, ReferencePolicyRefusal> {
    validate_evaluation_for(
        ReferencePolicyProfile::ReferenceTimeWindowV1,
        snapshot,
        input.updates().iter().map(RefUpdateFact::name),
    )?;
    Ok(crate::eval::evaluate_timed_authenticated_reference(
        snapshot, input,
    ))
}

/// Facts for the team-membership authentication profile: authenticated principal,
/// credential strength, canonical team membership labels observed at the deciding
/// `PublicationBasis`, and structural ref updates.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TeamAuthenticatedReferenceInput {
    authenticated: AuthenticatedReferenceInput,
    teams: BTreeSet<LabelName>,
}

impl TeamAuthenticatedReferenceInput {
    pub fn try_new(
        principal: PrincipalId,
        authentication: AuthenticationStrength,
        teams: BTreeSet<LabelName>,
        updates: Vec<RefUpdateFact>,
    ) -> Result<Self, PolicyInputRefusal> {
        if teams.len() > MAX_TEAM_LABELS {
            return Err(PolicyInputRefusal::CountExceeded {
                field: "actor_teams",
                observed: teams.len(),
                limit: MAX_TEAM_LABELS,
            });
        }
        let authenticated =
            AuthenticatedReferenceInput::try_new(principal, authentication, updates)?;
        Ok(Self {
            authenticated,
            teams,
        })
    }

    #[must_use]
    pub const fn principal(&self) -> PrincipalId {
        self.authenticated.principal()
    }

    #[must_use]
    pub const fn authentication(&self) -> AuthenticationStrength {
        self.authenticated.authentication()
    }

    #[must_use]
    pub const fn teams(&self) -> &BTreeSet<LabelName> {
        &self.teams
    }

    #[must_use]
    pub fn updates(&self) -> &[RefUpdateFact] {
        self.authenticated.updates()
    }
}

/// Evaluate the separately versioned team-membership profile against canonical
/// `actor.teams` labels established by admission at the deciding basis.
pub fn evaluate_team_authenticated(
    snapshot: &PolicySnapshot,
    input: &TeamAuthenticatedReferenceInput,
) -> Result<PolicyEvaluation, ReferencePolicyRefusal> {
    validate_evaluation_for(
        ReferencePolicyProfile::ReferenceTeamMembershipV1,
        snapshot,
        input.updates().iter().map(RefUpdateFact::name),
    )?;
    Ok(crate::eval::evaluate_team_authenticated_reference(
        snapshot, input,
    ))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReferencePolicyRefusal {
    UnsupportedFacts,
    ResourceLimit,
    Encoding,
    InvalidProgram,
}
impl core::fmt::Display for ReferencePolicyRefusal {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.write_str(match self {
            Self::UnsupportedFacts => {
                "repository ref policy requires unavailable authenticated facts"
            }
            Self::ResourceLimit => "repository ref policy exceeds its bounded profile",
            Self::Encoding => "repository ref policy cannot be canonically encoded",
            Self::InvalidProgram => "repository ref policy has duplicate or noncanonical rules",
        })
    }
}
impl std::error::Error for ReferencePolicyRefusal {}

/// Inspect the complete program and bound its encoded size and evaluator work.
/// The returned count is used to reserve work before evaluating any subjects.
pub fn validate(snapshot: &PolicySnapshot) -> Result<usize, ReferencePolicyRefusal> {
    validate_for(ReferencePolicyProfile::ReferenceFactsV1, snapshot)
}

/// Validate one named factual profile without relaxing any resource bound.
pub fn validate_for(
    profile: ReferencePolicyProfile,
    snapshot: &PolicySnapshot,
) -> Result<usize, ReferencePolicyRefusal> {
    let policy = snapshot.policy();
    if !policy.evidence().is_empty() {
        return Err(ReferencePolicyRefusal::UnsupportedFacts);
    }
    let aggregates_ok = match profile {
        ReferencePolicyProfile::ReferenceTimeWindowV1 => policy
            .aggregates()
            .iter()
            .all(|name| name.as_str() == UNIX_SECONDS_AGGREGATE),
        _ => policy.aggregates().is_empty(),
    };
    if !aggregates_ok {
        return Err(ReferencePolicyRefusal::UnsupportedFacts);
    }
    if policy.rules().len() > MAX_REFERENCE_POLICY_RULES {
        return Err(ReferencePolicyRefusal::ResourceLimit);
    }
    if policy
        .rules()
        .windows(2)
        .any(|rules| rules[0].id() >= rules[1].id())
    {
        return Err(ReferencePolicyRefusal::InvalidProgram);
    }
    let mut remaining = MAX_REFERENCE_POLICY_PREDICATES;
    // A conservative bound is accumulated before the canonical encoder can
    // allocate a frame, including literals created through public AST APIs.
    let mut bytes = 1024_usize;
    for rule in policy.rules() {
        reserve_bytes(
            &mut bytes,
            32 + rule.id().as_bytes().len()
                + rule
                    .outcome()
                    .reason()
                    .map_or(0, |reason| reason.as_str().len()),
        )?;
        inspect(profile, rule.predicate(), 0, &mut remaining, &mut bytes)?;
    }
    // The program was bounded before encoding can recursively allocate.
    if snapshot
        .encode()
        .map_err(|_| ReferencePolicyRefusal::Encoding)?
        .len()
        > MAX_REFERENCE_POLICY_BYTES
    {
        return Err(ReferencePolicyRefusal::ResourceLimit);
    }
    Ok(MAX_REFERENCE_POLICY_PREDICATES - remaining)
}

/// Reserve finite predicate visits and trace space before the engine allocates
/// its subjects/visits. Each host uses this same profile before evaluation.
pub fn validate_evaluation<'a>(
    snapshot: &PolicySnapshot,
    names: impl IntoIterator<Item = &'a fgit_types::RefName>,
) -> Result<(), ReferencePolicyRefusal> {
    validate_evaluation_for(ReferencePolicyProfile::ReferenceFactsV1, snapshot, names)
}

pub fn validate_evaluation_for<'a>(
    profile: ReferencePolicyProfile,
    snapshot: &PolicySnapshot,
    names: impl IntoIterator<Item = &'a fgit_types::RefName>,
) -> Result<(), ReferencePolicyRefusal> {
    let predicates = validate_for(profile, snapshot)?.max(1);
    let rules = snapshot.policy().rules().len().saturating_add(1);
    let mut count = 0_usize;
    let mut trace = 0_usize;
    for name in names {
        count = count.saturating_add(1);
        trace = trace.saturating_add(name.as_bytes().len().saturating_mul(4).saturating_add(1024));
        if count.saturating_mul(predicates) > MAX_REFERENCE_POLICY_EVALUATION_WORK
            || trace.saturating_mul(rules) > MAX_REFERENCE_POLICY_TRACE_BYTES
        {
            return Err(ReferencePolicyRefusal::ResourceLimit);
        }
    }
    Ok(())
}

fn inspect(
    profile: ReferencePolicyProfile,
    predicate: &Predicate,
    depth: u32,
    remaining: &mut usize,
    bytes: &mut usize,
) -> Result<(), ReferencePolicyRefusal> {
    if depth > MAX_REFERENCE_POLICY_DEPTH || *remaining == 0 {
        return Err(ReferencePolicyRefusal::ResourceLimit);
    }
    *remaining -= 1;
    reserve_bytes(bytes, 16)?;
    match predicate {
        Predicate::Always | Predicate::Never => Ok(()),
        Predicate::All(children) | Predicate::Any(children) => {
            for child in children {
                inspect(profile, child, depth + 1, remaining, bytes)?;
            }
            Ok(())
        }
        Predicate::Not(child) => inspect(profile, child, depth + 1, remaining, bytes),
        Predicate::TextEquals { selector, value } if text_selector(profile, *selector) => {
            if value.as_str().len() > MAX_TEXT_LITERAL_LEN {
                return Err(ReferencePolicyRefusal::ResourceLimit);
            }
            reserve_bytes(bytes, value.as_str().len())
        }
        Predicate::TextIn { selector, values } if text_selector(profile, *selector) => {
            if values.len() > MAX_SET_ELEMENTS || values.len() > *remaining {
                return Err(ReferencePolicyRefusal::ResourceLimit);
            }
            *remaining -= values.len();
            for value in values {
                if value.as_str().len() > MAX_TEXT_LITERAL_LEN {
                    return Err(ReferencePolicyRefusal::ResourceLimit);
                }
                reserve_bytes(bytes, 4 + value.as_str().len())?;
            }
            Ok(())
        }
        Predicate::TextMatches { selector, pattern } if text_selector(profile, *selector) => {
            reserve_bytes(bytes, pattern.as_str().len())
        }
        Predicate::UpdateKindEquals(kind) if structural(*kind) => Ok(()),
        Predicate::UpdateKindIn(kinds) if kinds.iter().all(|kind| structural(*kind)) => Ok(()),
        Predicate::AuthenticationCompare { .. }
            if matches!(
                profile,
                ReferencePolicyProfile::ReferenceAuthenticationV1
                    | ReferencePolicyProfile::ReferencePrincipalKindV1
                    | ReferencePolicyProfile::ReferenceTimeWindowV1
                    | ReferencePolicyProfile::ReferenceTeamMembershipV1
            ) =>
        {
            Ok(())
        }
        Predicate::LabelContains {
            selector: Selector::ActorTeams,
            label,
        } if profile == ReferencePolicyProfile::ReferenceTeamMembershipV1 => {
            reserve_bytes(bytes, label.as_bytes().len())
        }
        Predicate::AggregateCompare { name, .. }
            if profile == ReferencePolicyProfile::ReferenceTimeWindowV1
                && name.as_str() == UNIX_SECONDS_AGGREGATE =>
        {
            Ok(())
        }
        Predicate::PrincipalKindEquals(_)
            if profile == ReferencePolicyProfile::ReferencePrincipalKindV1 =>
        {
            Ok(())
        }
        Predicate::PrincipalKindIn(kinds)
            if profile == ReferencePolicyProfile::ReferencePrincipalKindV1 =>
        {
            if kinds.len() > MAX_SET_ELEMENTS || kinds.len() > *remaining {
                return Err(ReferencePolicyRefusal::ResourceLimit);
            }
            *remaining -= kinds.len();
            reserve_bytes(bytes, kinds.len())
        }
        _ => Err(ReferencePolicyRefusal::UnsupportedFacts),
    }
}

const fn text_selector(profile: ReferencePolicyProfile, selector: Selector) -> bool {
    matches!(selector, Selector::RefName | Selector::RefScope)
        || (matches!(
            profile,
            ReferencePolicyProfile::ReferenceActorIdV1
                | ReferencePolicyProfile::ReferenceAuthenticationV1
                | ReferencePolicyProfile::ReferencePrincipalKindV1
                | ReferencePolicyProfile::ReferenceTimeWindowV1
                | ReferencePolicyProfile::ReferenceTeamMembershipV1
        ) && matches!(selector, Selector::ActorId))
}

const fn reserve_bytes(used: &mut usize, extra: usize) -> Result<(), ReferencePolicyRefusal> {
    *used = used.saturating_add(extra);
    if *used > MAX_REFERENCE_POLICY_BYTES {
        Err(ReferencePolicyRefusal::ResourceLimit)
    } else {
        Ok(())
    }
}

const fn structural(kind: RefUpdateKind) -> bool {
    matches!(
        kind,
        RefUpdateKind::Create | RefUpdateKind::Delete | RefUpdateKind::UnclassifiedUpdate
    )
}
