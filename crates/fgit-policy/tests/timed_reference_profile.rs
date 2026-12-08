//! Tests for `ReferencePolicyProfile::ReferenceTimeWindowV1` (attempt-pinned
//! `aggregate unix-seconds` combined with ref, actor ID, and authentication facts).

use fgit_policy::reference_profile::{
    self, ReferencePolicyProfile, ReferencePolicyRefusal, TimedAuthenticatedReferenceInput,
};
use fgit_policy::{
    AuthenticationStrength, Decision, PolicyInputRefusal, PolicyInstant, RefUpdateFact,
    RefUpdateKind, compile_and_seal, render_trace,
};
use fgit_types::{GitOid, GitOidSha1, PrincipalId, RefName};

fn sample_update(ref_name: &[u8]) -> RefUpdateFact {
    RefUpdateFact::try_new(
        RefName::try_new(ref_name).unwrap(),
        None,
        Some(GitOid::Sha1(GitOidSha1::from_bytes([0x11; 20]))),
        RefUpdateKind::Create,
        false,
    )
    .unwrap()
}

#[test]
fn time_window_profile_classifies_only_unix_seconds_and_rejects_other_aggregates_or_ambient_clock()
{
    let window = compile_and_seal(
        r#"policy window {
          aggregate unix-seconds
          rule in_window {
            when aggregate.unix-seconds >= 1700000000 and aggregate.unix-seconds < 1800000000
            then allow
          }
          default deny "outside window"
        }"#,
    )
    .unwrap();
    assert_eq!(
        reference_profile::classify(&window),
        Ok(ReferencePolicyProfile::ReferenceTimeWindowV1)
    );
    assert_eq!(
        ReferencePolicyProfile::ReferenceTimeWindowV1.name(),
        "reference_time_window_v1"
    );

    // Combining time window + MFA stays inside ReferenceTimeWindowV1.
    let mfa_window = compile_and_seal(
        r#"policy mfa_window {
          aggregate unix-seconds
          rule mfa_and_window {
            when actor.authentication >= multi_factor
                 and aggregate.unix-seconds >= 1700000000
                 and aggregate.unix-seconds < 1800000000
            then allow
          }
          default deny "mfa and window required"
        }"#,
    )
    .unwrap();
    assert_eq!(
        reference_profile::classify(&mfa_window),
        Ok(ReferencePolicyProfile::ReferenceTimeWindowV1)
    );

    // Other aggregates, evidence, or combining actor.kind with unix-seconds refuse.
    for unsupported in [
        "policy p { aggregate open-incidents rule r { when aggregate.open-incidents == 0 then allow } default deny \"no\" }",
        "policy p { aggregate wall-clock rule r { when aggregate.wall-clock > 0 then allow } default deny \"no\" }",
        "policy p { aggregate unix-seconds rule r { when actor.kind == agent and aggregate.unix-seconds > 0 then allow } default deny \"no\" }",
        "policy p { aggregate unix-seconds evidence ci { issuer forge.ci } rule r { when evidence ci then allow } default deny \"no\" }",
    ] {
        let snapshot = compile_and_seal(unsupported).unwrap();
        assert_eq!(
            reference_profile::classify(&snapshot),
            Err(ReferencePolicyRefusal::UnsupportedFacts),
            "must refuse unsupported profile: {unsupported}"
        );
    }

    // Ambient clock selectors remain rejected at compile time.
    assert!(
        compile_and_seal(
            "policy p { rule r { when now.seconds > 0 then allow } default deny \"no\" }"
        )
        .is_err()
    );
    assert!(
        compile_and_seal(
            "policy p { rule r { when clock.unix > 0 then allow } default deny \"no\" }"
        )
        .is_err()
    );
}

#[test]
fn time_window_and_mfa_twins_decide_deterministically_and_refuse_zero_instant() {
    let policy = compile_and_seal(
        r#"policy mfa_window {
          aggregate unix-seconds
          rule allow_window {
            when ref.name matches "refs/heads/**"
                 and actor.authentication >= multi_factor
                 and aggregate.unix-seconds >= 1700000000
                 and aggregate.unix-seconds < 1800000000
            then allow
          }
          default deny "mfa and live window required"
        }"#,
    )
    .unwrap();
    let actor = PrincipalId::from_bytes([0x33; 16]);
    let update = sample_update(b"refs/heads/main");

    // Zero instant is structurally refused so callers cannot pass instant 0.
    assert_eq!(
        TimedAuthenticatedReferenceInput::try_new(
            actor,
            AuthenticationStrength::MultiFactor,
            vec![update.clone()],
            PolicyInstant::from_seconds(0),
        ),
        Err(PolicyInputRefusal::EvaluationInstantZero)
    );

    // Inside window + MFA -> Allow (permitted twin).
    let inside_mfa = TimedAuthenticatedReferenceInput::try_new(
        actor,
        AuthenticationStrength::MultiFactor,
        vec![update.clone()],
        PolicyInstant::from_seconds(1_750_000_000),
    )
    .unwrap();
    let eval_ok = reference_profile::evaluate_timed_authenticated(&policy, &inside_mfa).unwrap();
    assert_eq!(eval_ok.decision(), Decision::Allow);
    // Deterministic trace repetition.
    let eval_ok_repeat =
        reference_profile::evaluate_timed_authenticated(&policy, &inside_mfa).unwrap();
    assert_eq!(render_trace(&eval_ok), render_trace(&eval_ok_repeat));

    // Inside window + single-factor token -> Deny (MFA refusal twin).
    let inside_token = TimedAuthenticatedReferenceInput::try_new(
        actor,
        AuthenticationStrength::SingleFactor,
        vec![update.clone()],
        PolicyInstant::from_seconds(1_750_000_000),
    )
    .unwrap();
    assert_eq!(
        reference_profile::evaluate_timed_authenticated(&policy, &inside_token)
            .unwrap()
            .decision(),
        Decision::Deny
    );

    // Outside window (before start and at/after end) + MFA -> Deny (time-window refusal twin).
    for outside in [1_699_999_999_u64, 1_800_000_000_u64, 1_900_000_000_u64] {
        let input = TimedAuthenticatedReferenceInput::try_new(
            actor,
            AuthenticationStrength::MultiFactor,
            vec![update.clone()],
            PolicyInstant::from_seconds(outside),
        )
        .unwrap();
        assert_eq!(
            reference_profile::evaluate_timed_authenticated(&policy, &input)
                .unwrap()
                .decision(),
            Decision::Deny,
            "instant {outside} must be denied"
        );
    }
}
