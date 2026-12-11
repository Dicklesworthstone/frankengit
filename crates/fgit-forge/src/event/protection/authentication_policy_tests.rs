use super::tests::{actor, policy};
use super::*;
use fgit_codec::{DecodeLimits, decode_body, encode_body};

const AUTHENTICATED: &str = "policy release { rule credential { when actor.id == \"33333333333333333333333333333333\" and actor.authentication >= single_factor then allow } default deny \"verified credential required\" }";

fn installed(source: &str) -> ReviewProtection {
    let mut value = policy();
    value.ref_policy = Some(compile_ref_policy(source).unwrap());
    value
}

fn event(protection: ReviewProtection) -> ForgeEvent {
    ProtectionCommand {
        expected_version: ExpectedVersion::NewStream,
        expected_epoch: PolicyEpoch::FIRST,
        protection,
    }
    .proposed_event(actor(1))
    .unwrap()
}

#[test]
fn authenticated_policy_requires_kind_18_and_exact_canonical_snapshot() {
    let policy = compile_ref_policy(AUTHENTICATED).unwrap();
    assert_eq!(
        ref_policy_profile_name(&policy).unwrap(),
        "reference_authentication_v1"
    );
    assert_eq!(
        decode_ref_policy(&policy.encode().unwrap()).unwrap(),
        policy
    );
    let event = event(installed(AUTHENTICATED));
    assert_eq!(event.payload.kind(), 18);
    let frame = encode_body(&event).unwrap();
    let decoded = decode_body::<ForgeEvent>(&frame, DecodeLimits::DEFAULT).unwrap();
    assert_eq!(decoded, event);
    assert_eq!(encode_body(&decoded).unwrap(), frame);
    for size in [0, 1, frame.len() / 2, frame.len() - 1] {
        assert!(decode_body::<ForgeEvent>(&frame[..size], DecodeLimits::DEFAULT).is_err());
    }
    let mut suffix = frame;
    suffix.push(0);
    assert!(decode_body::<ForgeEvent>(&suffix, DecodeLimits::DEFAULT).is_err());

    let ForgeEventPayload::ReviewProtectionChanged(change) = &event.payload else {
        panic!("protection")
    };
    let mut payload = Encoder::new();
    change.write(&mut payload).unwrap();
    let payload = payload.into_bytes();
    assert!(
        NativeProtectionEvent::read_with_policy(&mut Decoder::new(&payload, DecodeLimits::DEFAULT))
            .is_err()
    );
    assert!(
        NativeProtectionEvent::read_with_actor_policy(&mut Decoder::new(
            &payload,
            DecodeLimits::DEFAULT
        ))
        .is_err()
    );
    let mut input = Decoder::new(&payload, DecodeLimits::DEFAULT);
    assert_eq!(
        NativeProtectionEvent::read_with_authentication_policy(&mut input).unwrap(),
        *change
    );
    input.finish().unwrap();
}

#[test]
fn historical_profiles_cannot_be_relabelled_as_authentication_events() {
    for (source, kind) in [
        ("policy p { default allow }", 16),
        (
            "policy p { rule owner { when actor.id == \"33333333333333333333333333333333\" then allow } default deny \"owner\" }",
            17,
        ),
    ] {
        let event = event(installed(source));
        assert_eq!(event.payload.kind(), kind);
        let frame = encode_body(&event).unwrap();
        assert_eq!(
            encode_body(&decode_body::<ForgeEvent>(&frame, DecodeLimits::DEFAULT).unwrap())
                .unwrap(),
            frame
        );
        let ForgeEventPayload::ReviewProtectionChanged(change) = &event.payload else {
            panic!("protection")
        };
        let mut payload = Encoder::new();
        change.write(&mut payload).unwrap();
        assert!(
            NativeProtectionEvent::read_with_authentication_policy(&mut Decoder::new(
                &payload.into_bytes(),
                DecodeLimits::DEFAULT
            ))
            .is_err()
        );
    }
}

#[test]
fn authentication_activation_keeps_administrator_epoch_and_fact_boundaries() {
    let previous = event(policy());
    let epoch = PolicyEpoch::FIRST.next().unwrap();
    let command = ProtectionCommand {
        expected_version: ExpectedVersion::Exactly(previous.version),
        expected_epoch: epoch,
        protection: installed(AUTHENTICATED),
    };
    let next = command.proposed_event(actor(1)).unwrap();
    validate_transition(Some(&previous), &next, epoch).unwrap();
    assert_eq!(
        validate_transition(Some(&previous), &next, PolicyEpoch::FIRST),
        Err(RefusalCode::EvidenceStale),
    );
    assert_eq!(
        validate_transition(
            Some(&previous),
            &command.proposed_event(actor(9)).unwrap(),
            epoch
        ),
        Err(RefusalCode::ProtectedRefTransitionDenied),
    );
    for predicate in [
        "actor.snapshot == \"unknown\"",
        "ref.update == fast_forward",
    ] {
        let source = format!(
            "policy p {{ rule r {{ when actor.authentication >= single_factor and not ({predicate}) then allow }} default allow }}"
        );
        assert!(compile_ref_policy(&source).is_err());
        let raw = fgit_policy::compile_and_seal(&source)
            .unwrap()
            .encode()
            .unwrap();
        assert!(decode_ref_policy(&raw).is_err());
    }
    // Team membership has its own new event profile; team predicates still cannot
    // be installed or replayed under the historical authentication-only profile.
    let team = compile_ref_policy(
        "policy p { rule r { when actor.teams contains release then allow } default deny \"team\" }",
    )
    .unwrap();
    assert_eq!(
        ref_policy_profile_name(&team).unwrap(),
        "reference_team_membership_v1"
    );
    assert!(
        fgit_policy::reference_profile::validate_for(
            fgit_policy::reference_profile::ReferencePolicyProfile::ReferenceAuthenticationV1,
            &team,
        )
        .is_err()
    );
    // Kind has its own new event profile; kind predicates still cannot be
    // installed or replayed under the historical authentication-only profile.
    let kind = fgit_policy::compile_and_seal(
        "policy p { rule r { when actor.kind == agent then allow } default deny \"agent\" }",
    )
    .unwrap();
    assert!(
        fgit_policy::reference_profile::validate_for(
            fgit_policy::reference_profile::ReferencePolicyProfile::ReferenceAuthenticationV1,
            &kind,
        )
        .is_err()
    );
}

#[test]
fn timed_policy_requires_kind_31_and_refuses_cross_profile_relabelling() {
    let timed_source = "policy window { aggregate unix-seconds rule open { when actor.authentication >= multi_factor and aggregate.unix-seconds >= 1700000000 and aggregate.unix-seconds < 1800000000 then allow } default deny \"closed window\" }";
    let policy = compile_ref_policy(timed_source).unwrap();
    assert_eq!(
        ref_policy_profile_name(&policy).unwrap(),
        "reference_time_window_v1"
    );
    assert_eq!(
        decode_ref_policy(&policy.encode().unwrap()).unwrap(),
        policy
    );

    let timed_event = event(installed(timed_source));
    assert_eq!(timed_event.payload.kind(), 31);
    let frame = encode_body(&timed_event).unwrap();
    let decoded = decode_body::<ForgeEvent>(&frame, DecodeLimits::DEFAULT).unwrap();
    assert_eq!(decoded, timed_event);
    assert_eq!(encode_body(&decoded).unwrap(), frame);
    for size in [0, 1, frame.len() / 2, frame.len() - 1] {
        assert!(decode_body::<ForgeEvent>(&frame[..size], DecodeLimits::DEFAULT).is_err());
    }
    let mut suffix = frame;
    suffix.push(0);
    assert!(decode_body::<ForgeEvent>(&suffix, DecodeLimits::DEFAULT).is_err());

    let ForgeEventPayload::ReviewProtectionChanged(change) = &timed_event.payload else {
        panic!("protection")
    };
    let mut payload = Encoder::new();
    change.write(&mut payload).unwrap();
    let payload = payload.into_bytes();
    assert!(
        NativeProtectionEvent::read_with_policy(&mut Decoder::new(&payload, DecodeLimits::DEFAULT))
            .is_err()
    );
    assert!(
        NativeProtectionEvent::read_with_actor_policy(&mut Decoder::new(
            &payload,
            DecodeLimits::DEFAULT
        ))
        .is_err()
    );
    assert!(
        NativeProtectionEvent::read_with_authentication_policy(&mut Decoder::new(
            &payload,
            DecodeLimits::DEFAULT
        ))
        .is_err()
    );
    assert!(
        NativeProtectionEvent::read_with_principal_kind_policy(&mut Decoder::new(
            &payload,
            DecodeLimits::DEFAULT
        ))
        .is_err()
    );
    let mut input = Decoder::new(&payload, DecodeLimits::DEFAULT);
    assert_eq!(
        NativeProtectionEvent::read_with_time_window_policy(&mut input).unwrap(),
        *change
    );
    input.finish().unwrap();

    // Non-time-window events cannot be decoded as kind 31.
    let auth_event = event(installed(AUTHENTICATED));
    let ForgeEventPayload::ReviewProtectionChanged(auth_change) = &auth_event.payload else {
        panic!("protection")
    };
    let mut auth_payload = Encoder::new();
    auth_change.write(&mut auth_payload).unwrap();
    assert!(
        NativeProtectionEvent::read_with_time_window_policy(&mut Decoder::new(
            &auth_payload.into_bytes(),
            DecodeLimits::DEFAULT
        ))
        .is_err()
    );

    // Unsupported aggregates remain refused at compile and decode.
    let bad_agg = "policy p { aggregate other-metric rule r { when aggregate.other-metric > 0 then allow } default deny \"bad\" }";
    assert!(compile_ref_policy(bad_agg).is_err());
    let raw = fgit_policy::compile_and_seal(bad_agg)
        .unwrap()
        .encode()
        .unwrap();
    assert!(decode_ref_policy(&raw).is_err());
}
