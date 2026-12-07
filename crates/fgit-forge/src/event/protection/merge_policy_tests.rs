//! Merge-method and approval-survival rules use required kind 30 (and base kind
//! 30 inside ref-policy envelopes). Historical policies keep their exact bytes.
use super::tests::{actor, policy};
use super::*;
use fgit_codec::{DecodeLimits, decode_body, encode_body};

fn event(protection: ReviewProtection) -> ForgeEvent {
    ProtectionCommand {
        expected_version: ExpectedVersion::NewStream,
        expected_epoch: PolicyEpoch::FIRST,
        protection,
    }
    .proposed_event(actor(1))
    .unwrap()
}

fn change(event: &ForgeEvent) -> &NativeProtectionEvent {
    let ForgeEventPayload::ReviewProtectionChanged(value) = &event.payload else {
        panic!("expected protection");
    };
    value
}

fn payload(event: &ForgeEvent) -> Vec<u8> {
    let mut out = Encoder::new();
    change(event).write(&mut out).unwrap();
    out.into_bytes()
}

fn read(bytes: &[u8]) -> Result<NativeProtectionEvent, CodecRefusal> {
    let mut input = Decoder::new(bytes, DecodeLimits::DEFAULT);
    let value = NativeProtectionEvent::read_with_merge_policy(&mut input)?;
    input.finish()?;
    Ok(value)
}

#[test]
fn merge_policy_only_branch_has_frozen_kind_30_bytes_and_rejects_malformed() {
    let mut protection = policy();
    let branch = &mut protection.branches[0];
    branch.reviewers.clear();
    branch.required_approvals = 0;
    branch.allowed_merge_methods = AllowedMergeMethods::try_from_bits(
        AllowedMergeMethods::MERGE_COMMIT | AllowedMergeMethods::FAST_FORWARD_ONLY,
    )
    .unwrap();
    branch.approval_survival = ApprovalSurvivalRule::ExactCandidate;

    let expected = event(protection);
    assert_eq!(expected.payload.kind(), 30);

    let mut frozen = vec![1; 16];
    frozen.extend_from_slice(&1_u64.to_be_bytes());
    frozen.extend_from_slice(&1_u32.to_be_bytes());
    frozen.extend_from_slice(&[1; 16]);
    frozen.extend_from_slice(&1_u32.to_be_bytes());
    frozen.extend_from_slice(&15_u32.to_be_bytes());
    frozen.extend_from_slice(b"refs/heads/main");
    frozen.extend_from_slice(&0_u32.to_be_bytes()); // global reviewers
    frozen.extend_from_slice(&0_u16.to_be_bytes()); // global approvals
    frozen.extend_from_slice(&0_u32.to_be_bytes()); // ordinary checks
    frozen.push(0); // queue
    frozen.extend_from_slice(&0_u32.to_be_bytes()); // candidate checks
    frozen.extend_from_slice(&0_u32.to_be_bytes()); // path rules
    frozen.push(AllowedMergeMethods::MERGE_COMMIT | AllowedMergeMethods::FAST_FORWARD_ONLY);
    frozen.push(ApprovalSurvivalRule::ExactCandidate.code_point());

    assert_eq!(payload(&expected), frozen);
    assert_eq!(read(&frozen).unwrap(), *change(&expected));

    let frame = encode_body(&expected).unwrap();
    let decoded = decode_body::<ForgeEvent>(&frame, DecodeLimits::DEFAULT).unwrap();
    assert_eq!(decoded, expected);
    assert_eq!(encode_body(&decoded).unwrap(), frame);

    for end in 0..frame.len() {
        assert!(decode_body::<ForgeEvent>(&frame[..end], DecodeLimits::DEFAULT).is_err());
    }
    let mut extra = frame;
    extra.push(0);
    assert!(decode_body::<ForgeEvent>(&extra, DecodeLimits::DEFAULT).is_err());

    // Zero or unknown method bitmasks refuse.
    let methods_idx = frozen.len() - 2;
    for bad in [0_u8, 0x10, 0x1f, 0xff] {
        let mut invalid = frozen.clone();
        invalid[methods_idx] = bad;
        assert!(read(&invalid).is_err(), "bitmask {bad:#x} must refuse");
    }
    // Unknown approval survival code points refuse.
    let survival_idx = frozen.len() - 1;
    for bad in [2_u8, 127, 255] {
        let mut invalid = frozen.clone();
        invalid[survival_idx] = bad;
        assert!(read(&invalid).is_err(), "survival {bad} must refuse");
    }
    // Non-canonical kind 30 (default ALL + ExactCandidate) refuses.
    let mut non_canonical = frozen.clone();
    non_canonical[methods_idx] = AllowedMergeMethods::ALL.bits();
    assert!(read(&non_canonical).is_err());
}

#[test]
fn unchanged_diff_approval_survival_requires_reviewers_and_roundtrips_with_ref_policy() {
    let mut invalid = policy();
    invalid.branches[0].reviewers.clear();
    invalid.branches[0].required_approvals = 0;
    invalid.branches[0].require_merge_queue = true;
    invalid.branches[0].approval_survival = ApprovalSurvivalRule::UnchangedDiff;
    assert!(invalid.validate().is_err());

    // Permitted twin: reviewers + UnchangedDiff + restricted merge methods + DSL ref_policy.
    let mut valid = policy();
    valid.branches[0].allowed_merge_methods =
        AllowedMergeMethods::try_from_bits(AllowedMergeMethods::MERGE_COMMIT).unwrap();
    valid.branches[0].approval_survival = ApprovalSurvivalRule::UnchangedDiff;
    valid.ref_policy = Some(
        compile_ref_policy(
            r#"policy release_tags {
                rule immutable {
                    when ref.name matches "refs/tags/**" and ref.update == delete
                    then deny "immutable tags"
                }
                default allow
            }"#,
        )
        .unwrap(),
    );

    let encoded_event = event(valid.clone());
    assert_eq!(encoded_event.payload.kind(), 16);
    let frame = encode_body(&encoded_event).unwrap();
    let decoded = decode_body::<ForgeEvent>(&frame, DecodeLimits::DEFAULT).unwrap();
    assert_eq!(decoded, encoded_event);
    assert_eq!(encode_body(&decoded).unwrap(), frame);
    assert_eq!(change(&decoded).protection, valid);

    // Default policy retains historical kind 9 unchanged.
    let historical = event(policy());
    assert_eq!(historical.payload.kind(), 9);
}
