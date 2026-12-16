use super::*;
use crate::event::review::{
    CandidateReviewCommand, ReviewCommand, ReviewFreshness, review_freshness,
    validate_review_transition,
};
use crate::{ExpectedVersion, PullRequestNumber};
use fgit_codec::wire::{CanonicalBody, canonical_body_bytes};
use fgit_codec::{DecodeLimits, Decoder, decode_body, encode_body};
use fgit_types::{GitOid, RefName};

fn reviewer() -> PrincipalId {
    PrincipalId::from_bytes([7; 16])
}
fn administrator() -> PrincipalId {
    PrincipalId::from_bytes([9; 16])
}
fn oid(format: GitHashAlgorithm, digit: &str) -> GitOid {
    GitOid::from_hex(format, &digit.repeat(format.digest_len() * 2)).unwrap()
}
fn command(format: GitHashAlgorithm) -> ReviewCommand {
    ReviewCommand {
        expected_version: ExpectedVersion::NewStream,
        subject: ReviewSubject {
            pull_request: PullRequestNumber::try_new(17).unwrap(),
            pull_request_version: AggregateVersion::try_new(4).unwrap(),
            source_ref: RefName::try_new(b"refs/heads/topic").unwrap(),
            target_ref: RefName::try_new(b"refs/heads/main").unwrap(),
            source_tip: oid(format, "a"),
            target_tip: oid(format, "b"),
            policy_epoch: PolicyEpoch::FIRST,
        },
        decision: ReviewDecision::Approve,
        reason: "review".into(),
    }
}
fn candidate(format: GitHashAlgorithm) -> CandidateBinding {
    CandidateBinding {
        merge_base: oid(format, "c"),
        commit: oid(format, "d"),
    }
}
fn original(format: GitHashAlgorithm, exact: bool) -> ForgeEvent {
    if exact {
        CandidateReviewCommand {
            review: command(format),
            candidate: candidate(format),
        }
        .proposed_event(reviewer(), format)
        .unwrap()
    } else {
        command(format).proposed_event(reviewer(), format).unwrap()
    }
}
fn payload(event: &ForgeEvent) -> &NativeReviewEvent {
    let ForgeEventPayload::PullRequestReviewedNative(review) = &event.payload else {
        panic!("review event");
    };
    review
}
fn dismissal(previous: &ForgeEvent) -> DismissReviewCommand {
    let review = payload(previous);
    DismissReviewCommand {
        expected_version: previous.version,
        reviewer: review.reviewer,
        subject: review.subject.clone(),
        candidate: review.candidate,
        policy_epoch: PolicyEpoch::try_new(2).unwrap(),
        reason: "Superseded approval; administrator reviewed the audit history".into(),
    }
}
fn decode_payload(bytes: &[u8]) -> Result<ForgeEvent, fgit_codec::CodecRefusal> {
    let mut decoder = Decoder::new(bytes, DecodeLimits::DEFAULT);
    let event = ForgeEvent::read_payload(&mut decoder)?;
    decoder.finish()?;
    Ok(event)
}
fn from_hex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn historical_profiles_keep_literal_canonical_goldens() {
    // Fixed pre-dismissal profile bodies, including aggregate and event framing.
    // These literals do not invoke the review encoder to derive expectations.
    let source_sha1 = from_hex(concat!(
        "000000000000000000000003000000000000001107070707070707070707070707070707",
        "000000000000000100000007000000010000001007070707070707070707070707070707",
        "0000000000000011000000000000000400000010726566732f68656164732f746f706963",
        "0000000f726566732f68656164732f6d61696e0001aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "0001bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb00000000000000010000000100000006726576696577"
    ));
    let candidate_sha256 = from_hex(concat!(
        "000000000000000000000003000000000000001107070707070707070707070707070707",
        "000000000000000100000007000000020000001007070707070707070707070707070707",
        "0000000000000011000000000000000400000010726566732f68656164732f746f706963",
        "0000000f726566732f68656164732f6d61696e0002aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "0002bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "00000000000000010000000100000006726576696577",
        "0002cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        "0002dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
    ));
    for (format, exact, bytes) in [
        (GitHashAlgorithm::Sha1, false, source_sha1),
        (GitHashAlgorithm::Sha256, true, candidate_sha256),
    ] {
        let event = original(format, exact);
        assert_eq!(canonical_body_bytes(&event).unwrap(), bytes);
        assert_eq!(decode_payload(&bytes).unwrap(), event);
        assert_eq!(payload(&event).actor(), reviewer());
    }
}

#[test]
fn dismissal_roundtrips_source_and_exact_profiles_in_both_hash_domains() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for exact in [false, true] {
            let previous = original(format, exact);
            let command = dismissal(&previous);
            let event = command.proposed_event(administrator(), format).unwrap();
            validate_review_transition(Some(&previous), &event).unwrap();
            assert_eq!(event.aggregate, previous.aggregate);
            assert_eq!(event.version, previous.version.next().unwrap());
            assert_eq!(payload(&event).reviewer, reviewer());
            assert_eq!(payload(&event).actor(), administrator());
            assert_eq!(payload(&event).subject.policy_epoch, PolicyEpoch::FIRST);
            assert_eq!(
                payload(&event).decision,
                ReviewDecision::Dismiss {
                    actor: administrator(),
                    policy_epoch: PolicyEpoch::try_new(2).unwrap(),
                }
            );
            let body = canonical_body_bytes(&event).unwrap();
            assert_eq!(&body[48..52], &3_u32.to_be_bytes());
            assert_eq!(decode_payload(&body).unwrap(), event);
            let framed = encode_body(&event).unwrap();
            let decoded = decode_body::<ForgeEvent>(&framed, DecodeLimits::DEFAULT).unwrap();
            assert_eq!(decoded, event);
            assert_eq!(encode_body(&decoded).unwrap(), framed);
        }
    }
}

#[test]
fn dismisses_only_an_exact_active_predecessor_and_allows_a_later_real_vote() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for exact in [false, true] {
            for decision in [ReviewDecision::Approve, ReviewDecision::RequestChanges] {
                let mut previous = original(format, exact);
                if let ForgeEventPayload::PullRequestReviewedNative(review) = &mut previous.payload
                {
                    review.decision = decision;
                }
                let command = dismissal(&previous);
                let event = command.proposed_event(administrator(), format).unwrap();
                validate_review_transition(Some(&previous), &event).unwrap();
                assert!(validate_review_transition(None, &event).is_err());
                let mut first = event.clone();
                first.version = AggregateVersion::FIRST;
                assert!(encode_body(&first).is_err());
                assert!(validate_review_transition(None, &first).is_err());
                assert!(
                    validate_review_transition(
                        Some(&event),
                        &dismissal(&event)
                            .proposed_event(administrator(), format)
                            .unwrap()
                    )
                    .is_err()
                );
                let mut withdrawal = ReviewCommand {
                    expected_version: ExpectedVersion::Exactly(event.version),
                    subject: command.subject.clone(),
                    decision: ReviewDecision::Withdraw,
                    reason: "No second retraction".into(),
                };
                let twice = if let Some(candidate) = command.candidate {
                    CandidateReviewCommand {
                        review: withdrawal.clone(),
                        candidate,
                    }
                    .proposed_event(reviewer(), format)
                    .unwrap()
                } else {
                    withdrawal.proposed_event(reviewer(), format).unwrap()
                };
                assert!(validate_review_transition(Some(&event), &twice).is_err());
                withdrawal.decision = ReviewDecision::Approve;
                withdrawal.reason = "Reviewed again after dismissal".into();
                let renewed = if let Some(candidate) = command.candidate {
                    CandidateReviewCommand {
                        review: withdrawal,
                        candidate,
                    }
                    .proposed_event(reviewer(), format)
                    .unwrap()
                } else {
                    withdrawal.proposed_event(reviewer(), format).unwrap()
                };
                validate_review_transition(Some(&event), &renewed).unwrap();
                assert_eq!(payload(&renewed).actor(), reviewer());
            }
        }
    }
}

#[test]
fn every_changed_old_coordinate_and_withdrawn_predecessor_refuses() {
    let format = GitHashAlgorithm::Sha256;
    let previous = original(format, true);
    let initial = dismissal(&previous);
    for field in 0..11 {
        let mut changed = initial.clone();
        match field {
            0 => changed.expected_version = changed.expected_version.next().unwrap(),
            1 => changed.reviewer = administrator(),
            2 => changed.subject.pull_request = PullRequestNumber::try_new(18).unwrap(),
            3 => {
                changed.subject.pull_request_version =
                    changed.subject.pull_request_version.next().unwrap();
            }
            4 => changed.subject.source_ref = RefName::try_new(b"refs/heads/other-source").unwrap(),
            5 => changed.subject.target_ref = RefName::try_new(b"refs/heads/other-target").unwrap(),
            6 => changed.subject.source_tip = oid(format, "e"),
            7 => changed.subject.target_tip = oid(format, "f"),
            8 => changed.subject.policy_epoch = PolicyEpoch::try_new(3).unwrap(),
            9 => changed.candidate = None,
            _ => changed.candidate.as_mut().unwrap().commit = oid(format, "e"),
        }
        let event = changed.proposed_event(administrator(), format).unwrap();
        assert!(
            validate_review_transition(Some(&previous), &event).is_err(),
            "field {field}"
        );
    }
    let mut withdrawn = previous.clone();
    withdrawn.version = withdrawn.version.next().unwrap();
    if let ForgeEventPayload::PullRequestReviewedNative(review) = &mut withdrawn.payload {
        review.decision = ReviewDecision::Withdraw;
    }
    let after = dismissal(&withdrawn)
        .proposed_event(administrator(), format)
        .unwrap();
    assert!(validate_review_transition(Some(&withdrawn), &after).is_err());
    let permitted = initial.proposed_event(administrator(), format).unwrap();
    validate_review_transition(Some(&previous), &permitted).unwrap();
}

#[test]
fn dismissal_cannot_enter_through_ordinary_reviewer_commands() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut review = command(format);
        review.expected_version = ExpectedVersion::Exactly(AggregateVersion::FIRST);
        review.decision = ReviewDecision::Dismiss {
            actor: administrator(),
            policy_epoch: PolicyEpoch::FIRST,
        };
        assert_eq!(
            review.proposed_event(reviewer(), format),
            Err(RefusalCode::EvidenceInvalid)
        );
        assert_eq!(
            CandidateReviewCommand {
                review: review.clone(),
                candidate: candidate(format)
            }
            .proposed_event(reviewer(), format),
            Err(RefusalCode::EvidenceInvalid)
        );
        review.decision = ReviewDecision::Withdraw;
        assert!(review.proposed_event(reviewer(), format).is_ok());
    }
}

#[test]
fn dismissal_reason_domains_and_version_bounds_refuse_with_permitted_twins() {
    let format = GitHashAlgorithm::Sha1;
    let initial = dismissal(&original(format, true));
    assert!(initial.proposed_event(administrator(), format).is_ok());
    for reason in [
        String::new(),
        " \n\t".into(),
        "a\0b".into(),
        "x".repeat(MAX_REVIEW_REASON_BYTES + 1),
    ] {
        let mut bad = initial.clone();
        bad.reason = reason;
        assert_eq!(
            bad.proposed_event(administrator(), format),
            Err(RefusalCode::EvidenceInvalid)
        );
    }
    let mut boundary = initial.clone();
    boundary.reason = "x".repeat(MAX_REVIEW_REASON_BYTES);
    assert!(boundary.proposed_event(administrator(), format).is_ok());
    let mut exhausted = initial.clone();
    exhausted.expected_version = AggregateVersion::try_new(u64::MAX).unwrap();
    assert_eq!(
        exhausted.proposed_event(administrator(), format),
        Err(RefusalCode::ResourceBudgetExceeded)
    );
    assert_eq!(
        initial.proposed_event(administrator(), GitHashAlgorithm::Sha256),
        Err(RefusalCode::EvidenceInvalid)
    );
    let mut mixed = initial;
    mixed.candidate.as_mut().unwrap().merge_base = oid(GitHashAlgorithm::Sha256, "c");
    assert_eq!(
        mixed.proposed_event(administrator(), format),
        Err(RefusalCode::EvidenceInvalid)
    );
}

#[test]
fn malformed_dismissal_profiles_never_decode_as_ordinary_votes() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for exact in [false, true] {
            let command = dismissal(&original(format, exact));
            let event = command.proposed_event(administrator(), format).unwrap();
            let body = canonical_body_bytes(&event).unwrap();
            let decision_at = 52
                + 20
                + 16
                + 4
                + command.subject.source_ref.as_bytes().len()
                + 4
                + command.subject.target_ref.as_bytes().len()
                + 2 * (2 + format.digest_len())
                + 8;
            let actor_at = decision_at + 4 + 4 + command.reason.len();
            let epoch_at = actor_at + 4 + 16;
            let candidate_at = epoch_at + 8;
            assert_eq!(&body[decision_at..decision_at + 4], &4_u32.to_be_bytes());
            assert_eq!(&body[actor_at..actor_at + 4], &16_u32.to_be_bytes());
            assert_eq!(
                &body[candidate_at..candidate_at + 4],
                &u32::from(exact).to_be_bytes()
            );
            for profile in [1_u32, 2, 99] {
                let mut bad = body.clone();
                bad[48..52].copy_from_slice(&profile.to_be_bytes());
                assert!(decode_payload(&bad).is_err());
            }
            for decision in [1_u32, 2, 3, 5] {
                let mut bad = body.clone();
                bad[decision_at..decision_at + 4].copy_from_slice(&decision.to_be_bytes());
                assert!(decode_payload(&bad).is_err());
            }
            for field in 0..4 {
                let mut bad = body.clone();
                match field {
                    0 => bad[actor_at..actor_at + 4].copy_from_slice(&15_u32.to_be_bytes()),
                    1 => bad[epoch_at..epoch_at + 8].copy_from_slice(&0_u64.to_be_bytes()),
                    2 => bad[candidate_at..candidate_at + 4].copy_from_slice(&2_u32.to_be_bytes()),
                    _ => bad[candidate_at..candidate_at + 4]
                        .copy_from_slice(&u32::from(!exact).to_be_bytes()),
                }
                assert!(decode_payload(&bad).is_err(), "field {field}");
            }
            for end in 0..body.len() {
                assert!(decode_payload(&body[..end]).is_err());
            }
            assert_eq!(decode_payload(&body).unwrap(), event);
        }
    }
}

#[test]
fn dismissal_actor_authorization_epoch_and_reason_are_identity_material() {
    let format = GitHashAlgorithm::Sha256;
    let original = original(format, true);
    let initial = dismissal(&original);
    let encoded = encode_body(&initial.proposed_event(administrator(), format).unwrap()).unwrap();
    for field in 0..5 {
        let mut changed = initial.clone();
        let mut actor = administrator();
        match field {
            0 => actor = PrincipalId::from_bytes([8; 16]),
            1 => changed.policy_epoch = PolicyEpoch::try_new(3).unwrap(),
            2 => changed.reason.push('!'),
            3 => changed.reviewer = PrincipalId::from_bytes([6; 16]),
            _ => changed.candidate.as_mut().unwrap().merge_base = oid(format, "e"),
        }
        assert_ne!(
            encode_body(&changed.proposed_event(actor, format).unwrap()).unwrap(),
            encoded
        );
    }
    let event = initial.proposed_event(administrator(), format).unwrap();
    assert_eq!(
        review_freshness(payload(&event), None, PolicyEpoch::FIRST, None, None),
        ReviewFreshness::Dismissed
    );
    assert!(payload(&event).decision.is_retraction());
    assert!(!payload(&original).decision.is_retraction());
    assert!(ReviewDecision::Withdraw.is_retraction());
}
