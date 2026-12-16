//! The additive aggregate discriminant: existing pull-request events must keep
//! their exact canonical bytes.
//!
//! # Why these goldens are literals and not regenerated
//!
//! Every hex string below was produced by the encoder as it stood at commit
//! 8cee164, BEFORE `AggregateId` existed, by a `[workspace]`-detached probe
//! over that source. Pinning them here proves the change is byte-neutral for
//! events that already exist, and therefore that no committed `ForgeEventId`
//! moves.
//!
//! Regenerating goldens from the new encoder and observing that they agree with
//! themselves would prove nothing at all -- that is RH-3 wearing a test's
//! clothes. The whole value of this file is that its expected values could not
//! have been produced by the code under test.

use fgit_codec::{CodecRefusal, DecodeLimits, decode_body, encode_body, split_frame};
use fgit_forge::event::ForgeEventBatch;
use fgit_forge::event::organisation::{NativeOrganisationEvent, OrganisationAction};
use fgit_forge::event::team::{NativeTeamEvent, TeamAction};
use fgit_forge::{
    AggregateId, AggregateVersion, ForgeEvent, ForgeEventPayload, OrganisationNumber,
    PullRequestNumber, TeamNumber,
};
use fgit_types::{Digest, DigestAlgorithmId, DigestBytes, PrincipalId};

const FIXTURE_ALGORITHM_CODE_POINT: u16 = 0xfff1;
const _: () = assert!(FIXTURE_ALGORITHM_CODE_POINT >= 0xfff0);

fn digest(tag: u8) -> Digest {
    Digest::new(
        DigestAlgorithmId::try_new(FIXTURE_ALGORITHM_CODE_POINT)
            .expect("nonzero corpus fixture algorithm slot"),
        DigestBytes::try_new(&[tag; 32]).expect("32-byte corpus fixture body"),
    )
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

const fn pull_request() -> PullRequestNumber {
    PullRequestNumber::try_new(7).expect("nonzero")
}

const fn version() -> AggregateVersion {
    AggregateVersion::try_new(3).expect("nonzero")
}

fn payloads() -> [(&'static str, ForgeEventPayload); 4] {
    [
        (
            "PullRequestOpened",
            ForgeEventPayload::PullRequestOpened {
                source_ref: b"refs/heads/feature".to_vec(),
                target_ref: b"refs/heads/main".to_vec(),
                source_tip: digest(0x30),
                target_tip: digest(0x40),
            },
        ),
        (
            "PullRequestHeadAdvanced",
            ForgeEventPayload::PullRequestHeadAdvanced {
                source_tip: digest(0x31),
            },
        ),
        (
            "MergeCommitted",
            ForgeEventPayload::MergeCommitted {
                merge_commit: digest(0x51),
                target_ref: b"refs/heads/main".to_vec(),
                target_tip_before: digest(0x40),
                target_tip_after: digest(0x51),
            },
        ),
        (
            "PullRequestClosed",
            ForgeEventPayload::PullRequestClosed { withdrawn: true },
        ),
    ]
}

/// Canonical bytes of each event kind, captured at 8cee164 before the change.
const EVENT_GOLDENS: [(&str, &str); 4] = [
    (
        "PullRequestOpened",
        "4647433100010000000000196672616e6b656e6769742f666f7267652d6576656e742f76310000000b666f7267652d6576656e740001000000000089000000000000000700000000000000030000000100000012726566732f68656164732f666561747572650000000f726566732f68656164732f6d61696efff1000000203030303030303030303030303030303030303030303030303030303030303030fff1000000204040404040404040404040404040404040404040404040404040404040404040",
    ),
    (
        "PullRequestHeadAdvanced",
        "4647433100010000000000196672616e6b656e6769742f666f7267652d6576656e742f76310000000b666f7267652d6576656e74000100000000003a0000000000000007000000000000000300000002fff1000000203131313131313131313131313131313131313131313131313131313131313131",
    ),
    (
        "MergeCommitted",
        "4647433100010000000000196672616e6b656e6769742f666f7267652d6576656e742f76310000000b666f7267652d6576656e7400010000000000990000000000000007000000000000000300000003fff10000002051515151515151515151515151515151515151515151515151515151515151510000000f726566732f68656164732f6d61696efff1000000204040404040404040404040404040404040404040404040404040404040404040fff1000000205151515151515151515151515151515151515151515151515151515151515151",
    ),
    (
        "PullRequestClosed",
        "4647433100010000000000196672616e6b656e6769742f666f7267652d6576656e742f76310000000b666f7267652d6576656e740001000000000015000000000000000700000000000000030000000401",
    ),
];

/// The same events inside a one-element batch, likewise captured beforehand.
const BATCH_GOLDENS: [(&str, &str); 4] = [
    (
        "PullRequestOpened",
        "46474331000100000000001f6672616e6b656e6769742f666f7267652d6576656e742d62617463682f763100000011666f7267652d6576656e742d6261746368000100000000008d00000001000000000000000700000000000000030000000100000012726566732f68656164732f666561747572650000000f726566732f68656164732f6d61696efff1000000203030303030303030303030303030303030303030303030303030303030303030fff1000000204040404040404040404040404040404040404040404040404040404040404040",
    ),
    (
        "PullRequestHeadAdvanced",
        "46474331000100000000001f6672616e6b656e6769742f666f7267652d6576656e742d62617463682f763100000011666f7267652d6576656e742d6261746368000100000000003e000000010000000000000007000000000000000300000002fff1000000203131313131313131313131313131313131313131313131313131313131313131",
    ),
    (
        "MergeCommitted",
        "46474331000100000000001f6672616e6b656e6769742f666f7267652d6576656e742d62617463682f763100000011666f7267652d6576656e742d6261746368000100000000009d000000010000000000000007000000000000000300000003fff10000002051515151515151515151515151515151515151515151515151515151515151510000000f726566732f68656164732f6d61696efff1000000204040404040404040404040404040404040404040404040404040404040404040fff1000000205151515151515151515151515151515151515151515151515151515151515151",
    ),
    (
        "PullRequestClosed",
        "46474331000100000000001f6672616e6b656e6769742f666f7267652d6576656e742d62617463682f763100000011666f7267652d6576656e742d6261746368000100000000001900000001000000000000000700000000000000030000000401",
    ),
];

/// A pull-request event encodes to exactly the bytes it did before aggregates
/// other than pull requests existed.
#[test]
fn existing_pull_request_events_keep_their_exact_canonical_bytes() {
    for ((name, payload), (golden_name, golden)) in payloads().into_iter().zip(EVENT_GOLDENS) {
        assert_eq!(name, golden_name, "golden table is out of order");
        let event = ForgeEvent {
            aggregate: AggregateId::PullRequest(pull_request()),
            version: version(),
            payload,
        };
        let bytes = encode_body(&event).expect("encodes");
        assert_eq!(
            hex(&bytes),
            golden,
            "{name} no longer encodes to its pre-change bytes, so its ForgeEventId moved"
        );
    }
}

/// The batch framing is unchanged too, so a committed batch keeps its identity.
#[test]
fn existing_pull_request_batches_keep_their_exact_canonical_bytes() {
    for ((name, payload), (golden_name, golden)) in payloads().into_iter().zip(BATCH_GOLDENS) {
        assert_eq!(name, golden_name, "golden table is out of order");
        let batch = ForgeEventBatch::of_one(ForgeEvent {
            aggregate: AggregateId::PullRequest(pull_request()),
            version: version(),
            payload,
        });
        let bytes = encode_body(&batch).expect("encodes");
        assert_eq!(hex(&bytes), golden, "{name} batch bytes moved");
    }
}

const fn closed_pull_request() -> ForgeEvent {
    ForgeEvent {
        aggregate: AggregateId::PullRequest(pull_request()),
        version: version(),
        payload: ForgeEventPayload::PullRequestClosed { withdrawn: false },
    }
}

/// Removing the same member gives both native events equal-width payloads
/// without assigning a pull-request action to an unrelated aggregate.
const fn membership_events(id: u64) -> [ForgeEvent; 2] {
    let actor = PrincipalId::from_bytes([0x31; 16]);
    let principal = PrincipalId::from_bytes([0x52; 16]);
    [
        ForgeEvent {
            aggregate: AggregateId::Organisation(OrganisationNumber::try_new(id).expect("nonzero")),
            version: version(),
            payload: ForgeEventPayload::OrganisationChangedNative(NativeOrganisationEvent {
                actor,
                action: OrganisationAction::RemoveMember { principal },
            }),
        },
        ForgeEvent {
            aggregate: AggregateId::Team(TeamNumber::try_new(id).expect("nonzero")),
            version: version(),
            payload: ForgeEventPayload::TeamChangedNative(NativeTeamEvent {
                actor,
                action: TeamAction::RemoveMember { principal },
            }),
        },
    ]
}

fn body(frame: &[u8]) -> &[u8] {
    split_frame(frame, DecodeLimits::DEFAULT)
        .expect("canonical frame")
        .1
}

#[test]
fn organisation_and_team_aggregates_survive_the_roundtrip() {
    let [organisation, team] = membership_events(12);
    for event in [organisation, team, closed_pull_request()] {
        let bytes = encode_body(&event).expect("encodes");
        let decoded: ForgeEvent = decode_body(&bytes, DecodeLimits::DEFAULT).expect("decodes");
        assert_eq!(decoded.aggregate, event.aggregate);
        assert_eq!(decoded, event);
    }
}

#[test]
fn only_the_new_aggregates_pay_for_the_discriminant() {
    let pr = encode_body(&closed_pull_request()).expect("encodes");
    let pr = body(&pr);
    assert_eq!(&pr[..8], &7_u64.to_be_bytes());
    assert_eq!(&pr[8..16], &3_u64.to_be_bytes());

    // Pin the boundary before the version. The complete frames also include
    // different event kinds and actions, so their length delta is unrelated.
    let [organisation, team] = membership_events(11);
    for (event, kind) in [(organisation, 1_u32), (team, 2_u32)] {
        let frame = encode_body(&event).expect("encodes");
        let bytes = body(&frame);
        assert_eq!(&bytes[..8], &0_u64.to_be_bytes());
        assert_eq!(&bytes[8..12], &kind.to_be_bytes());
        assert_eq!(&bytes[12..20], &11_u64.to_be_bytes());
        assert_eq!(&bytes[20..28], &pr[8..16]);
        // Both tails contain an event tag, actor, action tag and member.
        let slot_len = bytes.len() - (8 + 4 + 16 + 4 + 16);
        let pr_slot_len = pr.len() - (8 + 4 + 1);
        assert_eq!(slot_len - pr_slot_len, 12);
    }
}

#[test]
fn an_unknown_aggregate_kind_is_refused_and_a_known_one_is_not() {
    let [organisation, team] = membership_events(12);
    let mut bytes = encode_body(&team).expect("encodes");
    let org_bytes = encode_body(&organisation).expect("encodes");
    assert_eq!(bytes.len(), org_bytes.len());
    assert_eq!(
        decode_body::<ForgeEvent>(&bytes, DecodeLimits::DEFAULT),
        Ok(team)
    );
    assert_eq!(
        decode_body::<ForgeEvent>(&org_bytes, DecodeLimits::DEFAULT),
        Ok(organisation)
    );

    // The first difference must still be the low byte of the kind. The
    // event and action tags also differ later in these coherent frames.
    let start = bytes.len() - body(&bytes).len();
    assert_eq!(
        bytes.iter().zip(&org_bytes).position(|(a, b)| a != b),
        Some(start + 11)
    );
    // A known organisation kind paired with a team payload must reach the
    // coherence check, independently of the unknown-kind rejection.
    bytes[start + 11] = 1;
    assert_eq!(
        decode_body::<ForgeEvent>(&bytes, DecodeLimits::DEFAULT),
        Err(CodecRefusal::ValueUnrepresentable {
            field: "organisation.aggregate_kind",
            observed: 0,
            limit: 1
        })
    );
    bytes[start + 11] = 0x5a;
    assert!(matches!(
        decode_body::<ForgeEvent>(&bytes, DecodeLimits::DEFAULT),
        Err(CodecRefusal::VariantUnknown {
            field: "aggregate.kind",
            observed: 0x5a,
            ..
        })
    ));
}

#[test]
fn a_zero_aggregate_id_behind_the_escape_is_refused() {
    for (event, field) in membership_events(1)
        .into_iter()
        .zip(["aggregate.organisation", "aggregate.team"])
    {
        let mut bytes = encode_body(&event).expect("encodes");
        assert_eq!(
            decode_body::<ForgeEvent>(&bytes, DecodeLimits::DEFAULT),
            Ok(event)
        );
        // The organisation kind itself ends in 1. Searching for a u64 one
        // can find the escape and kind instead of the actual counter.
        let id = bytes.len() - body(&bytes).len() + 12;
        assert_eq!(&bytes[id..id + 8], &1_u64.to_be_bytes());
        bytes[id..id + 8].fill(0);
        assert_eq!(
            decode_body::<ForgeEvent>(&bytes, DecodeLimits::DEFAULT),
            Err(CodecRefusal::ValueUnrepresentable {
                field,
                observed: 0,
                limit: 1
            })
        );
    }
}

#[test]
fn membership_and_pull_request_payloads_cannot_exchange_aggregate_slots() {
    for (mut event, field) in membership_events(12)
        .into_iter()
        .zip(["organisation.aggregate_kind", "team.aggregate_kind"])
    {
        let mut pull = closed_pull_request();
        std::mem::swap(&mut event.payload, &mut pull.payload);
        for mismatch in [event, pull] {
            assert_eq!(
                encode_body(&mismatch),
                Err(CodecRefusal::ValueUnrepresentable {
                    field,
                    observed: 0,
                    limit: 1
                })
            );
        }
    }
}
