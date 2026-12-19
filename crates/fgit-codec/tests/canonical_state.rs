#![forbid(unsafe_code)]
//! Public-path tests for canonical forge-position and outbox state bodies.

use fgit_codec::{
    CanonicalForgePositionState, CanonicalOutboxCompactionCheckpoint, CanonicalOutboxSettledChunk,
    CanonicalOutboxSettledEntry, CanonicalOutboxState, CanonicalOutboxStateEntry, CodecRefusal,
    DecodeLimits, ForgePositionStateEntry, OutboxDeliveryDisposition, SettledOutboxEntryInput,
    decode_body, encode_body, outbox_settled_mmr_bag_peaks, outbox_settled_mmr_leaf_digest,
    verify_outbox_settled_mmr_proof,
};
use fgit_types::{
    AsciiSlug, CANONICAL_CODEC_VERSION, Digest, DigestAlgorithmId, DigestBytes, RepositoryCommitId,
    RepositoryId, TxId,
};

const fn slug(value: &'static str) -> AsciiSlug {
    AsciiSlug::from_static(value)
}

fn digest_bytes(byte: u8) -> DigestBytes {
    DigestBytes::try_new(&[byte; 32]).expect("fixed-width digest")
}

fn algorithm() -> DigestAlgorithmId {
    DigestAlgorithmId::try_new(2).expect("registered SHA-256 code point")
}

fn digest(byte: u8) -> Digest {
    Digest::new(algorithm(), digest_bytes(byte))
}

fn tx_id(byte: u8) -> TxId {
    TxId::from_digest(algorithm(), CANONICAL_CODEC_VERSION, digest_bytes(byte))
}

fn rcr_id(byte: u8) -> RepositoryCommitId {
    RepositoryCommitId::from_digest(algorithm(), CANONICAL_CODEC_VERSION, digest_bytes(byte))
}

fn forge_entry(
    stream: &'static str,
    predecessor_position: u64,
    event_count: u32,
    event_root: u8,
) -> ForgePositionStateEntry {
    ForgePositionStateEntry::try_new(
        slug(stream),
        predecessor_position,
        event_count,
        digest(event_root),
    )
    .expect("valid forge-position entry")
}

fn outbox_entry(key: &'static str, payload_root: u8) -> CanonicalOutboxStateEntry {
    CanonicalOutboxStateEntry::new(
        slug(key),
        slug("forge-event-delivery"),
        slug("forge-stream"),
        digest(payload_root),
        tx_id(0x60),
        Some(rcr_id(0x61)),
        digest(0x63),
        Some(digest(0x64)),
    )
}

#[test]
fn forge_position_state_round_trips_and_root_ignores_input_order() {
    let repository_id = RepositoryId::from_bytes([0x11; 16]);
    let first = CanonicalForgePositionState::try_new(
        repository_id,
        vec![
            forge_entry("pull-requests", 40, 2, 0x41),
            forge_entry("issues", 7, 1, 0x42),
        ],
    )
    .expect("valid forge state");
    let reordered = CanonicalForgePositionState::try_new(
        repository_id,
        vec![
            forge_entry("issues", 7, 1, 0x42),
            forge_entry("pull-requests", 40, 2, 0x41),
        ],
    )
    .expect("same map in another caller order");

    let encoded = encode_body(&first).expect("canonical frame");
    let decoded = decode_body::<CanonicalForgePositionState>(&encoded, DecodeLimits::DEFAULT)
        .expect("strict decode");

    assert_eq!(decoded, first);
    assert_eq!(first, reordered);
    assert_eq!(first.root().expect("root"), reordered.root().expect("root"));
    let pulls = first
        .entry(slug("pull-requests"))
        .expect("stream is present");
    assert_eq!(pulls.predecessor_position(), 40);
    assert_eq!(pulls.event_count(), 2);
    assert_eq!(pulls.successor_position(), 42);
}

#[test]
fn outbox_state_round_trips_and_every_semantic_field_is_bound() {
    let repository_id = RepositoryId::from_bytes([0x22; 16]);
    let first = CanonicalOutboxState::try_new(
        repository_id,
        vec![
            outbox_entry("delivery-b", 0x51),
            outbox_entry("delivery-a", 0x52),
        ],
    )
    .expect("valid outbox state");
    let reordered = CanonicalOutboxState::try_new(
        repository_id,
        vec![
            outbox_entry("delivery-a", 0x52),
            outbox_entry("delivery-b", 0x51),
        ],
    )
    .expect("same map in another caller order");
    let payload_changed = CanonicalOutboxState::try_new(
        repository_id,
        vec![
            outbox_entry("delivery-a", 0x53),
            outbox_entry("delivery-b", 0x51),
        ],
    )
    .expect("valid changed outbox state");

    let encoded = encode_body(&first).expect("canonical frame");
    let decoded = decode_body::<CanonicalOutboxState>(&encoded, DecodeLimits::DEFAULT)
        .expect("strict decode");

    assert_eq!(decoded, first);
    assert_eq!(first, reordered);
    assert_eq!(first.root().expect("root"), reordered.root().expect("root"));
    assert_ne!(
        first.root().expect("root"),
        payload_changed.root().expect("changed root")
    );
    let delivery = first
        .entry(slug("delivery-a"))
        .expect("delivery is present");
    assert_eq!(delivery.payload_root(), digest(0x52));
    assert_eq!(delivery.effect_class(), slug("forge-event-delivery"));
    assert_eq!(delivery.destination(), slug("forge-stream"));
    assert_eq!(delivery.tx_id(), tx_id(0x60));
    assert_eq!(delivery.predecessor_rcr_id(), Some(rcr_id(0x61)));
}

#[test]
fn duplicate_map_keys_are_refused_before_encoding() {
    let repository_id = RepositoryId::from_bytes([0x33; 16]);
    assert!(matches!(
        CanonicalForgePositionState::try_new(
            repository_id,
            vec![
                forge_entry("issues", 0, 1, 0x41),
                forge_entry("issues", 1, 1, 0x42),
            ],
        ),
        Err(CodecRefusal::CollectionDuplicate {
            field: "forge_positions",
            ..
        })
    ));
    assert!(matches!(
        CanonicalOutboxState::try_new(
            repository_id,
            vec![
                outbox_entry("delivery-a", 0x51),
                outbox_entry("delivery-a", 0x52),
            ],
        ),
        Err(CodecRefusal::CollectionDuplicate {
            field: "outbox_entries",
            ..
        })
    ));
}

#[test]
fn decode_limits_refuse_large_maps_before_the_body_is_accepted() {
    let state = CanonicalForgePositionState::try_new(
        RepositoryId::from_bytes([0x44; 16]),
        vec![
            forge_entry("issues", 0, 1, 0x41),
            forge_entry("pull-requests", 0, 1, 0x42),
        ],
    )
    .expect("valid state");
    let encoded = encode_body(&state).expect("canonical frame");
    let limits = DecodeLimits {
        elements: 1,
        ..DecodeLimits::DEFAULT
    };

    assert_eq!(
        decode_body::<CanonicalForgePositionState>(&encoded, limits)
            .expect_err("two entries exceed the caller's one-entry bound"),
        CodecRefusal::CountBoundExceeded {
            field: "forge_positions",
            observed: 2,
            limit: 1,
        }
    );
}

#[test]
fn forge_and_outbox_frames_are_not_cross_decodable() {
    let forge = CanonicalForgePositionState::try_new(
        RepositoryId::from_bytes([0x55; 16]),
        vec![forge_entry("issues", 0, 1, 0x41)],
    )
    .expect("valid forge state");
    let encoded = encode_body(&forge).expect("canonical frame");

    assert!(matches!(
        decode_body::<CanonicalOutboxState>(&encoded, DecodeLimits::DEFAULT),
        Err(CodecRefusal::SchemaFamilyUnexpected { .. })
    ));
}

fn settled_entry(
    key: &'static str,
    payload_byte: u8,
    leaf_index: u64,
    disposition: OutboxDeliveryDisposition,
    streams: Vec<&'static str>,
) -> CanonicalOutboxSettledEntry {
    CanonicalOutboxSettledEntry::try_new(SettledOutboxEntryInput {
        delivery_key: slug(key),
        effect_class: slug("forge-event"),
        destination: slug("forge-projection"),
        payload_root: digest(payload_byte),
        tx_id: tx_id(payload_byte),
        predecessor_rcr_id: Some(rcr_id(payload_byte)),
        terminal_effect_state_root: digest(payload_byte.wrapping_add(1)),
        delivery_receipt_root: digest(payload_byte.wrapping_add(2)),
        disposition,
        mmr_leaf_index: leaf_index,
        streams: streams.into_iter().map(slug).collect(),
    })
    .expect("valid settled entry")
}

#[test]
fn outbox_v2_settled_chunks_mmr_proofs_and_v1_v2_dispatch_round_trip() {
    let repository_id = RepositoryId::from_bytes([0x77; 16]);
    let chunk1 = CanonicalOutboxSettledChunk::try_new(
        repository_id,
        1,
        0,
        Vec::new(),
        None,
        vec![
            settled_entry(
                "k-03",
                0x13,
                2,
                OutboxDeliveryDisposition::Acknowledged,
                vec!["issue/2", "issue/1"],
            ),
            settled_entry(
                "k-01",
                0x11,
                0,
                OutboxDeliveryDisposition::Acknowledged,
                vec!["issue/1"],
            ),
            settled_entry(
                "k-05",
                0x15,
                4,
                OutboxDeliveryDisposition::TerminallyRefused,
                vec!["pull-request/1"],
            ),
            settled_entry(
                "k-02",
                0x12,
                1,
                OutboxDeliveryDisposition::Acknowledged,
                vec!["issue/1"],
            ),
            settled_entry(
                "k-04",
                0x14,
                3,
                OutboxDeliveryDisposition::Acknowledged,
                vec!["pull-request/1"],
            ),
        ],
    )
    .expect("valid chunk 1");

    assert_eq!(chunk1.resulting_settled_count(), 5);
    assert_eq!(chunk1.resulting_mmr_peaks().len(), 2); // 5 = 0b101 => 2 peaks
    assert_eq!(
        chunk1.entry(slug("k-03")).unwrap().streams(),
        &[slug("issue/1"), slug("issue/2")]
    );
    assert!(
        chunk1
            .entry(slug("k-03"))
            .unwrap()
            .contains_stream(slug("issue/2"))
    );
    assert!(
        !chunk1
            .entry(slug("k-03"))
            .unwrap()
            .contains_stream(slug("issue/3"))
    );

    let chunk1_frame = encode_body(&chunk1).expect("encode chunk 1");
    let chunk1_decoded =
        decode_body::<CanonicalOutboxSettledChunk>(&chunk1_frame, DecodeLimits::DEFAULT)
            .expect("decode chunk 1");
    assert_eq!(chunk1_decoded, chunk1);

    let cp1 = chunk1.checkpoint().expect("checkpoint 1");
    for entry in chunk1.entries() {
        let proof = chunk1
            .proof_for(entry.delivery_key())
            .expect("proof ok")
            .expect("entry exists");
        assert!(
            verify_outbox_settled_mmr_proof(repository_id, entry, &proof, &cp1).expect("verify ok"),
            "leaf {} must verify against chunk 1 checkpoint",
            entry.mmr_leaf_index()
        );
    }

    // Extend across a chunk boundary (5 -> 9 leaves: 9 = 0b1001 => 2 peaks, merging height-2 peak).
    let chunk2 = CanonicalOutboxSettledChunk::try_new(
        repository_id,
        2,
        cp1.settled_count(),
        cp1.mmr_peaks().to_vec(),
        Some(cp1.latest_chunk_root()),
        vec![
            settled_entry(
                "k-06",
                0x16,
                5,
                OutboxDeliveryDisposition::Acknowledged,
                vec!["issue/3"],
            ),
            settled_entry(
                "k-07",
                0x17,
                6,
                OutboxDeliveryDisposition::Acknowledged,
                vec!["issue/3"],
            ),
            settled_entry(
                "k-08",
                0x18,
                7,
                OutboxDeliveryDisposition::Acknowledged,
                vec!["pull-request/2"],
            ),
            settled_entry(
                "k-09",
                0x19,
                8,
                OutboxDeliveryDisposition::Acknowledged,
                vec!["pull-request/2"],
            ),
        ],
    )
    .expect("valid chunk 2");

    assert_eq!(chunk2.resulting_settled_count(), 9);
    assert_eq!(chunk2.resulting_mmr_peaks().len(), 2); // 9 = 0b1001
    let cp2 = chunk2.checkpoint().expect("checkpoint 2");
    assert_eq!(cp2.chunk_count(), 2);
    assert_eq!(cp2.predecessor_chunk_root(), Some(cp1.latest_chunk_root()));

    for entry in chunk2.entries() {
        let proof = chunk2
            .proof_for(entry.delivery_key())
            .expect("proof ok")
            .expect("entry exists");
        assert!(
            verify_outbox_settled_mmr_proof(repository_id, entry, &proof, &cp2).expect("verify ok"),
            "leaf {} must verify across chunk boundary",
            entry.mmr_leaf_index()
        );
        // Wrong repository must fail verification.
        assert!(
            !verify_outbox_settled_mmr_proof(
                RepositoryId::from_bytes([0x88; 16]),
                entry,
                &proof,
                &cp2,
            )
            .expect("verify ok")
        );
    }

    // Wrap into v2 CanonicalOutboxState and confirm strict v1 vs v2 dispatch.
    let active = vec![outbox_entry("active-1", 0x91)];
    let v1 = CanonicalOutboxState::try_new(repository_id, active.clone()).expect("v1");
    let v2 = CanonicalOutboxState::try_new_v2(repository_id, active, cp2.clone()).expect("v2");
    assert_ne!(v1.root().unwrap(), v2.root().unwrap());

    // v1 encode_body refuses a v2 state rather than dropping the checkpoint.
    assert!(encode_body(&v2).is_err());

    let v1_frame = v1.encode_canonical().expect("v1 frame");
    let v2_frame = v2.encode_canonical().expect("v2 frame");
    assert_eq!(
        CanonicalOutboxState::decode_v1_or_v2(&v1_frame, DecodeLimits::DEFAULT).unwrap(),
        v1
    );
    assert_eq!(
        CanonicalOutboxState::decode_v1_or_v2(&v2_frame, DecodeLimits::DEFAULT).unwrap(),
        v2
    );

    // `with_entries` preserves schema version and checkpoint across mutations.
    let v2_updated = v2
        .with_entries(vec![outbox_entry("active-2", 0x92)])
        .unwrap();
    assert_eq!(v2_updated.settled_checkpoint(), Some(&cp2));
    assert_eq!(
        v1.with_entries(Vec::new()).unwrap().settled_checkpoint(),
        None
    );
}

#[test]
fn outbox_v2_and_settled_chunk_refuse_invalid_dispositions_gaps_and_tampering() {
    let repository_id = RepositoryId::from_bytes([0x99; 16]);
    // Escalated/Indeterminate entries may never be compacted as settled.
    assert!(matches!(
        CanonicalOutboxSettledEntry::try_new(SettledOutboxEntryInput {
            delivery_key: slug("k-esc"),
            effect_class: slug("forge-event"),
            destination: slug("forge-projection"),
            payload_root: digest(1),
            tx_id: tx_id(1),
            predecessor_rcr_id: None,
            terminal_effect_state_root: digest(2),
            delivery_receipt_root: digest(3),
            disposition: OutboxDeliveryDisposition::Indeterminate,
            mmr_leaf_index: 0,
            streams: Vec::new(),
        }),
        Err(CodecRefusal::VariantUnknown {
            field: "settled_disposition",
            ..
        })
    ));

    // Gap in mmr_leaf_index is refused.
    assert!(
        CanonicalOutboxSettledChunk::try_new(
            repository_id,
            1,
            0,
            Vec::new(),
            None,
            vec![settled_entry(
                "k-gap",
                0x21,
                1,
                OutboxDeliveryDisposition::Acknowledged,
                vec!["issue/1"],
            )],
        )
        .is_err()
    );

    // Tampered mmr_root in encoded chunk frame is refused on decode.
    let valid_chunk = CanonicalOutboxSettledChunk::try_new(
        repository_id,
        1,
        0,
        Vec::new(),
        None,
        vec![settled_entry(
            "k-good",
            0x22,
            0,
            OutboxDeliveryDisposition::Acknowledged,
            vec!["issue/1"],
        )],
    )
    .expect("valid chunk");
    let mut tampered = encode_body(&valid_chunk).expect("encode");
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(decode_body::<CanonicalOutboxSettledChunk>(&tampered, DecodeLimits::DEFAULT).is_err());

    // Tampered checkpoint mmr_root is refused by constructor.
    let leaf = outbox_settled_mmr_leaf_digest(repository_id, &valid_chunk.entries()[0]).unwrap();
    let real_bag = outbox_settled_mmr_bag_peaks(1, &[leaf]);
    assert!(
        CanonicalOutboxCompactionCheckpoint::try_new(
            1,
            vec![leaf],
            digest(0xfe),
            valid_chunk.root().unwrap(),
            1,
            None,
        )
        .is_err()
    );
    assert!(
        CanonicalOutboxCompactionCheckpoint::try_new(
            1,
            vec![leaf],
            real_bag,
            valid_chunk.root().unwrap(),
            1,
            None,
        )
        .is_ok()
    );
}

#[test]
fn outbox_v1_v2_and_settled_chunk_frozen_codec_goldens() {
    let repository_id = RepositoryId::from_bytes([0x42; 16]);
    let v1 = CanonicalOutboxState::try_new(repository_id, vec![outbox_entry("delivery-a", 0x52)])
        .expect("v1");
    let chunk = CanonicalOutboxSettledChunk::try_new(
        repository_id,
        1,
        0,
        Vec::new(),
        None,
        vec![settled_entry(
            "delivery-settled-0",
            0x51,
            0,
            OutboxDeliveryDisposition::Acknowledged,
            vec!["issue/1"],
        )],
    )
    .expect("chunk");
    let cp = chunk.checkpoint().expect("cp");
    let v2 =
        CanonicalOutboxState::try_new_v2(repository_id, vec![outbox_entry("delivery-a", 0x52)], cp)
            .expect("v2");

    // Frozen schema-v1 / settled-chunk-v1 / MMR / schema-v2 codec goldens.
    let v1_root = fgit_crypto::lowercase_hex(v1.root().unwrap().bytes().as_bytes());
    let chunk_root = fgit_crypto::lowercase_hex(chunk.root().unwrap().bytes().as_bytes());
    let v2_root = fgit_crypto::lowercase_hex(v2.root().unwrap().bytes().as_bytes());
    let mmr_root = fgit_crypto::lowercase_hex(chunk.resulting_mmr_root().bytes().as_bytes());
    assert_eq!(
        v1_root,
        "eeb599c192fcf862d3f8987308b724fa4b5b46120a14fe931ed734c05c55d20d"
    );
    assert_eq!(
        chunk_root,
        "4040cd11125bd19b18ecf14ec6b41184e6286f84c181a1c09e574f87140a11ad"
    );
    assert_eq!(
        mmr_root,
        "1302033bad6bc7e1dd345a05605e6ac8ca78b99e8c209f405cd99abb2e07c59e"
    );
    assert_eq!(
        v2_root,
        "317f40b72c8b8e0f79559ea47a6841ec5ef935aebd7977812478ec53ac859677"
    );
    assert_eq!(chunk_root.len(), 64);
    assert_eq!(v2_root.len(), 64);
    assert_ne!(v1_root, v2_root);
    assert_ne!(chunk_root, v2_root);
    // Re-encoding decoded frames produces identical byte vectors.
    let v2_bytes = v2.encode_canonical().unwrap();
    let v2_rt = CanonicalOutboxState::decode_v1_or_v2(&v2_bytes, DecodeLimits::DEFAULT).unwrap();
    assert_eq!(v2_rt.encode_canonical().unwrap(), v2_bytes);
    let chunk_bytes = encode_body(&chunk).unwrap();
    let chunk_rt =
        decode_body::<CanonicalOutboxSettledChunk>(&chunk_bytes, DecodeLimits::DEFAULT).unwrap();
    assert_eq!(encode_body(&chunk_rt).unwrap(), chunk_bytes);
}
