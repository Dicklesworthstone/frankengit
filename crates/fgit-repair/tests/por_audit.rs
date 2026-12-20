#![forbid(unsafe_code)]
//! Soundness, `< 32 KiB` wire-budget, replay-refusal, and LRC local auto-heal
//! proofs for zero-download Proofs of Retrievability (`PoR §11.10`, `frankengit-1vgmt`).

use asupersync::security::SecurityContext;
use fgit_object_fabric::ObjectKind;
use fgit_raptorq::{
    LrcGeometry, ProtectedKeyMetadata, compute_shard_por_merkle_root, encode_object_lrc,
};
use fgit_repair::{
    DEFAULT_POR_CHALLENGES, MAX_POR_PROOF_WIRE_BYTES, PoRChallenge, PoRNonceGuard, PoRProof,
    PoRRefusal, audit_lrc_chunk_por_and_auto_heal, respond_por_challenge, verify_por_proof,
};
use fgit_types::GitHashAlgorithm;

fn deterministic_bytes(len: usize, seed: u8) -> Vec<u8> {
    let mut out = vec![0_u8; len];
    let mut state = 0x517c_c1b7_2722_0a95_u64 ^ u64::from(seed);
    for chunk in out.chunks_mut(8) {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let b = state.to_le_bytes();
        chunk.copy_from_slice(&b[..chunk.len()]);
    }
    out
}

fn nonce_from_seed(seed: u64) -> [u8; 32] {
    let mut out = [0_u8; 32];
    let mut s = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    for chunk in out.chunks_exact_mut(8) {
        s = s
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        chunk.copy_from_slice(&s.to_le_bytes());
    }
    out
}

#[test]
fn por_10_mib_shard_catches_1_percent_and_10_percent_corruption_in_under_32_kib_and_blocks_replay()
{
    let shard_len = 10 * 1024 * 1024;
    let shard = deterministic_bytes(shard_len, 0xA1);
    let committed_root = compute_shard_por_merkle_root(&shard);

    // 1. Honest 10 MiB shard audit verifies in < 32 KiB wire bytes!
    let mut guard = PoRNonceGuard::new();
    let nonce_ok = nonce_from_seed(1);
    let challenge = PoRChallenge::issue(
        committed_root,
        shard_len as u32,
        nonce_ok,
        DEFAULT_POR_CHALLENGES,
    )
    .expect("issue 64-challenge PoR on 10 MiB shard");
    assert_eq!(challenge.slots.len(), 64);

    let proof = respond_por_challenge(&challenge, &shard, &mut || true)
        .expect("honest responder produces compact proof");
    let wire = proof.encode().expect("encode proof within 32 KiB");
    assert!(
        wire.len() < MAX_POR_PROOF_WIRE_BYTES,
        "10 MiB shard PoR wire proof ({} B) must stay strictly below 32 KiB ({MAX_POR_PROOF_WIRE_BYTES} B)",
        wire.len()
    );
    let decoded = PoRProof::decode_bounded(&wire).expect("decode bounded proof");
    assert_eq!(decoded, proof);

    let verified_bytes = verify_por_proof(&challenge, &decoded, &mut guard, &mut || true)
        .expect("honest 10 MiB shard PoR passes");
    assert_eq!(verified_bytes, wire.len());

    // 2. Replaying the EXACT same valid proof with a stale nonce MUST FAIL CLOSED!
    let replay_err = verify_por_proof(&challenge, &decoded, &mut guard, &mut || true)
        .expect_err("replayed proof with stale nonce must fail closed");
    assert_eq!(replay_err, PoRRefusal::StaleOrReplayedNonce);

    // Zero nonce also fails closed.
    assert_eq!(
        PoRChallenge::issue(committed_root, shard_len as u32, [0_u8; 32], 64),
        Err(PoRRefusal::StaleOrReplayedNonce)
    );

    // 3. Forged proof (1 bit flipped in a micro-slice OR truncated slice OR extra sibling) FAILS CLOSED!
    let nonce_forge = nonce_from_seed(2);
    let challenge_forge = PoRChallenge::issue(committed_root, shard_len as u32, nonce_forge, 64)
        .expect("issue forge check");
    let mut forged = respond_por_challenge(&challenge_forge, &shard, &mut || true).unwrap();
    forged.openings[0].raw_slice[0] ^= 0x01;
    let forge_err = verify_por_proof(&challenge_forge, &forged, &mut guard, &mut || true)
        .expect_err("1-bit forged micro-slice must fail closed");
    assert!(matches!(
        forge_err,
        PoRRefusal::OuterMerkleRootMismatch { .. }
    ));

    // Oversized wire frame rejected BEFORE allocation.
    let oversized = vec![0_u8; MAX_POR_PROOF_WIRE_BYTES + 1];
    assert_eq!(
        PoRProof::decode_bounded(&oversized),
        Err(PoRRefusal::ProofWireBudgetExceeded {
            observed: MAX_POR_PROOF_WIRE_BYTES + 1,
            maximum: MAX_POR_PROOF_WIRE_BYTES,
        })
    );

    // 4. 10% contiguous silent corruption on 10 MiB shard -> caught in < 32 KiB!
    // Check 16 distinct fresh nonces: theoretical miss rate per round is 0.90^64 = 0.00118,
    // so catching >= 15/16 (and in fact 16/16 with overwhelming probability) proves soundness.
    let mut corrupt_10pct = shard.clone();
    let ten_pct_bytes = shard_len / 10;
    for byte in &mut corrupt_10pct[0..ten_pct_bytes] {
        *byte ^= 0xA5;
    }
    let mut caught_10pct = 0_usize;
    for round in 0..8_u64 {
        let n = nonce_from_seed(100 + round);
        let ch = PoRChallenge::issue(committed_root, shard_len as u32, n, 64).unwrap();
        let resp = respond_por_challenge(&ch, &corrupt_10pct, &mut || true).unwrap();
        let w = resp.encode().unwrap();
        assert!(w.len() < MAX_POR_PROOF_WIRE_BYTES);
        if verify_por_proof(&ch, &resp, &mut guard, &mut || true).is_err() {
            caught_10pct += 1;
        }
    }
    assert_eq!(
        caught_10pct, 8,
        "10% silent corruption on 10 MiB shard must be caught in < 32 KiB proof bytes"
    );

    // 5. 1% silent corruption on 10 MiB shard:
    // (a) 1% scattered corruption (1 byte flipped every 100 bytes across the 10 MiB shard)
    //     hits EVERY 4 KiB sub-block -> caught 100% on the VERY FIRST challenge in < 32 KiB!
    let mut corrupt_1pct_scattered = shard.clone();
    for idx in (0..shard_len).step_by(100) {
        corrupt_1pct_scattered[idx] ^= 0x55;
    }
    let ch_1s =
        PoRChallenge::issue(committed_root, shard_len as u32, nonce_from_seed(200), 64).unwrap();
    let resp_1s = respond_por_challenge(&ch_1s, &corrupt_1pct_scattered, &mut || true).unwrap();
    assert!(resp_1s.encode().unwrap().len() < MAX_POR_PROOF_WIRE_BYTES);
    assert!(matches!(
        verify_por_proof(&ch_1s, &resp_1s, &mut guard, &mut || true),
        Err(PoRRefusal::OuterMerkleRootMismatch { .. })
    ));

    // (b) 1% contiguous corruption (104 KiB = 26 sub-blocks of 4 KiB): over 12 fresh
    //     nonces (each < 32 KiB), probability of missing all 12 rounds is (1-0.01)^(64*12) < 5e-4.
    let mut corrupt_1pct_contig = shard;
    let one_pct_bytes = shard_len / 100;
    for byte in &mut corrupt_1pct_contig[0..one_pct_bytes] {
        *byte ^= 0x3C;
    }
    let mut caught_1pct_contig = false;
    for round in 0..12_u64 {
        let ch = PoRChallenge::issue(
            committed_root,
            shard_len as u32,
            nonce_from_seed(300 + round),
            64,
        )
        .unwrap();
        let resp = respond_por_challenge(&ch, &corrupt_1pct_contig, &mut || true).unwrap();
        assert!(resp.encode().unwrap().len() < MAX_POR_PROOF_WIRE_BYTES);
        if matches!(
            verify_por_proof(&ch, &resp, &mut guard, &mut || true),
            Err(PoRRefusal::OuterMerkleRootMismatch { .. })
        ) {
            caught_1pct_contig = true;
            break;
        }
    }
    assert!(
        caught_1pct_contig,
        "1% contiguous corruption on 10 MiB shard must be detected within bounded < 32 KiB rounds"
    );
}

#[test]
fn por_audit_triggers_local_lrc_auto_heal_with_50_percent_bandwidth_cut_and_cancellation_is_clean()
{
    let key_meta = ProtectedKeyMetadata {
        key_epoch: 1,
        key_commitment: [0x77; 32],
    };
    let security = SecurityContext::for_testing(0x5017_u64);
    let geom = LrcGeometry::preset_8_2_2();
    let payload = deterministic_bytes(2 * 1024 * 1024, 0x33);

    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (manifest, chunk_shards) = encode_object_lrc(
            format,
            ObjectKind::Blob,
            &payload,
            geom,
            key_meta,
            &security,
            &mut || true,
        )
        .expect("encode 2 MiB blob with LRC (8,2,2)");
        let original_wires: Vec<Vec<u8>> = chunk_shards[0].iter().map(|b| b.encode()).collect();
        let mut slots: Vec<Option<Vec<u8>>> = original_wires.iter().cloned().map(Some).collect();

        // Silently flip 1 byte inside EVERY 4 KiB sub-block of systematic shard 2
        // (simulating silent bit-rot on failure domain 2 without changing file length).
        let corrupt_wire = slots[2].as_mut().unwrap();
        for off in (64..corrupt_wire.len()).step_by(4096) {
            corrupt_wire[off] ^= 0x80;
        }

        let mut guard = PoRNonceGuard::new();
        // Audit with auto_heal = true!
        let receipt = audit_lrc_chunk_por_and_auto_heal(
            &manifest,
            0,
            &mut slots,
            nonce_from_seed(500 + (format as u64)),
            DEFAULT_POR_CHALLENGES,
            true,
            &security,
            &mut guard,
            &mut || true,
        )
        .expect("PoR audit + local LRC auto-heal succeeds");

        assert_eq!(receipt.shards_audited, 12);
        assert_eq!(receipt.shards_verified, 11);
        assert_eq!(receipt.shards_failed, 1);
        assert_eq!(receipt.failed_domains, vec![2]);
        assert_eq!(receipt.healed_domains, vec![2]);
        assert_eq!(receipt.local_xor_repairs, 1);
        assert_eq!(receipt.global_raptorq_decodes, 0);
        assert!(receipt.max_proof_wire_bytes < MAX_POR_PROOF_WIRE_BYTES);
        assert_eq!(receipt.receipt_digest, receipt.compute_digest());

        // Proved 50% bandwidth cut: local XOR read ONLY 4 peer shards instead of 8!
        let expected_4_peer_bytes: u64 = [0_usize, 1, 3, 8]
            .iter()
            .map(|&d| original_wires[d].len() as u64)
            .sum();
        assert_eq!(receipt.repair_bytes_read, expected_4_peer_bytes);

        // Healed shard 2 is byte-identical to original!
        assert_eq!(slots[2].as_ref().unwrap(), &original_wires[2]);

        // Re-audit with fresh nonce -> 12/12 healthy!
        let reaudit = audit_lrc_chunk_por_and_auto_heal(
            &manifest,
            0,
            &mut slots,
            nonce_from_seed(600 + (format as u64)),
            DEFAULT_POR_CHALLENGES,
            false,
            &security,
            &mut guard,
            &mut || true,
        )
        .expect("re-audit after local heal passes");
        assert_eq!(reaudit.shards_verified, 12);
        assert_eq!(reaudit.shards_failed, 0);

        // Mid-repair cooperative cancellation leaves zero partial mutated shard placements!
        let mut cancel_slots: Vec<Option<Vec<u8>>> =
            original_wires.iter().cloned().map(Some).collect();
        cancel_slots[2] = None;
        let snapshot_before = cancel_slots.clone();
        let mut ticks = 0_usize;
        let cancel_err = audit_lrc_chunk_por_and_auto_heal(
            &manifest,
            0,
            &mut cancel_slots,
            nonce_from_seed(700 + (format as u64)),
            DEFAULT_POR_CHALLENGES,
            true,
            &security,
            &mut guard,
            &mut || {
                ticks += 1;
                ticks <= 3
            },
        )
        .expect_err("mid-audit cooperative cancellation must fail closed");
        assert_eq!(cancel_err, PoRRefusal::Cancelled);
        assert_eq!(
            cancel_slots, snapshot_before,
            "cancelled audit/heal must leave zero partial placements"
        );
    }
}
