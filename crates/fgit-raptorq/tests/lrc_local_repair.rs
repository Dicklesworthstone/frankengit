#![forbid(unsafe_code)]
//! Bandwidth, durability, storage-overhead, and failure-domain proofs for
//! Hierarchical Local Reconstruction Codes (`DUR-002-LRC-V3`, `frankengit-1vgmt`).

use asupersync::security::SecurityContext;
use fgit_object_fabric::ObjectKind;
use fgit_raptorq::{
    LrcChunkedManifest, LrcGeometry, LrcShardBundle, ProtectedKeyMetadata, RaptorRefusal,
    encode_object_lrc, reconstruct_object_lrc, reconstruct_single_shard_local,
    verify_distinct_failure_domains,
};
use fgit_types::GitHashAlgorithm;

fn deterministic_blob(size: usize, seed: u8) -> Vec<u8> {
    let mut out = vec![0_u8; size];
    let mut state = 0x9e37_79b9_7f4a_7c15_u64 ^ u64::from(seed);
    for chunk in out.chunks_mut(8) {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let bytes = state.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    out
}

fn test_security() -> (ProtectedKeyMetadata, SecurityContext) {
    let meta = ProtectedKeyMetadata {
        key_epoch: 1,
        key_commitment: [0x42; 32],
    };
    let sec = SecurityContext::for_testing(0x1017_u64.wrapping_add(1337));
    (meta, sec)
}

#[test]
fn lrc_8_2_2_cuts_single_shard_repair_bandwidth_by_50_percent_and_stays_under_1_55x_on_10_mib() {
    let (key_meta, security) = test_security();
    let geom = LrcGeometry::preset_8_2_2();
    // 10 MiB blob across SHA-1 and SHA-256 (3 chunks: 4 MiB + 4 MiB + 2 MiB).
    let payload = deterministic_blob(10 * 1024 * 1024, 0x5A);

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
        .expect("encode 10 MiB blob under LRC (8,2,2)");
        assert_eq!(manifest.chunks.len(), 3);

        // Verify manifest roundtrip & tamper detection.
        let manifest_wire = manifest.encode();
        let decoded_manifest = LrcChunkedManifest::decode_verified(&manifest_wire).unwrap();
        assert_eq!(decoded_manifest, manifest);
        let mut tampered_manifest = manifest_wire.clone();
        tampered_manifest[20] ^= 0xFF;
        assert_eq!(
            LrcChunkedManifest::decode_verified(&tampered_manifest),
            Err(RaptorRefusal::CandidateCommitmentMismatch)
        );

        // Measure total custody storage ratio including manifest + all 12 domains!
        let mut total_wire_bytes = manifest_wire.len() as u64;
        let encoded_chunks: Vec<Vec<Vec<u8>>> = chunk_shards
            .iter()
            .map(|shards| {
                shards
                    .iter()
                    .map(|s| {
                        let w = s.encode();
                        total_wire_bytes += w.len() as u64;
                        w
                    })
                    .collect()
            })
            .collect();
        let ratio_per_mille = (total_wire_bytes * 1_000) / (payload.len() as u64);
        assert!(
            ratio_per_mille <= 1_550,
            "LRC (8,2,2) 10 MiB total ratio {ratio_per_mille}/1000 exceeded 1.55x ({total_wire_bytes} / {})",
            payload.len()
        );

        // Bandwidth proof: single-shard erasure reads EXACTLY 4 surviving local-group shards
        // (50% fewer shards and 50% fewer bytes than global k = 8 read!).
        let chunk0 = &encoded_chunks[0];
        let global_k_bytes: u64 = (0..8).map(|d| chunk0[d].len() as u64).sum();
        for missing_shard in [0_u16, 3, 4, 7, 8, 9] {
            let peers = geom.local_group_peers(missing_shard).unwrap();
            assert_eq!(peers.len(), 4, "group size must be exactly k/l = 4");
            let peer_wires: Vec<(u16, &[u8])> = peers
                .iter()
                .map(|&p| (p, chunk0[usize::from(p)].as_slice()))
                .collect();
            let outcome = reconstruct_single_shard_local(
                &manifest,
                0,
                missing_shard,
                &peer_wires,
                &mut || true,
            )
            .expect("local XOR single-shard repair must succeed");
            assert_eq!(outcome.peer_shards_read, 4);
            assert_eq!(
                outcome.peer_bytes_read * 2,
                global_k_bytes,
                "single-shard LRC repair must read EXACTLY 50% of global k=8 bytes!"
            );
            assert_eq!(
                outcome.repaired_wire_bytes,
                chunk0[usize::from(missing_shard)]
            );
            assert_eq!(
                LrcShardBundle::decode_verified(&outcome.repaired_wire_bytes).unwrap(),
                chunk_shards[0][usize::from(missing_shard)]
            );
        }

        // Simultaneous 2-shard erasure in the SAME local group (shards 0 & 1 both wiped!)
        // transparently falls back to global RFC 6330 RaptorQ decode across all 3 chunks!
        let surviving_same_group_loss: Vec<Vec<(u16, Vec<u8>)>> = encoded_chunks
            .iter()
            .map(|shards| {
                shards
                    .iter()
                    .enumerate()
                    .filter(|&(d, _)| d != 0 && d != 1)
                    .map(|(d, w)| (d as u16, w.clone()))
                    .collect()
            })
            .collect();
        let (rebuilt_2, stats_2) = reconstruct_object_lrc(
            &manifest,
            &surviving_same_group_loss,
            &security,
            &mut || true,
        )
        .expect("2 same-group shard erasures must recover via global RFC 6330 RaptorQ");
        assert_eq!(rebuilt_2, payload);
        assert_eq!(stats_2.global_raptorq_decodes, 3);

        // Simultaneous 3-shard cross-group erasure (shards 0 & 1 in group 0 + shard 5 in group 1):
        // group 1 heals shard 5 locally via XOR, then global RaptorQ heals shards 0 & 1!
        let surviving_3_cross: Vec<Vec<(u16, Vec<u8>)>> = encoded_chunks
            .iter()
            .map(|shards| {
                shards
                    .iter()
                    .enumerate()
                    .filter(|&(d, _)| d != 0 && d != 1 && d != 5)
                    .map(|(d, w)| (d as u16, w.clone()))
                    .collect()
            })
            .collect();
        let (rebuilt_3, stats_3) =
            reconstruct_object_lrc(&manifest, &surviving_3_cross, &security, &mut || true)
                .expect("3 cross-group erasures (2 in group 0 + 1 in group 1) must recover!");
        assert_eq!(rebuilt_3, payload);
        assert_eq!(stats_3.local_xor_repairs, 3);
        assert_eq!(stats_3.global_raptorq_decodes, 3);
    }
}

#[test]
fn lrc_6_2_2_profile_distinct_domains_and_cancellation_fail_closed() {
    let (key_meta, security) = test_security();
    let geom = LrcGeometry::preset_6_2_2();
    let payload = deterministic_blob(512 * 1024, 0x33);

    // Distinct domain check admits 10 distinct IDs and refuses any duplicate co-location.
    let distinct: Vec<u64> = (100..110).collect();
    verify_distinct_failure_domains(geom, &distinct).unwrap();
    let mut colocated = distinct.clone();
    colocated[7] = colocated[2];
    assert_eq!(
        verify_distinct_failure_domains(geom, &colocated),
        Err(RaptorRefusal::SourceSegmentInvalid)
    );

    let (manifest, chunks) = encode_object_lrc(
        GitHashAlgorithm::Sha256,
        ObjectKind::Blob,
        &payload,
        geom,
        key_meta,
        &security,
        &mut || true,
    )
    .unwrap();
    let wires: Vec<Vec<u8>> = chunks[0].iter().map(LrcShardBundle::encode).collect();

    // Single-shard local repair reads exactly 3 shards (50% of k=6).
    let peers = geom.local_group_peers(2).unwrap();
    assert_eq!(peers.len(), 3);
    let peer_wires: Vec<(u16, &[u8])> = peers
        .iter()
        .map(|&p| (p, wires[usize::from(p)].as_slice()))
        .collect();
    let local = reconstruct_single_shard_local(&manifest, 0, 2, &peer_wires, &mut || true).unwrap();
    assert_eq!(local.peer_shards_read, 3);
    assert_eq!(local.repaired_wire_bytes, wires[2]);

    // Mid-repair cancellation refuses cleanly without producing partial output.
    let cancelled = reconstruct_single_shard_local(&manifest, 0, 2, &peer_wires, &mut || false);
    assert_eq!(cancelled, Err(RaptorRefusal::DecodeFailed));
}
