#![forbid(unsafe_code)]

//! Mathematical storage-overhead proof, exhaustive C(8,2) 2-domain-loss
//! recovery, 3-domain-loss refusal, 8 MiB / 20 MiB Merkle-chunked large-blob
//! verification (SHA-1 & SHA-256), tampered-symbol & foreign-key refusal, and
//! cooperative cancellation tests for `DUR-002-STRIPED-V2` (`frankengit-738g`).

use std::num::NonZero;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use asupersync::security::SecurityContext;
use fgit_object_fabric::ObjectKind;
use fgit_raptorq::{
    CHUNK_BLOCK_BYTES, ChunkedRaptorQManifest, DomainShardBundle, ProtectedKeyMetadata,
    RaptorRefusal, STRIPED_DURABLE_CLASS, STRIPED_PROFILE_ID, StripeGeometry, decode_chunk_striped,
    encode_object_chunked_striped, reconstruct_object_chunked_striped,
};
use fgit_types::GitHashAlgorithm;

fn deterministic_blob(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    let mut out = vec![0_u8; len];
    for chunk in out.chunks_mut(8) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let bytes = state.to_le_bytes();
        let take = chunk.len();
        chunk.copy_from_slice(&bytes[..take]);
    }
    out
}

fn key_meta(epoch: u32, fill: u8) -> ProtectedKeyMetadata {
    ProtectedKeyMetadata {
        key_epoch: epoch,
        key_commitment: [fill; 32],
    }
}

#[test]
fn stripe_6_2_storage_overhead_is_strictly_below_1_45x_and_recovers_all_28_two_domain_losses() {
    assert_eq!(STRIPED_DURABLE_CLASS, "DUR-002-STRIPED-V2");
    assert_eq!(STRIPED_PROFILE_ID, "striped_km_v2");

    let security = SecurityContext::for_testing(0x7386_0001);
    let geometry = StripeGeometry::preset_6_2();
    assert_eq!(geometry.total_shards(), 8);
    assert_eq!(geometry.theoretical_ratio_per_mille(), 1_333);

    // 4 MiB full chunk exercises exact 4 x 1 MiB sub-blocks at K=64, T=16 KiB.
    let payload = deterministic_blob(CHUNK_BLOCK_BYTES, 0xCAFE_BABE_1234_5678);
    let (manifest, all_shards) = encode_object_chunked_striped(
        GitHashAlgorithm::Sha256,
        ObjectKind::Blob,
        &payload,
        geometry,
        key_meta(1, 0xA1),
        &security,
        &mut || true,
    )
    .expect("encode 4 MiB striped chunk");

    assert_eq!(manifest.chunks.len(), 1);
    let manifest_bytes = manifest.encode();
    let decoded_manifest = ChunkedRaptorQManifest::decode_verified(&manifest_bytes)
        .expect("manifest round-trip verifies Merkle root and digest");
    assert_eq!(decoded_manifest, manifest);

    // Measure EXACT total persisted storage across ALL 8 domains + manifest!
    let shard_wire_bytes: Vec<Vec<u8>> = all_shards[0]
        .iter()
        .map(DomainShardBundle::encode)
        .collect();
    let total_shards_bytes: usize = shard_wire_bytes.iter().map(Vec::len).sum();
    let total_stored_bytes = total_shards_bytes + manifest_bytes.len();
    let total_amplification_per_mille =
        (total_stored_bytes as u64 * 1_000) / (payload.len() as u64);

    assert!(
        total_amplification_per_mille < 1_450,
        "(k=6, m=2) total stored bytes including manifest/headers/MACs must be < 1.45x: \
         raw={} stored={} ratio={} permille",
        payload.len(),
        total_stored_bytes,
        total_amplification_per_mille
    );

    // Exhaustively verify EVERY single C(8, 2) = 28 2-domain erasure combination!
    let mut combos = 0_usize;
    for lost_a in 0_usize..8 {
        for lost_b in (lost_a + 1)..8 {
            combos += 1;
            let surviving: Vec<DomainShardBundle> = (0_usize..8)
                .filter(|d| *d != lost_a && *d != lost_b)
                .map(|d| {
                    DomainShardBundle::decode_verified(
                        &shard_wire_bytes[d],
                        manifest.native_oid,
                        0,
                        d as u16,
                    )
                    .expect("verify surviving domain shard")
                })
                .collect();
            let recovered =
                decode_chunk_striped(&decoded_manifest, 0, &surviving, &security, &mut || true)
                    .unwrap_or_else(|e| {
                        panic!("failed recovering lost domains ({lost_a}, {lost_b}): {e}")
                    });
            assert_eq!(
                recovered, payload,
                "byte mismatch after losing domains ({lost_a}, {lost_b})"
            );
        }
    }
    assert_eq!(combos, 28);

    // Losing 3 domains (> m = 2) MUST fail closed!
    let five_surviving: Vec<DomainShardBundle> = (3_usize..8)
        .map(|d| {
            DomainShardBundle::decode_verified(
                &shard_wire_bytes[d],
                manifest.native_oid,
                0,
                d as u16,
            )
            .unwrap()
        })
        .collect();
    let refused = decode_chunk_striped(
        &decoded_manifest,
        0,
        &five_surviving,
        &security,
        &mut || true,
    );
    assert!(
        refused.is_err(),
        "losing 3 domains with m=2 must fail closed"
    );
}

/// The length of a chunk whose only block has `symbols` source symbols, with small symbols if possible.
fn chunk_length_for(symbols: usize, k: usize) -> usize {
    if symbols <= k {
        symbols * 64
    } else if symbols <= 64 {
        symbols * 128 - 1
    } else {
        symbols * 4_096 - 1
    }
}

/// Loses every set of up to `m` folders (`m` is 1 or 2) of one layout, for one number of source
/// symbols. Returns how many sets were tried, and those that could not be restored.
fn lose_every_set(geometry: StripeGeometry, symbols: usize) -> (usize, Vec<String>) {
    let security = SecurityContext::for_testing(0xFBD4);
    let folders = usize::from(geometry.total_shards());
    let length = chunk_length_for(symbols, usize::from(geometry.k));
    let payload = deterministic_blob(length, symbols as u64);
    let (manifest, shards) = encode_object_chunked_striped(
        GitHashAlgorithm::Sha1,
        ObjectKind::Blob,
        &payload,
        geometry,
        key_meta(1, 0xD4),
        &security,
        &mut || true,
    )
    .expect("encode");
    let width = usize::from(manifest.chunks[0].symbol_bytes);
    assert_eq!(length.div_ceil(width), symbols, "{geometry:?}");

    let (mut tried, mut failed) = (0, Vec::new());
    for first in 0..folders {
        for second in first..folders {
            if first != second && geometry.m < 2 {
                continue;
            }
            tried += 1;
            let left: Vec<DomainShardBundle> = shards[0]
                .iter()
                .enumerate()
                .filter(|(folder, _)| *folder != first && *folder != second)
                .map(|(_, shard)| shard.clone())
                .collect();
            let restored = decode_chunk_striped(&manifest, 0, &left, &security, &mut || true);
            if restored.as_ref() != Ok(&payload) {
                let why = restored.map_or_else(|e| e.to_string(), |_| "other bytes".to_owned());
                failed.push(format!(
                    "{}+{}, {symbols} symbols, folders {first} and {second}: {why}",
                    geometry.k, geometry.m
                ));
            }
        }
    }
    (tried, failed)
}

/// Whether a loss can be repaired depends on the layout, on the number of source symbols of a block
/// and on the lost folders, but not on the content: these decide the equations. `RaptorQ` promises a
/// solution only with a high probability. A block has at most 128 source symbols here, so all cases
/// can be tried instead.
fn every_tolerated_loss_is_repaired(layouts: &[(u16, u16)]) {
    let mut work: Vec<(StripeGeometry, usize)> = Vec::new();
    for symbols in (1..=128).rev() {
        for (k, m) in layouts {
            work.push((StripeGeometry::new(*k, *m).expect("layout"), symbols));
        }
    }
    let next = AtomicUsize::new(0);
    let threads = std::thread::available_parallelism().map_or(4, NonZero::get);
    let total = Mutex::new((0, Vec::new()));
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                while let Some((geometry, symbols)) = work.get(next.fetch_add(1, Ordering::Relaxed))
                {
                    let (tried, failed) = lose_every_set(*geometry, *symbols);
                    let mut total = total.lock().expect("no worker panicked");
                    total.0 += tried;
                    total.1.extend(failed);
                }
            });
        }
    });
    let (tried, failed) = total.into_inner().expect("no worker panicked");
    println!("{tried} losses tried, {} not repaired", failed.len());
    assert!(failed.is_empty(), "not repaired:\n{}", failed.join("\n"));
}

#[test]
fn every_loss_that_three_to_eight_folders_tolerate_is_repaired() {
    every_tolerated_loss_is_repaired(&[(2, 1), (3, 1), (4, 1), (4, 2), (5, 2), (6, 2)]);
}

#[test]
#[ignore = "takes long without optimisation"]
fn every_loss_that_nine_to_eighteen_folders_tolerate_is_repaired() {
    let layouts: Vec<(u16, u16)> = (7..=16).map(|k| (k, 2)).collect();
    every_tolerated_loss_is_repaired(&layouts);
}

#[test]
fn large_8mib_and_20mib_chunked_blobs_recover_under_2_domain_loss_in_sha1_and_sha256() {
    let security = SecurityContext::for_testing(0x7386_0002);
    let foreign_security = SecurityContext::for_testing(0xDEAD_BEEF);
    let geometry = StripeGeometry::preset_6_2();

    for (format, blob_len) in [
        (GitHashAlgorithm::Sha1, 8 * 1024 * 1024 + 137),
        (GitHashAlgorithm::Sha256, 20 * 1024 * 1024 + 519),
    ] {
        let payload = deterministic_blob(blob_len, 0x1020_3040 ^ (blob_len as u64));
        let (manifest, all_shards) = encode_object_chunked_striped(
            format,
            ObjectKind::Blob,
            &payload,
            geometry,
            key_meta(2, 0xB2),
            &security,
            &mut || true,
        )
        .expect("encode large chunked blob");

        let expected_chunks = blob_len.div_ceil(CHUNK_BLOCK_BYTES);
        assert_eq!(manifest.chunks.len(), expected_chunks);

        // Verify total storage overhead across ALL chunks + manifest < 1.45x!
        let manifest_bytes = manifest.encode();
        let total_shard_bytes: usize = all_shards
            .iter()
            .flat_map(|chunk_shards| chunk_shards.iter())
            .map(|b| b.encode().len())
            .sum();
        let total_bytes = total_shard_bytes + manifest_bytes.len();
        let ratio_permille = (total_bytes as u64 * 1_000) / (blob_len as u64);
        assert!(
            ratio_permille < 1_450,
            "large blob ({blob_len} B, {format:?}) must stay < 1.45x: {ratio_permille} permille"
        );

        // Reconstruct streaming chunk-by-chunk with systematic domains 0 & 3 WIPED!
        let mut reconstructed = Vec::with_capacity(blob_len);
        reconstruct_object_chunked_striped(
            &manifest,
            &security,
            |chunk_idx| {
                Ok(all_shards[chunk_idx as usize]
                    .iter()
                    .filter(|b| b.domain_index != 0 && b.domain_index != 3)
                    .cloned()
                    .collect())
            },
            |_chunk_idx, chunk_bytes| {
                assert!(chunk_bytes.len() <= CHUNK_BLOCK_BYTES);
                reconstructed.extend_from_slice(chunk_bytes);
                Ok(())
            },
            &mut || true,
        )
        .expect("streaming 2-domain-loss reconstruction must succeed");
        assert_eq!(reconstructed, payload);

        // Foreign / wrong key MUST fail closed with AuthenticationRejected!
        let wrong_key = decode_chunk_striped(
            &manifest,
            0,
            &all_shards[0][1..7],
            &foreign_security,
            &mut || true,
        );
        assert_eq!(wrong_key, Err(RaptorRefusal::AuthenticationRejected));

        // Tampered symbol payload inside a surviving shard MUST fail closed!
        let mut tampered_shards: Vec<DomainShardBundle> = all_shards[0]
            .iter()
            .filter(|b| b.domain_index != 0 && b.domain_index != 1)
            .cloned()
            .collect();
        tampered_shards[0].symbols[0].data[0] ^= 0xFF;
        let tampered_res =
            decode_chunk_striped(&manifest, 0, &tampered_shards, &security, &mut || true);
        assert_eq!(tampered_res, Err(RaptorRefusal::AuthenticationRejected));

        // Tampered manifest bytes MUST fail closed on decode_verified!
        let mut tampered_manifest = manifest_bytes.clone();
        tampered_manifest[24] ^= 0x01;
        assert_eq!(
            ChunkedRaptorQManifest::decode_verified(&tampered_manifest),
            Err(RaptorRefusal::CandidateCommitmentMismatch)
        );
    }
}

#[test]
fn cooperative_cancellation_stops_encode_and_decode_immediately() {
    let security = SecurityContext::for_testing(0x7386_0003);
    let geometry = StripeGeometry::preset_6_2();
    let payload = deterministic_blob(5 * 1024 * 1024, 0x9999);

    let mut checks = 0_usize;
    let cancelled_encode = encode_object_chunked_striped(
        GitHashAlgorithm::Sha256,
        ObjectKind::Blob,
        &payload,
        geometry,
        key_meta(1, 0xC3),
        &security,
        &mut || {
            checks += 1;
            checks < 3
        },
    );
    assert!(cancelled_encode.is_err());

    let (manifest, all_shards) = encode_object_chunked_striped(
        GitHashAlgorithm::Sha256,
        ObjectKind::Blob,
        &payload,
        geometry,
        key_meta(1, 0xC3),
        &security,
        &mut || true,
    )
    .unwrap();

    let mut decode_checks = 0_usize;
    let cancelled_decode = reconstruct_object_chunked_striped(
        &manifest,
        &security,
        |idx| Ok(all_shards[idx as usize][1..7].to_vec()),
        |_, _| Ok(()),
        &mut || {
            decode_checks += 1;
            decode_checks < 2
        },
    );
    assert!(cancelled_decode.is_err());
}
