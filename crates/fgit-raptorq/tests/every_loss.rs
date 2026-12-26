#![forbid(unsafe_code)]
//! A loss that a profile tolerates is repaired, whatever symbols it leaves (`frankengit-vryi7`).
//!
//! The decoder solves a block as soon as it has as many symbols as the block has source symbols.
//! About one such set in a hundred has no solution, and one more symbol nearly always helps. A
//! reader that stops at the first unsolvable set refuses blocks that it could repair. Which sets
//! these are depends on the block size and on the lost symbols, not on the content, so the tests
//! walk through all block sizes. `striped_chunked.rs` does the same for striped objects.

use asupersync::security::SecurityContext;
use fgit_object_fabric::{
    CryptoDigest, DigestAlgorithm, MicrosegmentBuilder, ObjectEnvelope, ObjectKind, SegmentLimits,
    SegmentRecordInput,
};
use fgit_raptorq::checkpoint::{
    CheckpointClass, CheckpointRaptorProfile, protect_checkpoint, reconstruct_checkpoint,
};
use fgit_raptorq::{
    DEFAULT_REPAIR_OVERHEAD_PER_MILLE, LrcGeometry, ProtectedKeyMetadata, ProtectedMicrosegment,
    RaptorSegmentTier, encode_object_lrc, protect_segment, reconstruct_microsegment,
    reconstruct_object_lrc,
};
use fgit_types::{GitHashAlgorithm, GitOid, GitOidSha1};

/// Symbols beyond the necessary number that every loss here leaves. A set with two more than
/// necessary has no solution in about one of a million cases.
const SPARE: usize = 2;

fn security() -> SecurityContext {
    SecurityContext::for_testing(0x5241)
}

fn content(length: usize) -> Vec<u8> {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64 ^ length as u64;
    std::iter::repeat_with(|| {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (state >> 56) as u8
    })
    .take(length)
    .collect()
}

/// Ways to lose `lost` of `source` source symbols: the first, the last, in steps, two groups.
fn patterns(source: usize, lost: usize) -> [Vec<usize>; 4] {
    let step = source / lost;
    [
        (0..lost).collect(),
        (source - lost..source).collect(),
        (0..lost).map(|n| n * step).collect(),
        (0..lost)
            .map(|n| {
                if n % 2 == 0 {
                    n / 2
                } else {
                    source - 1 - n / 2
                }
            })
            .collect(),
    ]
}

fn segment(payload_len: usize) -> Vec<u8> {
    let limits = SegmentLimits::default();
    let digest = CryptoDigest;
    let payload = content(payload_len);
    let envelope = ObjectEnvelope::new(
        b"every-loss".to_vec(),
        GitOid::Sha1(GitOidSha1::from_bytes([0x52; GitOidSha1::LEN])),
        ObjectKind::Blob,
        u64::try_from(payload.len()).expect("payload length fits u64"),
        digest
            .payload_commitment(ObjectKind::Blob, &payload)
            .expect("payload has a native commitment"),
        b"canonical-codec".to_vec(),
        [0x41; 32],
        None,
        &limits,
    )
    .expect("envelope is canonical");
    let mut builder = MicrosegmentBuilder::new(&digest, limits);
    builder
        .push(SegmentRecordInput { envelope, payload })
        .expect("record is canonical");
    builder.build().expect("segment builds").as_bytes().to_vec()
}

/// Loses the same source symbols in every block of a segment, and restores it.
fn lose_from_segment(
    bytes: &[u8],
    protected: &ProtectedMicrosegment,
    lost: &[usize],
) -> Result<(), String> {
    let left: Vec<_> = protected
        .symbols()
        .iter()
        .filter(|scoped| {
            let id = scoped.symbol().id();
            !scoped.symbol().kind().is_source() || !lost.contains(&(id.esi() as usize))
        })
        .cloned()
        .collect();
    assert_eq!(
        protected.symbols().len() - left.len(),
        lost.len()
            * protected
                .symbols()
                .iter()
                .filter(|s| s.symbol().id().esi() == 0)
                .count()
    );
    match reconstruct_microsegment(
        protected.scope(),
        &left,
        &SegmentLimits::default(),
        &security(),
    ) {
        Ok(verified) if verified.bytes() == bytes => Ok(()),
        Ok(_) => Err("other bytes".to_owned()),
        Err(refusal) => Err(refusal.to_string()),
    }
}

fn every_segment_loss_is_repaired(tier: RaptorSegmentTier, payloads: impl Iterator<Item = usize>) {
    let (mut tried, mut failed, mut sizes) = (0, Vec::new(), 0);
    for payload_len in payloads {
        let bytes = segment(payload_len);
        if bytes.len() > tier.max_source_bytes() {
            break;
        }
        sizes += 1;
        let protected = protect_segment(
            &bytes,
            &SegmentLimits::default(),
            tier,
            DEFAULT_REPAIR_OVERHEAD_PER_MILLE,
            &security(),
        )
        .expect("segment is admitted");
        let source = bytes
            .len()
            .min(tier.max_block_bytes())
            .div_ceil(usize::from(tier.symbol_bytes()));
        let repair = usize::from(protected.scope().repair_symbols_per_block());
        for lost in 1..=(repair - SPARE).min(source) {
            for pattern in patterns(source, lost) {
                tried += 1;
                if let Err(why) = lose_from_segment(&bytes, &protected, &pattern) {
                    failed.push(format!("{source} symbols without {pattern:?}: {why}"));
                }
            }
        }
    }
    println!(
        "{tier:?}: {sizes} sizes, {tried} losses tried, {} not repaired",
        failed.len()
    );
    assert!(tried > 0);
    assert!(failed.is_empty(), "not repaired:\n{}", failed.join("\n"));
}

#[test]
fn every_microsegment_survives_the_losses_of_its_profile() {
    every_segment_loss_is_repaired(RaptorSegmentTier::MicrosegmentV1, (1..).step_by(128));
}

#[test]
fn every_medium_segment_survives_the_losses_of_its_profile() {
    every_segment_loss_is_repaired(RaptorSegmentTier::MediumSegmentV1, (1..).step_by(1_024));
}

/// The equations are those of the medium segments, so a few sizes are enough here.
#[test]
fn a_large_segment_of_one_block_survives_the_losses_of_its_profile() {
    let one_block = RaptorSegmentTier::LargeSegmentV1.max_block_bytes() - 64 * 1_024;
    every_segment_loss_is_repaired(
        RaptorSegmentTier::LargeSegmentV1,
        (1..one_block).step_by(9 * 16_384),
    );
}

#[test]
fn every_checkpoint_survives_the_losses_of_its_profile() {
    let width = usize::from(CheckpointRaptorProfile::SYMBOL_BYTES);
    let most = CheckpointRaptorProfile::MAX_SOURCE_BYTES / width;
    let (mut tried, mut failed) = (0, Vec::new());
    for source in 1..=most {
        let bytes = content(source * width);
        let protected = protect_checkpoint(CheckpointClass::ForgeEvent, &bytes, &security())
            .expect("checkpoint is admitted");
        for lost in 1..=(CheckpointRaptorProfile::REPAIR_SYMBOLS - SPARE).min(source) {
            for pattern in patterns(source, lost) {
                tried += 1;
                let left: Vec<_> = protected
                    .symbols()
                    .iter()
                    .filter(|scoped| {
                        !scoped.symbol().kind().is_source()
                            || !pattern.contains(&(scoped.symbol().id().esi() as usize))
                    })
                    .cloned()
                    .collect();
                assert_eq!(protected.symbols().len() - left.len(), lost);
                match reconstruct_checkpoint(protected.scope(), &left, &security(), None) {
                    Ok(verified) if verified.bytes() == bytes => {}
                    Ok(_) => {
                        failed.push(format!("{source} symbols without {pattern:?}: other bytes"))
                    }
                    Err(why) => failed.push(format!("{source} symbols without {pattern:?}: {why}")),
                }
            }
        }
    }
    println!(
        "{most} sizes, {tried} losses tried, {} not repaired",
        failed.len()
    );
    assert!(failed.is_empty(), "not repaired:\n{}", failed.join("\n"));
}

/// Two lost shards of one local group cannot be healed inside the group, so the global symbols
/// have to solve the block.
#[test]
fn every_pair_of_one_local_group_is_repaired_from_the_global_shards() {
    let geometry = LrcGeometry::preset_8_2_2();
    let key = ProtectedKeyMetadata {
        key_epoch: 1,
        key_commitment: [0x52; 32],
    };
    let group = usize::from(geometry.k / geometry.l);
    let (mut tried, mut failed) = (0, Vec::new());
    // Symbols are 128 bytes wide from 1 KiB: every number of symbols. They are wider from 16 KiB,
    // 128 KiB and 1 MiB: the equations are the same, so a few sizes are enough.
    let lengths = (9..128)
        .map(|symbols| symbols * 128)
        .chain((17..128).step_by(22).map(|symbols| symbols * 1_024))
        .chain([(128 << 10) + 1, 1 << 20, (4 << 20) - 1]);
    for length in lengths {
        let payload = content(length);
        let (manifest, shards) = encode_object_lrc(
            GitHashAlgorithm::Sha1,
            ObjectKind::Blob,
            &payload,
            geometry,
            key,
            &security(),
            &mut || true,
        )
        .expect("encode");
        assert_eq!(shards.len(), 1);
        let wire: Vec<(u16, Vec<u8>)> = shards[0]
            .iter()
            .enumerate()
            .map(|(place, shard)| (u16::try_from(place).expect("few shards"), shard.encode()))
            .collect();
        for first in 0..usize::from(geometry.k) {
            for second in first + 1..(first / group + 1) * group {
                tried += 1;
                let left: Vec<_> = wire
                    .iter()
                    .filter(|(place, _)| ![first, second].contains(&usize::from(*place)))
                    .cloned()
                    .collect();
                match reconstruct_object_lrc(&manifest, &[left], &security(), &mut || true) {
                    Ok((bytes, stats)) if bytes == payload => {
                        assert_eq!(stats.global_raptorq_decodes, 1, "{length} bytes");
                    }
                    Ok(_) => {
                        failed.push(format!("{length} bytes, {first} and {second}: other bytes"))
                    }
                    Err(why) => failed.push(format!("{length} bytes, {first} and {second}: {why}")),
                }
            }
        }
    }
    println!("{tried} losses tried, {} not repaired", failed.len());
    assert!(failed.is_empty(), "not repaired:\n{}", failed.join("\n"));
}
