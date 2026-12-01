#![forbid(unsafe_code)]

//! Public adaptive-profile behavior: bounded compression, deterministic
//! streaming, and compatibility with the independent RFC 1951 decoder.

use fgit_deflate::{
    CancellationProbe, DeflateBlockKind, DeflateLimits, DeflateProfile, DeflateRefusal, Deflater,
    InflateLimits, Resource, deflate_zlib, inflate_zlib,
};

fn random_bytes(length: usize, alphabet: u8, seed: u64) -> Vec<u8> {
    let mut state = seed;
    (0..length)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let byte = state.to_le_bytes()[0];
            if alphabet == 0 { byte } else { byte % alphabet }
        })
        .collect()
}

fn encode(input: &[u8]) -> Vec<u8> {
    deflate_zlib(input, DeflateLimits::GIT_OBJECT, DeflateProfile::ADAPTIVE).unwrap()
}

fn corpus() -> Vec<Vec<u8>> {
    let mut inputs = vec![
        Vec::new(),
        vec![0],
        vec![255],
        vec![0, 255],
        (0..=255).collect(),
        b"blob 12\0hello world\n".to_vec(),
    ];
    for length in [
        3, 10, 257, 258, 259, 32_767, 32_768, 32_769, 65_535, 65_536, 65_537,
    ] {
        inputs.push(vec![b'A'; length]);
        inputs.push(random_bytes(length, 0, 0x9e37_79b9_7f4a_7c15));
        inputs.push(random_bytes(length, 17, 0x517c_c1b7_2722_0a95));
    }
    // A full retained window followed by an identical copy needs matches
    // across block boundaries, including the RFC's maximum distance.
    let window = random_bytes(32_768, 0, 0xd1b5_4a32_d192_ed03);
    inputs.push([window.as_slice(), window.as_slice(), &window[..257]].concat());
    inputs
}

#[test]
fn adaptive_round_trips_boundaries_and_never_exceeds_fixed_or_stored_size() {
    for input in corpus() {
        let encoded = encode(&input);
        assert_eq!(
            inflate_zlib(&encoded, InflateLimits::GIT_OBJECT).unwrap(),
            input,
            "input length {}",
            input.len(),
        );
        let baseline = deflate_zlib(
            &input,
            DeflateLimits::GIT_OBJECT,
            DeflateProfile::FIXED_OR_STORED,
        )
        .unwrap();
        assert!(
            encoded.len() <= baseline.len(),
            "{} input bytes: adaptive {}, fixed/stored {}",
            input.len(),
            encoded.len(),
            baseline.len(),
        );
    }
}

#[test]
fn adaptive_uses_dynamic_codes_for_match_heavy_and_skewed_inputs() {
    for input in [
        vec![b'a'; 32_768],
        random_bytes(32_768, 17, 0x517c_c1b7_2722_0a95),
    ] {
        let adaptive = encode(&input);
        let fixed = deflate_zlib(
            &input,
            DeflateLimits::GIT_OBJECT,
            DeflateProfile::FIXED_OR_STORED,
        )
        .unwrap();
        assert_eq!((adaptive[2] >> 1) & 3, 2, "first block must be dynamic");
        assert!(
            adaptive.len() * 4 < fixed.len() * 3,
            "expected material corpus compression: {} versus {}",
            adaptive.len(),
            fixed.len(),
        );
    }
}

#[test]
fn adaptive_keeps_short_fixed_and_incompressible_stored_choices() {
    for input in [Vec::new(), vec![0], b"hello world".to_vec()] {
        let adaptive = encode(&input);
        let fixed = deflate_zlib(
            &input,
            DeflateLimits::GIT_OBJECT,
            DeflateProfile::FIXED_OR_STORED,
        )
        .unwrap();
        assert_eq!(adaptive, fixed);
        assert_eq!((adaptive[2] >> 1) & 3, 1);
    }
    let input = random_bytes(32_768, 0, 0x9e37_79b9_7f4a_7c15);
    let adaptive = encode(&input);
    let baseline = deflate_zlib(
        &input,
        DeflateLimits::GIT_OBJECT,
        DeflateProfile::FIXED_OR_STORED,
    )
    .unwrap();
    assert_eq!((adaptive[2] >> 1) & 3, 0);
    assert_eq!(adaptive, baseline);
}

#[test]
fn adaptive_streaming_chunks_and_output_drains_do_not_change_bytes() {
    let input = [
        random_bytes(32_768, 0, 0x9e37_79b9_7f4a_7c15),
        vec![b'z'; 32_768],
        random_bytes(32_769, 17, 0x517c_c1b7_2722_0a95),
    ]
    .concat();
    let expected = encode(&input);
    for chunk_bytes in [1, 7, 257, 16_384, 32_767, 32_768, 32_769, 65_536] {
        let mut encoder =
            Deflater::new(DeflateLimits::GIT_OBJECT, DeflateProfile::ADAPTIVE).unwrap();
        let mut output = Vec::new();
        for chunk in input.chunks(chunk_bytes) {
            encoder.push(chunk).unwrap();
            output.extend(encoder.take_output());
        }
        encoder.finish().unwrap();
        output.extend(encoder.take_output());
        assert_eq!(output, expected, "chunk size {chunk_bytes}");
        let receipt = encoder.receipt().unwrap();
        assert_eq!(receipt.profile, DeflateProfile::ADAPTIVE);
        assert_eq!(receipt.profile.id, "adaptive-huffman-v1");
        assert_eq!(receipt.input_bytes, input.len());
        assert_eq!(receipt.output_bytes, output.len());
        assert_eq!(receipt.block_count, 4);
    }
}

#[test]
fn adaptive_profile_requires_bounded_match_history() {
    assert_eq!(
        DeflateProfile::ADAPTIVE.block_kind,
        DeflateBlockKind::Adaptive
    );
    for profile in [
        DeflateProfile {
            max_match_chain: 0,
            ..DeflateProfile::ADAPTIVE
        },
        DeflateProfile {
            max_match_chain: 0,
            window_bytes: 0,
            ..DeflateProfile::ADAPTIVE
        },
        DeflateProfile {
            lazy_matching: true,
            ..DeflateProfile::ADAPTIVE
        },
    ] {
        assert!(matches!(
            Deflater::new(DeflateLimits::GIT_OBJECT, profile),
            Err(DeflateRefusal::InvalidProfile),
        ));
    }
}

fn refused(input: &[u8], limits: DeflateLimits, resource: Resource) {
    let mut encoder = Deflater::new(limits, DeflateProfile::ADAPTIVE).unwrap();
    let result = encoder.push(input).and_then(|_| encoder.finish());
    assert!(
        matches!(result, Err(DeflateRefusal::ResourceLimit { resource: actual, .. }) if actual == resource),
        "expected {resource:?}, got {result:?}",
    );
    assert!(encoder.take_output().is_empty());
    assert!(encoder.receipt().is_none());
    assert_eq!(encoder.finish(), Err(DeflateRefusal::RefusedAfterFailure));
}

#[test]
fn adaptive_obeys_table_output_and_exact_work_allowances() {
    let input = random_bytes(8_192, 17, 0x517c_c1b7_2722_0a95);
    let mut measured = Deflater::new(DeflateLimits::GIT_OBJECT, DeflateProfile::ADAPTIVE).unwrap();
    measured.push(&input).unwrap();
    measured.finish().unwrap();
    let work = measured.work_units();
    let output_bytes = measured.receipt().unwrap().output_bytes;
    let exact = deflate_zlib(
        &input,
        DeflateLimits {
            max_work_units: work,
            max_output_bytes: output_bytes,
            ..DeflateLimits::GIT_OBJECT
        },
        DeflateProfile::ADAPTIVE,
    )
    .unwrap();
    assert_eq!(exact, measured.take_output());
    for (limits, resource) in [
        (
            DeflateLimits {
                max_huffman_symbols: 256,
                ..DeflateLimits::GIT_OBJECT
            },
            Resource::HuffmanSymbols,
        ),
        (
            DeflateLimits {
                max_collection_elements: 257,
                ..DeflateLimits::GIT_OBJECT
            },
            Resource::CollectionElements,
        ),
        (
            DeflateLimits {
                max_output_bytes: output_bytes - 1,
                ..DeflateLimits::GIT_OBJECT
            },
            Resource::OutputBytes,
        ),
        (
            DeflateLimits {
                max_work_units: work - 1,
                ..DeflateLimits::GIT_OBJECT
            },
            Resource::WorkUnits,
        ),
    ] {
        refused(&input, limits, resource);
    }
}

struct Cancel;

impl CancellationProbe for Cancel {
    fn is_cancelled(&mut self) -> bool {
        true
    }
}

#[test]
fn adaptive_cancellation_discards_pending_output_and_receipt() {
    let mut encoder = Deflater::new(DeflateLimits::GIT_OBJECT, DeflateProfile::ADAPTIVE).unwrap();
    encoder.push(b"pending adaptive input").unwrap();
    assert_eq!(
        encoder.finish_with_control(&mut Cancel),
        Err(DeflateRefusal::Cancelled)
    );
    assert!(encoder.take_output().is_empty());
    assert!(encoder.receipt().is_none());
    assert_eq!(
        encoder.push(b"more"),
        Err(DeflateRefusal::RefusedAfterFailure)
    );
}
