use super::*;
use crate::{DeflateLimits, DeflateProfile, NeverCancel};

fn lengths<const N: usize>(frequencies: &[u64; N], bits: u8) -> [u8; N] {
    limited_lengths(frequencies, bits, false, &mut |_| Ok(())).unwrap()
}

fn assert_complete(frequencies: &[u64], lengths: &[u8], bits: u8) {
    let mut slots = 0_u32;
    for (&frequency, &length) in frequencies.iter().zip(lengths) {
        if frequency == 0 {
            assert_eq!(length, 0);
        } else {
            assert!((1..=bits).contains(&length));
            slots += 1_u32 << (bits - length);
        }
    }
    assert_eq!(slots, 1_u32 << bits);
}

/// Deliberately exponential scalar oracle over every complete assignment.
/// The small alphabets keep this independent search bounded.
fn minimum_cost(frequencies: &[u64], bits: u8) -> u64 {
    fn visit(frequencies: &[u64], bits: u8, symbol: usize, slots: u32, cost: u64, best: &mut u64) {
        if symbol == frequencies.len() {
            if slots == 1_u32 << bits {
                *best = (*best).min(cost);
            }
            return;
        }
        for length in 1..=bits {
            let next = slots + (1_u32 << (bits - length));
            if next <= 1_u32 << bits {
                visit(
                    frequencies,
                    bits,
                    symbol + 1,
                    next,
                    cost + frequencies[symbol] * u64::from(length),
                    best,
                );
            }
        }
    }
    let mut best = u64::MAX;
    visit(frequencies, bits, 0, 0, 0, &mut best);
    best
}

fn check_optimal<const N: usize>() {
    for bits in 1..=5 {
        if N > 1_usize << bits {
            continue;
        }
        for seed in 0..24_usize {
            let frequencies = std::array::from_fn::<_, N, _>(|symbol| {
                1 + ((seed * 29 + symbol * 19 + symbol * symbol * seed) % 31) as u64
            });
            let actual = lengths(&frequencies, bits);
            assert_complete(&frequencies, &actual, bits);
            let cost = frequencies
                .iter()
                .zip(actual)
                .map(|(&frequency, length)| frequency * u64::from(length))
                .sum::<u64>();
            assert_eq!(cost, minimum_cost(&frequencies, bits), "{frequencies:?}");
        }
    }
}

#[test]
fn package_merge_matches_exhaustive_optimal_prefix_codes() {
    check_optimal::<2>();
    check_optimal::<3>();
    check_optimal::<4>();
    check_optimal::<5>();
    check_optimal::<6>();
}

#[test]
fn package_merge_caps_skewed_data_and_code_length_trees() {
    let mut data = [0_u64; LITERAL_SYMBOLS];
    data[0] = 1;
    data[1] = 1;
    for symbol in 2..22 {
        data[symbol] = data[symbol - 1] + data[symbol - 2];
    }
    let bounded = lengths(&data, MAX_HUFFMAN_BITS);
    assert_complete(&data, &bounded, MAX_HUFFMAN_BITS);
    assert_eq!(bounded.iter().copied().max(), Some(MAX_HUFFMAN_BITS));

    let mut code_lengths = [1_u64; LENGTH_SYMBOLS];
    for symbol in 2..LENGTH_SYMBOLS {
        code_lengths[symbol] = code_lengths[symbol - 1] + code_lengths[symbol - 2];
    }
    let bounded = lengths(&code_lengths, MAX_CODE_LENGTH_BITS);
    assert_complete(&code_lengths, &bounded, MAX_CODE_LENGTH_BITS);
    assert_eq!(bounded.iter().copied().max(), Some(MAX_CODE_LENGTH_BITS));

    let full = [1_u64; LITERAL_SYMBOLS];
    assert_complete(&full, &lengths(&full, MAX_HUFFMAN_BITS), MAX_HUFFMAN_BITS);
}

#[test]
fn package_merge_pins_ties_empty_and_single_symbol_alphabets() {
    assert_eq!(lengths(&[1; 6], 3), [3, 3, 3, 3, 2, 2]);
    assert_eq!(lengths(&[0; 3], 15), [1, 0, 0]);
    assert_eq!(lengths(&[0, 7, 0], 15), [0, 1, 0]);
    assert_eq!(
        limited_lengths(&[0, 7, 0], 7, true, &mut |_| Ok(())).unwrap(),
        [1, 1, 0],
    );
    assert_eq!(
        limited_lengths(&[7, 0, 0], 7, true, &mut |_| Ok(())).unwrap(),
        [1, 1, 0],
    );
    assert_eq!(
        limited_lengths(&[0; 3], 7, true, &mut |_| Ok(())).unwrap(),
        [1, 1, 0],
    );
}

#[test]
fn package_merge_refuses_impossible_depth_and_weight_overflow() {
    for refusal in [
        limited_lengths(&[1; 19], 4, false, &mut |_| Ok(())),
        limited_lengths(&[1; 19], 0, false, &mut |_| Ok(())),
        limited_lengths(&[u64::MAX; 19], 7, false, &mut |_| Ok(())),
    ] {
        assert_eq!(refusal, Err(DeflateRefusal::InvalidProfile));
    }
}

#[test]
fn package_merge_work_is_bounded_deterministic_and_interruptible() {
    let frequencies = [1; LITERAL_SYMBOLS];
    let mut used = 0_usize;
    let expected = limited_lengths(&frequencies, 15, false, &mut |units| {
        used += units;
        Ok(())
    })
    .unwrap();
    assert!(used < 40_000);
    let mut repeated = 0_usize;
    assert_eq!(
        limited_lengths(&frequencies, 15, false, &mut |units| {
            repeated += units;
            Ok(())
        })
        .unwrap(),
        expected,
    );
    assert_eq!(used, repeated);
    for allowance in [0, used / 4, used / 2, used - 1] {
        let mut remaining = allowance;
        assert_eq!(
            limited_lengths(&frequencies, 15, false, &mut |units| {
                if units > remaining {
                    Err(DeflateRefusal::Cancelled)
                } else {
                    remaining -= units;
                    Ok(())
                }
            }),
            Err(DeflateRefusal::Cancelled),
        );
    }
}

fn expand_runs(runs: &[LengthRun]) -> Vec<u8> {
    let mut result = Vec::new();
    for run in runs {
        match run.symbol {
            0..=15 => {
                assert_eq!((run.extra, run.extra_bits), (0, 0));
                result.push(run.symbol);
            }
            16 => {
                assert_eq!(run.extra_bits, 2);
                assert!(run.extra <= 3);
                let previous = *result.last().expect("a repeat must have a predecessor");
                result.extend(std::iter::repeat_n(previous, usize::from(run.extra) + 3));
            }
            17 => {
                assert_eq!(run.extra_bits, 3);
                assert!(run.extra <= 7);
                result.extend(std::iter::repeat_n(0, usize::from(run.extra) + 3));
            }
            18 => {
                assert_eq!(run.extra_bits, 7);
                assert!(run.extra <= 127);
                result.extend(std::iter::repeat_n(0, usize::from(run.extra) + 11));
            }
            _ => panic!("invalid repeat symbol"),
        }
    }
    result
}

#[test]
fn code_length_runs_cover_every_rfc_boundary_and_table_join() {
    for length in 0..=15_u8 {
        for count in 0..=LITERAL_SYMBOLS + DISTANCE_SYMBOLS {
            let input = vec![length; count];
            let runs = length_runs(&input, &mut |_| Ok(())).unwrap();
            assert_eq!(expand_runs(&runs), input, "length {length}, count {count}");
            assert!(runs.len() <= input.len());
        }
    }
    let mut joined = vec![8; 257];
    joined.extend_from_slice(&[8, 8, 8, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7]);
    let runs = length_runs(&joined, &mut |_| Ok(())).unwrap();
    assert_eq!(expand_runs(&runs), joined);
    assert!(runs.iter().any(|run| run.symbol == 16));
    assert!(runs.iter().any(|run| run.symbol == 18));
}

#[test]
fn dynamic_plan_predicts_every_emitted_bit_at_every_alignment() {
    let mut tokens = (0..=255).map(FixedToken::Literal).collect::<Vec<_>>();
    for (&length, &distance) in LENGTH_BASE.iter().zip(&DISTANCE_BASE) {
        tokens.push(FixedToken::Match {
            length: u16::try_from(length).unwrap(),
            distance: u16::try_from(distance).unwrap(),
        });
    }
    tokens.push(FixedToken::Match {
        length: 258,
        distance: 32_768,
    });
    for offset in 0..8 {
        for final_block in [false, true] {
            let mut encoder =
                Deflater::new(DeflateLimits::GIT_OBJECT, DeflateProfile::ADAPTIVE).unwrap();
            encoder.write_bits(0, offset).unwrap();
            let plan = encoder.plan_dynamic(&tokens, &mut NeverCancel).unwrap();
            assert_eq!(plan.literal_count, 286);
            assert_eq!(plan.distance_count, 30);
            let before = encoder.writer.complete_bytes.len() as u64 * 8
                + u64::from(encoder.writer.used_bits);
            encoder
                .write_dynamic_plan(&plan, &tokens, final_block, &mut NeverCancel)
                .unwrap();
            let after = encoder.writer.complete_bytes.len() as u64 * 8
                + u64::from(encoder.writer.used_bits);
            assert_eq!(after - before, plan.bits);
            if final_block {
                encoder.align_zero();
                assert_eq!(
                    encoder.writer.complete_bytes.len() as u64 * 8 - before,
                    physical_cost(plan.bits, offset, true),
                );
            }
        }
    }
}
