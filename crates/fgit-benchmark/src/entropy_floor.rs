#![forbid(unsafe_code)]

//! Exact Integer Empirical Conditional Entropy Floor & `info_budget`
//! Galaxy-Brain Transparency Card (`frankengit-zewke`, `A12`, Family 23 × Family 35).
//!
//! Computes deterministic information-theoretic lower bounds over byte corpora
//! (commit streams, agent JSONL logs, source trees) strictly in **integer
//! milli-bits per byte** (`u64`/`u128`, ZERO floating-point arithmetic, ZERO
//! `NaN`s):
//! - **Order-0 empirical Shannon entropy** `H_0(X)` (milli-bits/byte, `0..=8000`).
//! - **Order-1 Markov conditional entropy** `H_1(X_t | X_{t-1})` (milli-bits/byte).
//! - **Deterministic greedy LZ77 parse complexity bound** `H_lz77` (milli-bits/byte)
//!   over a bounded 4 KiB sliding window.
//! - **Combined empirical floor** `H_emp = min(H_0, H_1, H_lz77)` compared
//!   against observed wire/storage bytes to emit a `CardKind::InfoBudget`
//!   [`GalaxyBrainCard`] flagging diminishing returns whenever observed wire
//!   cost is within 15% of `H_emp` (`actual * 100 <= floor * 115`).

use std::fmt::{self, Write as _};

use fgit_crypto::sha256_digest;
use fgit_evidence::galaxy_brain::{
    ArtifactGraphLinks, CardKind, GalaxyBrainCard, GalaxyBrainRefusal,
};
use fgit_statistics::decision_core::{DecisionDomain, DecisionInput, PPM_SCALE, compiled_matrix};

/// Schema identifier for integer empirical entropy floor receipts.
pub const INFO_BUDGET_SCHEMA: &str = "frankengit.info-budget.v1";

/// Pre-allocation ceiling on total corpus bytes analyzed in one pass (`64 MiB`).
pub const MAX_ENTROPY_CORPUS_BYTES: usize = 64 * 1024 * 1024;

/// Diminishing-returns ratio threshold: within 15% of empirical floor (`115%`).
pub const DIMINISHING_RETURNS_PCT: u64 = 115;

/// Exact precomputed `round(1000 * log2(1 + i/64))` for `i in 0..=64` (milli-bits).
const LOG2_MILLI_LUT: [u64; 65] = [
    0, 22, 44, 66, 87, 109, 129, 150, 170, 190, 209, 229, 248, 267, 285, 304, 322, 340, 358, 375,
    392, 409, 426, 443, 459, 476, 492, 508, 524, 539, 555, 570, 585, 600, 615, 629, 644, 658, 672,
    687, 700, 714, 728, 741, 755, 768, 781, 794, 807, 820, 833, 845, 858, 870, 883, 895, 907, 919,
    931, 943, 954, 966, 977, 989, 1000,
];

/// Typed refusal returned when entropy analysis inputs violate bounds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EntropyFloorRefusal {
    /// Corpus exceeded [`MAX_ENTROPY_CORPUS_BYTES`].
    CorpusTooLarge { observed: usize, max: usize },
    /// Empty corpus cannot define bits-per-byte rates.
    EmptyCorpus,
}

impl fmt::Display for EntropyFloorRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CorpusTooLarge { observed, max } => write!(
                f,
                "entropy corpus length {observed} exceeds MAX_ENTROPY_CORPUS_BYTES ({max})"
            ),
            Self::EmptyCorpus => f.write_str("cannot compute entropy floor over an empty corpus"),
        }
    }
}

impl std::error::Error for EntropyFloorRefusal {}

/// Complete deterministic empirical conditional entropy & storage budget report.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InfoBudgetReport {
    pub corpus_label: String,
    pub raw_bytes: u64,
    pub actual_stored_bytes: u64,
    /// Order-0 empirical Shannon entropy in milli-bits/byte (`0..=8000`).
    pub h0_milli_bpb: u64,
    /// Order-1 Markov conditional entropy `H_1(X_t | X_{t-1})` in milli-bits/byte.
    pub h1_milli_bpb: u64,
    /// Greedy 4 KiB sliding-window LZ77 parse complexity bound in milli-bits/byte.
    pub lz77_milli_bpb: u64,
    /// Total greedy LZ77 phrases observed across the corpus.
    pub lz77_phrase_count: u64,
    /// Sharpest empirical lower bound `min(H_0, H_1, H_lz77)` in milli-bits/byte.
    pub h_emp_milli_bpb: u64,
    /// Actual stored/wire cost `(actual_stored_bytes * 8_000) / raw_bytes` in milli-bits/byte.
    pub actual_wire_milli_bpb: u64,
    /// Excess overhead above empirical floor in parts-per-million (`0` if `actual <= floor`).
    pub overhead_above_floor_ppm: u64,
    /// True iff `actual_wire_milli_bpb * 100 <= h_emp_milli_bpb * 115` (within 15% of floor).
    pub diminishing_returns_reached: bool,
    /// Canonical SHA-256 digest of the corpus bytes.
    pub corpus_sha256_hex: String,
}

impl InfoBudgetReport {
    /// Emits an `A11` `CardKind::InfoBudget` [`GalaxyBrainCard`] bound to this
    /// empirical entropy budget analysis.
    pub fn to_galaxy_brain_card(
        &self,
        trace_id: &str,
        git_sha: &str,
        object_format: &str,
    ) -> Result<GalaxyBrainCard, GalaxyBrainRefusal> {
        let matrix = compiled_matrix(DecisionDomain::IvmMaintenance);
        // Map proximity to empirical entropy floor onto a calibrated integer posterior:
        // diminishing_returns_reached -> favor keeping current codec (low marginal benefit);
        // large headroom (> 50% overhead) -> favor further compression investment.
        let posterior: [u64; 3] = if self.diminishing_returns_reached {
            [900_000, 100_000, 0]
        } else if self.overhead_above_floor_ppm <= 500_000 {
            [300_000, 600_000, 100_000]
        } else {
            [50_000, 250_000, 700_000]
        };
        let outcome = matrix.evaluate(DecisionInput::calibrated(&posterior, 32, 1));
        let card_fmt = if object_format == "sha256" {
            "sha256"
        } else {
            "sha1"
        };
        let resolved_sha = if git_sha.is_empty() {
            if card_fmt == "sha256" {
                "0000000000000000000000000000000000000000000000000000000000000000"
            } else {
                "0000000000000000000000000000000000000000"
            }
        } else {
            git_sha
        };
        let links = ArtifactGraphLinks::try_new(
            "CLM-INFO-ENTROPY-FLOOR",
            format!(
                "info-budget-{}-hemp-{}-wire-{}",
                self.corpus_label, self.h_emp_milli_bpb, self.actual_wire_milli_bpb
            ),
            outcome.policy_id_hex(),
            trace_id,
            resolved_sha,
            card_fmt,
        )?;
        let regime = if self.diminishing_returns_reached {
            "diminishing_returns_within_15pct_of_empirical_floor"
        } else {
            "compression_headroom_above_empirical_floor"
        };
        GalaxyBrainCard::from_decision_outcome(
            CardKind::InfoBudget,
            &outcome,
            &posterior,
            links,
            &[regime, "integer_milli_bits_per_byte_h0_h1_lz77_zero_float"],
        )
    }

    /// Deterministic canonical JSON receipt (`frankengit.info-budget.v1`).
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(384);
        let _ = write!(
            out,
            "{{\"schema\":\"{INFO_BUDGET_SCHEMA}\",\"schema_version\":1,\"corpus_label\":\"{}\",\"raw_bytes\":{},\"actual_stored_bytes\":{},\"h0_milli_bpb\":{},\"h1_milli_bpb\":{},\"lz77_milli_bpb\":{},\"lz77_phrase_count\":{},\"h_emp_milli_bpb\":{},\"actual_wire_milli_bpb\":{},\"overhead_above_floor_ppm\":{},\"diminishing_returns_reached\":{},\"corpus_sha256\":\"{}\"}}",
            self.corpus_label.replace('"', ""),
            self.raw_bytes,
            self.actual_stored_bytes,
            self.h0_milli_bpb,
            self.h1_milli_bpb,
            self.lz77_milli_bpb,
            self.lz77_phrase_count,
            self.h_emp_milli_bpb,
            self.actual_wire_milli_bpb,
            self.overhead_above_floor_ppm,
            self.diminishing_returns_reached,
            self.corpus_sha256_hex,
        );
        out
    }
}

/// Exact integer fixed-point `log2(n) * 1000` (milli-bits, accurate within 1 milli-bit,
/// ZERO floating-point operations).
#[must_use]
pub fn log2_milli(n: u64) -> u64 {
    if n <= 1 {
        return 0;
    }
    let msb = 63 - n.leading_zeros();
    let integer_part = u64::from(msb) * 1_000;
    if msb <= 6 {
        let scaled = (n << (6 - msb)) as usize;
        let idx = scaled - 64;
        return integer_part + LOG2_MILLI_LUT[idx];
    }
    let shift = msb - 6;
    let idx = ((n >> shift) as usize) - 64;
    let base = LOG2_MILLI_LUT[idx];
    let next = LOG2_MILLI_LUT[idx + 1];
    // Linearly interpolate using up to 10 fractional bits below the LUT index.
    let frac_bits = shift.min(10);
    let frac = (n >> (shift - frac_bits)) & ((1u64 << frac_bits) - 1);
    let interp = ((next - base) * frac + (1u64 << (frac_bits - 1))) >> frac_bits;
    integer_part + base + interp
}

/// Computes exact integer empirical conditional entropy bounds (`H_0`, `H_1`, `H_lz77`)
/// over `corpus` and compares them against `actual_stored_bytes`.
pub fn evaluate_entropy_floor(
    corpus_label: impl Into<String>,
    corpus: &[u8],
    actual_stored_bytes: u64,
) -> Result<InfoBudgetReport, EntropyFloorRefusal> {
    if corpus.is_empty() {
        return Err(EntropyFloorRefusal::EmptyCorpus);
    }
    if corpus.len() > MAX_ENTROPY_CORPUS_BYTES {
        return Err(EntropyFloorRefusal::CorpusTooLarge {
            observed: corpus.len(),
            max: MAX_ENTROPY_CORPUS_BYTES,
        });
    }

    let n = corpus.len() as u64;

    // 1. Order-0 empirical Shannon entropy H_0(X) in milli-bits/byte.
    let mut freq0 = [0u64; 256];
    for &b in corpus {
        freq0[usize::from(b)] += 1;
    }
    let total_n_log_n = u128::from(n) * u128::from(log2_milli(n));
    let mut sum_c_log_c: u128 = 0;
    for &c in &freq0 {
        if c > 0 {
            sum_c_log_c += u128::from(c) * u128::from(log2_milli(c));
        }
    }
    let h0_milli_bpb =
        (total_n_log_n.saturating_sub(sum_c_log_c) / u128::from(n)).min(8_000) as u64;

    // 2. Order-1 Markov conditional entropy H_1(X_t | X_{t-1}) in milli-bits/byte,
    //    with finite-sample support floor (`c_p >= 64`) and integer Miller-Madow
    //    bias correction (`(k_p - 1) * 721` milli-bits where `1 / (2 ln 2) ~= 0.721`)
    //    so undersampled random byte streams are never falsely underestimated!
    const MIN_ORDER1_CONTEXT_SUPPORT: u64 = 64;
    const MILLER_MADOW_MILLI_BITS: u128 = 721;
    let h1_milli_bpb = if corpus.len() < 2 {
        h0_milli_bpb
    } else {
        let mut prev_counts = [0u64; 256];
        let mut pair_counts = vec![0u64; 256 * 256];
        for w in corpus.windows(2) {
            let p = usize::from(w[0]);
            let c = usize::from(w[1]);
            prev_counts[p] += 1;
            pair_counts[p * 256 + c] += 1;
        }
        let mut num: u128 = 0;
        for p in 0..256 {
            let pc = prev_counts[p];
            if pc == 0 {
                continue;
            }
            if pc < MIN_ORDER1_CONTEXT_SUPPORT {
                // Undersampled context falls back conservatively to order-0 rate.
                num += u128::from(pc) * u128::from(h0_milli_bpb);
                continue;
            }
            let p_term = u128::from(pc) * u128::from(log2_milli(pc));
            let mut row_sum: u128 = 0;
            let mut distinct_next: u64 = 0;
            let row_base = p * 256;
            for c in 0..256 {
                let cc = pair_counts[row_base + c];
                if cc > 0 {
                    distinct_next += 1;
                    row_sum += u128::from(cc) * u128::from(log2_milli(cc));
                }
            }
            let raw_ctx = p_term.saturating_sub(row_sum);
            let mm_bias = u128::from(distinct_next.saturating_sub(1)) * MILLER_MADOW_MILLI_BITS;
            let corrected_ctx = raw_ctx
                .saturating_add(mm_bias)
                .min(u128::from(pc) * u128::from(h0_milli_bpb));
            num += corrected_ctx;
        }
        let transitions = (corpus.len() - 1) as u64;
        (num / u128::from(transitions)).min(u128::from(h0_milli_bpb)) as u64
    };

    // 3. Deterministic greedy 4 KiB sliding-window LZ77 parse lower bound.
    let lz77_phrase_count = count_greedy_lz77_phrases(corpus);
    let lz77_total_milli_bits =
        u128::from(lz77_phrase_count) * u128::from(log2_milli(lz77_phrase_count.max(2)) + 1_000);
    let lz77_milli_bpb = (lz77_total_milli_bits / u128::from(n)).min(8_000) as u64;

    let h_emp_milli_bpb = h0_milli_bpb.min(h1_milli_bpb).min(lz77_milli_bpb);
    let actual_wire_milli_bpb =
        (u128::from(actual_stored_bytes).saturating_mul(8_000) / u128::from(n)) as u64;

    let overhead_above_floor_ppm = if actual_wire_milli_bpb <= h_emp_milli_bpb {
        0
    } else {
        let excess = actual_wire_milli_bpb - h_emp_milli_bpb;
        (u128::from(excess).saturating_mul(u128::from(PPM_SCALE))
            / u128::from(h_emp_milli_bpb.max(1))) as u64
    };

    let diminishing_returns_reached = u128::from(actual_wire_milli_bpb).saturating_mul(100)
        <= u128::from(h_emp_milli_bpb).saturating_mul(u128::from(DIMINISHING_RETURNS_PCT));

    let digest = sha256_digest(corpus);
    let mut corpus_sha256_hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(corpus_sha256_hex, "{b:02x}");
    }

    Ok(InfoBudgetReport {
        corpus_label: corpus_label.into(),
        raw_bytes: n,
        actual_stored_bytes,
        h0_milli_bpb,
        h1_milli_bpb,
        lz77_milli_bpb,
        lz77_phrase_count,
        h_emp_milli_bpb,
        actual_wire_milli_bpb,
        overhead_above_floor_ppm,
        diminishing_returns_reached,
        corpus_sha256_hex,
    })
}

/// Deterministic bounded-window (`4096` bytes) greedy LZ77 phrase counter using a
/// fixed 4096-entry 3-byte hash table (safe Rust only, linear `O(N)` worst-case time).
fn count_greedy_lz77_phrases(data: &[u8]) -> u64 {
    const WINDOW: usize = 4096;
    const HASH_BITS: usize = 12;
    const HASH_SIZE: usize = 1 << HASH_BITS;
    const MAX_MATCH: usize = 258;

    let mut head = [u32::MAX; HASH_SIZE];
    let mut phrases: u64 = 0;
    let mut i = 0usize;
    let len = data.len();

    while i < len {
        let mut best_len = 0usize;
        if i + 3 <= len {
            let h = hash3(data[i], data[i + 1], data[i + 2]) & (HASH_SIZE - 1);
            let prev = head[h];
            head[h] = i as u32;
            if prev != u32::MAX {
                let p = prev as usize;
                if i.saturating_sub(p) <= WINDOW {
                    let limit = MAX_MATCH.min(len - i);
                    while best_len < limit && data[p + best_len] == data[i + best_len] {
                        best_len += 1;
                    }
                }
            }
        }
        phrases += 1;
        if best_len >= 3 {
            let advance = best_len;
            // Insert intermediate 3-byte prefixes inside bounded match for better next-phrase discovery.
            let stop = (i + advance).min(len.saturating_sub(2));
            let mut k = i + 1;
            while k < stop {
                let h = hash3(data[k], data[k + 1], data[k + 2]) & (HASH_SIZE - 1);
                head[h] = k as u32;
                k += 1;
            }
            i += advance;
        } else {
            i += 1;
        }
    }
    phrases
}

#[inline]
const fn hash3(a: u8, b: u8, c: u8) -> usize {
    let v = (a as u32) | ((b as u32) << 8) | ((c as u32) << 16);
    ((v.wrapping_mul(2_654_435_761)) >> 20) as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log2_milli_matches_exact_powers_of_two_and_monotone() {
        assert_eq!(log2_milli(0), 0);
        assert_eq!(log2_milli(1), 0);
        assert_eq!(log2_milli(2), 1_000);
        assert_eq!(log2_milli(4), 2_000);
        assert_eq!(log2_milli(256), 8_000);
        assert_eq!(log2_milli(1024), 10_000);
        assert_eq!(log2_milli(65_536), 16_000);
        let mut prev = 0;
        for n in 1..=1024u64 {
            let cur = log2_milli(n);
            assert!(cur >= prev, "log2_milli must be monotone at {n}");
            prev = cur;
        }
    }

    #[test]
    fn distinguishes_incompressible_vs_repetitive_jsonl_and_emits_info_budget_card() {
        // 1. Synthetic pseudorandom incompressible stream (SHA-256 counter blocks): H_emp close to 8000 milli-bpb.
        let mut incompressible = Vec::with_capacity(8192);
        for blk in 0u32..256 {
            incompressible.extend_from_slice(&sha256_digest(&blk.to_be_bytes()));
        }
        let rep_rand = evaluate_entropy_floor("sha256-ctr-random", &incompressible, 8192)
            .expect("eval random");
        assert!(
            rep_rand.h0_milli_bpb >= 7_800,
            "random stream H_0 should be near 8000 milli-bpb, got {}",
            rep_rand.h0_milli_bpb
        );
        assert!(
            rep_rand.h_emp_milli_bpb >= 5_000,
            "random stream H_emp should remain high, got {}",
            rep_rand.h_emp_milli_bpb
        );

        // 2. Repetitive agent JSONL event stream: H_1 and LZ77 drop sharply below 1500 milli-bpb!
        let mut jsonl_text = String::new();
        for i in 0u32..200 {
            let _ = write!(
                jsonl_text,
                "{{\"schema\":\"frankengit.e2e.v1\",\"event\":\"step\",\"seq\":{i},\"status\":\"ok\",\"tenant\":\"1111111111111111\"}}\n"
            );
        }
        let jsonl = jsonl_text.as_bytes();
        let raw_len = jsonl.len() as u64;
        let rep_tight = evaluate_entropy_floor("agent-jsonl-tight", jsonl, raw_len / 12)
            .expect("eval tight jsonl");
        assert!(
            rep_tight.h_emp_milli_bpb < 1_500,
            "repetitive JSONL H_emp should be low, got {}",
            rep_tight.h_emp_milli_bpb
        );
        assert!(rep_tight.lz77_milli_bpb < rep_tight.h0_milli_bpb);

        // Compare tightly compressed vs bloated (3x amplification) storage!
        let rep_bloated = evaluate_entropy_floor("agent-jsonl-bloated", jsonl, raw_len * 3)
            .expect("eval bloated jsonl");
        assert!(!rep_bloated.diminishing_returns_reached);
        assert!(rep_bloated.overhead_above_floor_ppm > 1_000_000);

        for fmt in ["sha1", "sha256"] {
            let card = rep_tight
                .to_galaxy_brain_card("trace-a12-info", "", fmt)
                .expect("info_budget card");
            assert_eq!(card.card_kind, CardKind::InfoBudget);
            assert!(
                card.to_canonical_json()
                    .contains("\"card_kind\":\"info_budget\"")
            );
        }
        assert!(rep_tight.to_json().contains(INFO_BUDGET_SCHEMA));
    }

    #[test]
    fn refuses_empty_corpus() {
        assert_eq!(
            evaluate_entropy_floor("empty", &[], 0),
            Err(EntropyFloorRefusal::EmptyCorpus)
        );
    }
}
