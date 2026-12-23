//! Clean-room pure-Rust SHA-1 counter-cryptanalysis collision detector
//! (Marc Stevens 2013/2017 unavoidable bit-conditions + near-collision
//! differential-path verification, Plan section 11.6).
//!
//! # Algorithm
//!
//! Every published practical SHA-1 collision attack (including SHAttered
//! identical-prefix collisions and SHA-mbles chosen-prefix collisions) relies
//! on one of 32 local-collision disturbance vectors: 16 Type-I vectors
//! `I(43..52)` and 16 Type-II vectors `II(45..56)`.
//!
//! For every 64-byte compression block `(IHV_in, W[0..80])`:
//!
//! 1. **Unavoidable bit-condition (UBC) filter.** Evaluate 156 two-word
//!    bit-parity relations ordered by descending fan-out. On non-collision
//!    inputs the candidate 32-bit disturbance-vector mask collapses to zero
//!    after ~27 bit checks on average (~95.3% of random blocks require zero
//!    recompressions).
//! 2. **Differential-path recompression witness.** Only for disturbance
//!    vectors whose UBC bit survived, form the paired message schedule
//!    `W' = W ^ DM_dv` (derived algebraically from `(dv_type, K, B)` at
//!    compile time) and recompress backward from the saved intermediate state
//!    at step `t` (`58` or `65`) to step `0` to recover `IHV'_in`, then
//!    forward from step `t` to step `80` to compute `IHV'_out`.
//! 3. **Zero-false-positive confirmation.** A collision attack is reported if
//!    and only if `IHV'_out == IHV_out` across all 160 bits, which proves
//!    existence of a distinct colliding block `W' != W` sharing the exact
//!    output chaining value.
//!
//! # Operating modes
//!
//! * [`Sha1DcMode::StrictFailClosed`] (default for all production admission):
//!   aborts immediately at the colliding block with
//!   [`CollisionDefenseError::Suspected`].
//! * [`Sha1DcMode::ForensicReadonly`]: records the first [`CollisionEvidence`]
//!   while finishing the native FIPS 180-4 SHA-1 digest so read-only forensic
//!   tooling can inspect the colliding identity without admitting refs.

use core::simd::{Simd, cmp::SimdPartialOrd, num::SimdUint, simd_swizzle};

use crate::defense::{
    BlockVerdict, CollisionDefenseError, CollisionEvidence, CollisionVerdict, Sha1BlockContext,
    Sha1CollisionDetector,
};
use crate::hashing::{SHA1_INITIAL_STATE, SHA1_ROUND_CONSTANTS};

const BLOCK_BYTES: usize = 64;
const LENGTH_OFFSET: usize = 56;

/// Operating mode for [`Sha1DcHasher`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum Sha1DcMode {
    /// Default admission mode: fail closed immediately at the first confirmed
    /// collision block.
    #[default]
    StrictFailClosed,
    /// Read-only audit mode: continue hashing to obtain the exact native
    /// FIPS 180-4 SHA-1 digest while preserving the first observed collision
    /// witness. Never use this mode to admit refs or objects.
    ForensicReadonly,
}

/// Output of a [`Sha1DcMode::ForensicReadonly`] SHA-1 computation.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ForensicSha1Result {
    /// Exact native FIPS 180-4 SHA-1 digest of the input bytes.
    pub digest: [u8; 20],
    /// First confirmed cryptanalytic collision witness, if any.
    pub collision: Option<CollisionEvidence>,
}

/// Algebraic specification of one Marc Stevens SHA-1 disturbance vector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DisturbanceVectorSpec {
    /// Disturbance vector family: `1` for Type-I `I(K, B)`, `2` for Type-II `II(K, B)`.
    pub dv_type: u8,
    /// Disturbance start round `K`.
    pub round_k: u8,
    /// Disturbance bit offset `B` (`0` or `2`).
    pub bit_b: u8,
    /// Intermediate step from which backward/forward recompression starts (`58` or `65`).
    pub test_step: u8,
    /// Bit index (`0..32`) in the 32-bit UBC bitmask.
    pub bit_index: u8,
    /// Stable human-readable label recorded in [`CollisionEvidence::detail`].
    pub detail: &'static str,
}

impl DisturbanceVectorSpec {
    const fn new(
        dv_type: u8,
        round_k: u8,
        bit_b: u8,
        test_step: u8,
        bit_index: u8,
        detail: &'static str,
    ) -> Self {
        Self {
            dv_type,
            round_k,
            bit_b,
            test_step,
            bit_index,
            detail,
        }
    }
}

/// All 32 published SHA-1 disturbance vectors (16 Type-I `I(43..52)` and 16
/// Type-II `II(45..56)`), indexed by their bit position `0..32`.
pub const DISTURBANCE_VECTORS: [DisturbanceVectorSpec; 32] = [
    DisturbanceVectorSpec::new(
        1,
        43,
        0,
        58,
        0,
        "SHA-1 near-collision differential path I(43,0)",
    ),
    DisturbanceVectorSpec::new(
        1,
        44,
        0,
        58,
        1,
        "SHA-1 near-collision differential path I(44,0)",
    ),
    DisturbanceVectorSpec::new(
        1,
        45,
        0,
        58,
        2,
        "SHA-1 near-collision differential path I(45,0)",
    ),
    DisturbanceVectorSpec::new(
        1,
        46,
        0,
        58,
        3,
        "SHA-1 near-collision differential path I(46,0)",
    ),
    DisturbanceVectorSpec::new(
        1,
        46,
        2,
        58,
        4,
        "SHA-1 near-collision differential path I(46,2)",
    ),
    DisturbanceVectorSpec::new(
        1,
        47,
        0,
        58,
        5,
        "SHA-1 near-collision differential path I(47,0)",
    ),
    DisturbanceVectorSpec::new(
        1,
        47,
        2,
        58,
        6,
        "SHA-1 near-collision differential path I(47,2)",
    ),
    DisturbanceVectorSpec::new(
        1,
        48,
        0,
        58,
        7,
        "SHA-1 near-collision differential path I(48,0)",
    ),
    DisturbanceVectorSpec::new(
        1,
        48,
        2,
        58,
        8,
        "SHA-1 near-collision differential path I(48,2)",
    ),
    DisturbanceVectorSpec::new(
        1,
        49,
        0,
        58,
        9,
        "SHA-1 near-collision differential path I(49,0)",
    ),
    DisturbanceVectorSpec::new(
        1,
        49,
        2,
        58,
        10,
        "SHA-1 near-collision differential path I(49,2)",
    ),
    DisturbanceVectorSpec::new(
        1,
        50,
        0,
        65,
        11,
        "SHA-1 near-collision differential path I(50,0)",
    ),
    DisturbanceVectorSpec::new(
        1,
        50,
        2,
        65,
        12,
        "SHA-1 near-collision differential path I(50,2)",
    ),
    DisturbanceVectorSpec::new(
        1,
        51,
        0,
        65,
        13,
        "SHA-1 near-collision differential path I(51,0)",
    ),
    DisturbanceVectorSpec::new(
        1,
        51,
        2,
        65,
        14,
        "SHA-1 near-collision differential path I(51,2)",
    ),
    DisturbanceVectorSpec::new(
        1,
        52,
        0,
        65,
        15,
        "SHA-1 near-collision differential path I(52,0)",
    ),
    DisturbanceVectorSpec::new(
        2,
        45,
        0,
        58,
        16,
        "SHA-1 near-collision differential path II(45,0)",
    ),
    DisturbanceVectorSpec::new(
        2,
        46,
        0,
        58,
        17,
        "SHA-1 near-collision differential path II(46,0)",
    ),
    DisturbanceVectorSpec::new(
        2,
        46,
        2,
        58,
        18,
        "SHA-1 near-collision differential path II(46,2)",
    ),
    DisturbanceVectorSpec::new(
        2,
        47,
        0,
        58,
        19,
        "SHA-1 near-collision differential path II(47,0)",
    ),
    DisturbanceVectorSpec::new(
        2,
        48,
        0,
        58,
        20,
        "SHA-1 near-collision differential path II(48,0)",
    ),
    DisturbanceVectorSpec::new(
        2,
        49,
        0,
        58,
        21,
        "SHA-1 near-collision differential path II(49,0)",
    ),
    DisturbanceVectorSpec::new(
        2,
        49,
        2,
        58,
        22,
        "SHA-1 near-collision differential path II(49,2)",
    ),
    DisturbanceVectorSpec::new(
        2,
        50,
        0,
        65,
        23,
        "SHA-1 near-collision differential path II(50,0)",
    ),
    DisturbanceVectorSpec::new(
        2,
        50,
        2,
        65,
        24,
        "SHA-1 near-collision differential path II(50,2)",
    ),
    DisturbanceVectorSpec::new(
        2,
        51,
        0,
        65,
        25,
        "SHA-1 near-collision differential path II(51,0)",
    ),
    DisturbanceVectorSpec::new(
        2,
        51,
        2,
        65,
        26,
        "SHA-1 near-collision differential path II(51,2)",
    ),
    DisturbanceVectorSpec::new(
        2,
        52,
        0,
        65,
        27,
        "SHA-1 near-collision differential path II(52,0)",
    ),
    DisturbanceVectorSpec::new(
        2,
        53,
        0,
        65,
        28,
        "SHA-1 near-collision differential path II(53,0)",
    ),
    DisturbanceVectorSpec::new(
        2,
        54,
        0,
        65,
        29,
        "SHA-1 near-collision differential path II(54,0)",
    ),
    DisturbanceVectorSpec::new(
        2,
        55,
        0,
        65,
        30,
        "SHA-1 near-collision differential path II(55,0)",
    ),
    DisturbanceVectorSpec::new(
        2,
        56,
        0,
        65,
        31,
        "SHA-1 near-collision differential path II(56,0)",
    ),
];

/// Algebraically derive the 80-word XOR message-difference mask `DM[0..80]`
/// for disturbance vector `(dv_type, round_k, bit_b)` via forward/backward
/// SHA-1 message-schedule expansion and the 6-step local-collision operator.
#[must_use]
pub const fn derive_dv_mask(dv_type: u8, round_k: u8, bit_b: u8) -> [u32; 80] {
    let mut dv = [0_u32; 85];
    let start = (round_k as usize) + 5;
    dv[start + 15] = 1_u32 << (bit_b as u32);
    if dv_type == 2 {
        let shifted = ((bit_b as u32) + 31) & 31;
        dv[start + 1] = 1_u32 << shifted;
        dv[start + 3] = 1_u32 << shifted;
    }

    let mut idx = start + 16;
    while idx < 85 {
        dv[idx] = (dv[idx - 3] ^ dv[idx - 8] ^ dv[idx - 14] ^ dv[idx - 16]).rotate_left(1);
        idx += 1;
    }

    let mut back = start;
    while back > 0 {
        back -= 1;
        dv[back] = dv[back + 16].rotate_right(1) ^ dv[back + 13] ^ dv[back + 8] ^ dv[back + 2];
    }

    let mut dm = [0_u32; 80];
    let mut t = 0;
    while t < 80 {
        dm[t] = dv[t + 5]
            ^ dv[t + 4].rotate_left(5)
            ^ dv[t + 3]
            ^ dv[t + 2].rotate_left(30)
            ^ dv[t + 1].rotate_left(30)
            ^ dv[t].rotate_left(30);
        t += 1;
    }
    dm
}

const fn build_all_dv_masks() -> [[u32; 80]; 32] {
    let mut masks = [[0_u32; 80]; 32];
    let mut i = 0;
    while i < 32 {
        let spec = DISTURBANCE_VECTORS[i];
        masks[i] = derive_dv_mask(spec.dv_type, spec.round_k, spec.bit_b);
        i += 1;
    }
    masks
}

/// Compile-time algebraically derived 80-word differential masks for all 32
/// disturbance vectors.
pub const DV_MASKS: [[u32; 80]; 32] = build_all_dv_masks();

/// One unavoidable two-word message-schedule bit-parity check, evaluated
/// branchlessly via sign-bit arithmetic shift so non-collision blocks suffer
/// zero branch mispredictions and zero slice bounds checks.
macro_rules! ubc_eq_same {
    ($w:expr, $wa:literal, $wb:literal, $s:literal, $dvm:literal) => {
        !(((($w[$wa] ^ $w[$wb]) << (31 - $s)).cast_signed() >> 31).cast_unsigned() & $dvm)
    };
}

macro_rules! ubc_ne_same {
    ($w:expr, $wa:literal, $wb:literal, $s:literal, $dvm:literal) => {
        (((($w[$wa] ^ $w[$wb]) << (31 - $s)).cast_signed() >> 31).cast_unsigned()) | !$dvm
    };
}

macro_rules! ubc_eq {
    ($w:expr, $wa:literal, $sa:literal, $wb:literal, $sb:literal, $dvm:literal) => {
        !(((($w[$wa] << (31 - $sa)) ^ ($w[$wb] << (31 - $sb))).cast_signed() >> 31).cast_unsigned()
            & $dvm)
    };
}

macro_rules! ubc_ne {
    ($w:expr, $wa:literal, $sa:literal, $wb:literal, $sb:literal, $dvm:literal) => {
        (((($w[$wa] << (31 - $sa)) ^ ($w[$wb] << (31 - $sb))).cast_signed() >> 31).cast_unsigned())
            | !$dvm
    };
}

/// Evaluate all 156 unavoidable bit-conditions against an expanded 80-word
/// SHA-1 message schedule.
///
/// Bit `i` (`0..32`) is set in the returned mask if and only if every
/// unavoidable bit-condition for entry `i` of [`DISTURBANCE_VECTORS`] holds on
/// `schedule`.
#[inline]
#[must_use]
pub const fn ubc_check(w: &[u32; 80]) -> u32 {
    // Batch 1 (64 highest-pruning relations, 100% branchless; prunes ~78% of random blocks to 0)
    let mut mask = u32::MAX;
    mask &= ubc_eq_same!(w, 44, 45, 29, 0x0283_A080_u32)
        & ubc_eq!(w, 43, 4, 46, 29, 0x0808_0225_u32)
        & ubc_eq!(w, 44, 4, 47, 29, 0x1010_088A_u32)
        & ubc_eq_same!(w, 48, 49, 29, 0x60A0_8004_u32);
    mask &= ubc_eq!(w, 47, 4, 50, 29, 0x8201_2220_u32)
        & ubc_ne!(w, 41, 1, 42, 6, 0x0404_0100_u32)
        & ubc_ne!(w, 40, 1, 41, 6, 0x0100_4040_u32)
        & ubc_eq_same!(w, 46, 47, 29, 0x1818_0801_u32);
    mask &= ubc_ne!(w, 39, 1, 40, 6, 0x0040_1010_u32)
        & ubc_eq_same!(w, 40, 41, 29, 0x800A_00A2_u32)
        & ubc_eq_same!(w, 53, 54, 29, 0x6022_0800_u32)
        & ubc_eq_same!(w, 45, 47, 6, 0x0000_4440_u32);
    mask &= ubc_eq_same!(w, 49, 50, 29, 0xC281_0008_u32)
        & ubc_eq_same!(w, 44, 46, 6, 0x0000_1110_u32)
        & ubc_eq_same!(w, 47, 48, 29, 0x3030_2002_u32)
        & ubc_eq_same!(w, 45, 46, 29, 0x0A0A_8200_u32);
    mask &= ubc_eq!(w, 42, 6, 43, 1, 0x0404_0000_u32)
        & ubc_eq!(w, 41, 4, 44, 29, 0x0081_2025_u32)
        & ubc_eq!(w, 46, 4, 49, 29, 0x4080_8888_u32)
        & ubc_eq_same!(w, 47, 49, 6, 0x0000_4400_u32);
    mask &= ubc_ne!(w, 36, 1, 37, 6, 0x0004_1040_u32)
        & ubc_eq!(w, 46, 6, 47, 1, 0x0100_0010_u32)
        & ubc_eq!(w, 45, 4, 48, 29, 0x2020_2224_u32)
        & ubc_ne!(w, 44, 1, 45, 6, 0x0040_4000_u32);
    mask &= ubc_eq!(w, 42, 4, 45, 29, 0x0202_808A_u32)
        & ubc_eq_same!(w, 52, 53, 29, 0x3011_0200_u32)
        & ubc_eq_same!(w, 42, 44, 6, 0x0000_0110_u32)
        & ubc_eq_same!(w, 43, 45, 6, 0x0000_0440_u32);
    mask &= ubc_eq!(w, 40, 6, 41, 1, 0x0040_1000_u32)
        & ubc_eq!(w, 40, 4, 43, 29, 0x8020_080A_u32)
        & ubc_eq!(w, 37, 4, 40, 29, 0x5002_0021_u32)
        & ubc_eq!(w, 41, 6, 42, 1, 0x0100_4000_u32);
    mask &= ubc_eq!(w, 47, 6, 48, 1, 0x0400_0040_u32)
        & ubc_eq_same!(w, 51, 52, 29, 0x1808_0080_u32)
        & ubc_eq!(w, 39, 4, 42, 29, 0x4010_0205_u32)
        & ubc_eq_same!(w, 46, 48, 6, 0x0000_1100_u32);
    mask &= ubc_ne!(w, 35, 1, 36, 6, 0x0000_0410_u32)
        & ubc_eq_same!(w, 50, 51, 29, 0x8A02_0020_u32)
        & ubc_eq_same!(w, 43, 44, 29, 0x00A1_2820_u32)
        & ubc_eq!(w, 50, 6, 51, 1, 0x0004_1000_u32);
    mask &= ubc_eq!(w, 38, 4, 41, 29, 0xA008_0082_u32)
        & ubc_ne_same!(w, 50, 54, 1, 0x0040_0000_u32)
        & ubc_eq!(w, 38, 5, 42, 30, 0x0100_0000_u32)
        & ubc_eq_same!(w, 53, 55, 6, 0x0400_0000_u32);
    mask &= ubc_eq_same!(w, 42, 43, 29, 0x0030_0A08_u32)
        & ubc_ne!(w, 37, 1, 38, 6, 0x0000_4100_u32)
        & ubc_eq!(w, 48, 4, 51, 29, 0x0802_8880_u32)
        & ubc_ne!(w, 61, 2, 62, 7, 0x0004_0010_u32);
    mask &= ubc_ne_same!(w, 39, 41, 4, 0x4000_0005_u32)
        & ubc_eq!(w, 49, 4, 52, 29, 0x1009_2200_u32)
        & ubc_ne_same!(w, 42, 50, 1, 0x0000_0400_u32)
        & ubc_eq!(w, 45, 6, 46, 1, 0x0040_0000_u32);
    mask &= ubc_eq_same!(w, 55, 56, 29, 0x8210_8000_u32)
        & ubc_ne!(w, 37, 0, 42, 30, 0x0100_0000_u32)
        & ubc_ne_same!(w, 46, 48, 1, 0x0400_0000_u32)
        & ubc_eq_same!(w, 54, 55, 29, 0xC088_2000_u32);
    mask &= ubc_eq!(w, 50, 4, 53, 29, 0x2012_8800_u32)
        & ubc_eq_same!(w, 48, 50, 6, 0x0004_1000_u32)
        & ubc_ne_same!(w, 45, 47, 29, 0x0000_008A_u32)
        & ubc_ne_same!(w, 44, 46, 29, 0x0000_0025_u32);
    mask &= ubc_eq_same!(w, 41, 43, 6, 0x0000_0040_u32)
        & ubc_eq!(w, 49, 6, 50, 1, 0x0000_0400_u32)
        & ubc_ne_same!(w, 45, 47, 1, 0x0100_0000_u32)
        & ubc_eq!(w, 48, 6, 49, 1, 0x0000_0100_u32);
    if mask == 0 {
        return 0;
    }
    ubc_check_tail(w, mask)
}

#[inline(never)]
const fn ubc_check_tail(w: &[u32; 80], mut mask: u32) -> u32 {
    // Batch 2 (next 16 relations, branchless; cumulative ~88% pruned to 0)
    mask &= ubc_eq!(w, 36, 4, 40, 29, 0x0011_0208_u32)
        & ubc_ne!(w, 38, 0, 43, 30, 0x0400_0000_u32)
        & ubc_eq!(w, 37, 5, 41, 30, 0x0040_0000_u32)
        & ubc_eq!(w, 54, 4, 57, 29, 0x0880_0000_u32);
    mask &= ubc_eq!(w, 37, 1, 37, 6, 0x0000_4000_u32)
        & ubc_eq!(w, 51, 4, 54, 29, 0x4028_2000_u32)
        & ubc_ne_same!(w, 37, 39, 4, 0x5000_0001_u32)
        & ubc_ne!(w, 63, 2, 64, 7, 0x0000_0100_u32);
    mask &= ubc_eq_same!(w, 40, 42, 6, 0x0000_0010_u32)
        & ubc_eq!(w, 39, 6, 40, 1, 0x0000_0400_u32)
        & ubc_eq_same!(w, 41, 42, 29, 0x0018_0284_u32)
        & ubc_eq!(w, 39, 4, 43, 29, 0x0200_8000_u32);
    mask &= ubc_ne_same!(w, 38, 40, 4, 0xA000_0002_u32)
        & ubc_ne!(w, 36, 0, 41, 30, 0x0040_0000_u32)
        & ubc_eq!(w, 39, 5, 43, 30, 0x0400_0000_u32)
        & ubc_eq_same!(w, 52, 54, 6, 0x0100_0000_u32);
    if mask == 0 {
        return 0;
    }
    // Remaining 76 relations, guarded by surviving DV bitmask, branchless parity.
    if (mask & 0x0820_0000_u32) != 0 {
        mask &= ubc_eq_same!(w, 56, 57, 29, 0x0820_0000_u32);
    }
    if (mask & 0x0000_0040_u32) != 0 {
        mask &= ubc_ne!(w, 62, 2, 63, 7, 0x0000_0040_u32);
    }
    if (mask & 0x0004_0000_u32) != 0 {
        mask &= ubc_ne_same!(w, 47, 51, 1, 0x0004_0000_u32);
    }
    if (mask & 0x0000_1000_u32) != 0 {
        mask &= ubc_ne_same!(w, 43, 51, 1, 0x0000_1000_u32);
    }
    if (mask & 0x0000_4000_u32) != 0 {
        mask &= ubc_eq!(w, 51, 6, 52, 1, 0x0000_4000_u32);
    }
    if (mask & 0x0000_0888_u32) != 0 {
        mask &= ubc_ne_same!(w, 47, 49, 29, 0x0000_0888_u32);
    }
    if (mask & 0x0000_0224_u32) != 0 {
        mask &= ubc_ne_same!(w, 46, 48, 29, 0x0000_0224_u32);
    }
    if (mask & 0x0000_0400_u32) != 0 {
        mask &= ubc_ne_same!(w, 38, 40, 1, 0x0000_0400_u32);
    }
    if (mask & 0x1080_0000_u32) != 0 {
        mask &= ubc_eq_same!(w, 57, 58, 29, 0x1080_0000_u32);
    }
    if (mask & 0x0100_0000_u32) != 0 {
        mask &= ubc_ne_same!(w, 51, 55, 1, 0x0100_0000_u32);
    }
    if (mask & 0x2800_0000_u32) != 0 {
        mask &= ubc_ne_same!(w, 36, 38, 4, 0x2800_0000_u32);
    }
    if (mask & 0x0040_0000_u32) != 0 {
        mask &= ubc_eq_same!(w, 51, 53, 6, 0x0040_0000_u32);
    }
    if (mask & 0x0400_0000_u32) != 0 {
        mask &= ubc_ne_same!(w, 52, 56, 1, 0x0400_0000_u32);
    }
    if (mask & 0x0000_0002_u32) != 0 {
        mask &= ubc_ne!(w, 59, 0, 64, 30, 0x0000_0002_u32);
    }
    if (mask & 0x8090_8000_u32) != 0 {
        mask &= ubc_eq!(w, 52, 4, 55, 29, 0x8090_8000_u32);
    }
    if (mask & 0x1200_0000_u32) != 0 {
        mask &= ubc_eq!(w, 55, 4, 58, 29, 0x1200_0000_u32);
    }
    if (mask & 0x0001_0004_u32) != 0 {
        mask &= ubc_ne!(w, 63, 1, 64, 6, 0x0001_0004_u32);
    }
    if (mask & 0x0100_0000_u32) != 0 {
        mask &= ubc_eq!(w, 54, 6, 55, 1, 0x0100_0000_u32);
    }
    if (mask & 0x0000_2220_u32) != 0 {
        mask &= ubc_ne_same!(w, 48, 50, 29, 0x0000_2220_u32);
    }
    if (mask & 0x2000_0000_u32) != 0 {
        mask &= ubc_eq!(w, 58, 4, 62, 29, 0x2000_0000_u32);
    }
    if (mask & 0x0000_0001_u32) != 0 {
        mask &= ubc_ne!(w, 58, 0, 63, 30, 0x0000_0001_u32);
    }
    if (mask & 0x8000_0000_u32) != 0 {
        mask &= ubc_eq!(w, 44, 4, 48, 29, 0x8000_0000_u32);
    }
    if (mask & 0x0040_0000_u32) != 0 {
        mask &= ubc_eq!(w, 53, 6, 54, 1, 0x0040_0000_u32);
    }
    if (mask & 0x0001_2200_u32) != 0 {
        mask &= ubc_ne_same!(w, 50, 52, 29, 0x0001_2200_u32);
    }
    if (mask & 0x0002_0008_u32) != 0 {
        mask &= ubc_ne!(w, 61, 0, 62, 5, 0x0002_0008_u32);
    }
    if (mask & 0x0008_0084_u32) != 0 {
        mask &= ubc_eq!(w, 35, 4, 39, 29, 0x0008_0084_u32);
    }
    if (mask & 0x0000_8880_u32) != 0 {
        mask &= ubc_ne_same!(w, 49, 51, 29, 0x0000_8880_u32);
    }
    if (mask & 0x0220_0000_u32) != 0 {
        mask &= ubc_eq!(w, 53, 4, 56, 29, 0x0220_0000_u32);
    }
    if (mask & 0x0000_4000_u32) != 0 {
        mask &= ubc_eq!(w, 35, 5, 39, 30, 0x0000_4000_u32);
    }
    if (mask & 0x1000_0000_u32) != 0 {
        mask &= ubc_eq!(w, 41, 4, 45, 29, 0x1000_0000_u32);
    }
    if (mask & 0x0400_0000_u32) != 0 {
        mask &= ubc_eq!(w, 55, 6, 56, 1, 0x0400_0000_u32);
    }
    if (mask & 0x0030_8000_u32) != 0 {
        mask &= ubc_ne_same!(w, 53, 56, 29, 0x0030_8000_u32);
    }
    if (mask & 0x2800_0000_u32) != 0 {
        mask &= ubc_eq!(w, 56, 4, 59, 29, 0x2800_0000_u32);
    }
    if (mask & 0x0000_0001_u32) != 0 {
        mask &= ubc_eq!(w, 59, 5, 63, 30, 0x0000_0001_u32);
    }
    if (mask & 0x000A_0800_u32) != 0 {
        mask &= ubc_ne_same!(w, 51, 54, 29, 0x000A_0800_u32);
    }
    if (mask & 0x0020_0800_u32) != 0 {
        mask &= ubc_eq!(w, 37, 4, 41, 29, 0x0020_0800_u32);
    }
    if (mask & 0x0080_2000_u32) != 0 {
        mask &= ubc_eq!(w, 38, 4, 42, 29, 0x0080_2000_u32);
    }
    if (mask & 0x0001_0004_u32) != 0 {
        mask &= ubc_ne!(w, 60, 0, 61, 5, 0x0001_0004_u32);
    }
    if (mask & 0x0008_0020_u32) != 0 {
        mask &= ubc_ne!(w, 62, 0, 63, 5, 0x0008_0020_u32);
    }
    if (mask & 0x0010_0000_u32) != 0 {
        mask &= ubc_ne!(w, 35, 30, 40, 28, 0x0010_0000_u32);
    }
    if (mask & 0x0800_0000_u32) != 0 {
        mask &= ubc_eq!(w, 40, 3, 44, 28, 0x0800_0000_u32);
    }
    if (mask & 0x1000_0000_u32) != 0 {
        mask &= ubc_eq!(w, 41, 3, 45, 28, 0x1000_0000_u32);
    }
    if (mask & 0x0000_4000_u32) != 0 {
        mask &= ubc_eq_same!(w, 49, 51, 6, 0x0000_4000_u32);
    }
    if (mask & 0x8000_000A_u32) != 0 {
        mask &= ubc_ne_same!(w, 40, 42, 4, 0x8000_000A_u32);
    }
    if (mask & 0x0000_0800_u32) != 0 {
        mask &= ubc_ne_same!(w, 36, 37, 4, 0x0000_0800_u32);
    }
    if (mask & 0x0020_0000_u32) != 0 {
        mask &= ubc_ne!(w, 36, 30, 41, 28, 0x0020_0000_u32);
    }
    if (mask & 0x0020_0000_u32) != 0 {
        mask &= ubc_eq!(w, 37, 3, 41, 28, 0x0020_0000_u32);
    }
    if (mask & 0x0080_0000_u32) != 0 {
        mask &= ubc_eq!(w, 38, 3, 42, 28, 0x0080_0000_u32);
    }
    if (mask & 0x2000_0000_u32) != 0 {
        mask &= ubc_eq!(w, 42, 3, 46, 28, 0x2000_0000_u32);
    }
    if (mask & 0x4000_0000_u32) != 0 {
        mask &= ubc_eq!(w, 43, 3, 47, 28, 0x4000_0000_u32);
    }
    if (mask & 0x1000_0000_u32) != 0 {
        mask &= ubc_ne_same!(w, 58, 61, 29, 0x1000_0000_u32);
    }
    if (mask & 0x8000_0000_u32) != 0 {
        mask &= ubc_eq!(w, 60, 4, 64, 29, 0x8000_0000_u32);
    }
    if (mask & 0x0000_0002_u32) != 0 {
        mask &= ubc_eq!(w, 60, 5, 64, 30, 0x0000_0002_u32);
    }
    if (mask & 0x0008_2000_u32) != 0 {
        mask &= ubc_eq!(w, 35, 3, 39, 28, 0x0008_2000_u32);
    }
    if (mask & 0x0000_A000_u32) != 0 {
        mask &= ubc_ne_same!(w, 48, 55, 29, 0x0000_A000_u32);
    }
    if (mask & 0x0A00_0000_u32) != 0 {
        mask &= ubc_ne_same!(w, 56, 59, 29, 0x0A00_0000_u32);
    }
    if (mask & 0x2200_0000_u32) != 0 {
        mask &= ubc_eq_same!(w, 58, 59, 29, 0x2200_0000_u32);
    }
    if (mask & 0x0010_0080_u32) != 0 {
        mask &= ubc_ne!(w, 63, 0, 64, 5, 0x0010_0080_u32);
    }
    if (mask & 0x0010_0000_u32) != 0 {
        mask &= ubc_eq!(w, 36, 3, 40, 28, 0x0010_0000_u32);
    }
    if (mask & 0x0000_2000_u32) != 0 {
        mask &= ubc_ne_same!(w, 37, 38, 4, 0x0000_2000_u32);
    }
    if (mask & 0x0080_0000_u32) != 0 {
        mask &= ubc_ne!(w, 37, 30, 42, 28, 0x0080_0000_u32);
    }
    if (mask & 0x0000_8000_u32) != 0 {
        mask &= ubc_ne_same!(w, 38, 39, 4, 0x0000_8000_u32);
    }
    if (mask & 0x0200_0000_u32) != 0 {
        mask &= ubc_ne!(w, 38, 30, 43, 28, 0x0200_0000_u32);
    }
    if (mask & 0x0200_0000_u32) != 0 {
        mask &= ubc_eq!(w, 39, 3, 43, 28, 0x0200_0000_u32);
    }
    if (mask & 0x0800_0000_u32) != 0 {
        mask &= ubc_ne!(w, 39, 30, 44, 28, 0x0800_0000_u32);
    }
    if (mask & 0x0800_0000_u32) != 0 {
        mask &= ubc_eq!(w, 40, 4, 44, 29, 0x0800_0000_u32);
    }
    if (mask & 0x2000_0000_u32) != 0 {
        mask &= ubc_eq!(w, 42, 4, 46, 29, 0x2000_0000_u32);
    }
    if (mask & 0x4000_0000_u32) != 0 {
        mask &= ubc_eq!(w, 43, 4, 47, 29, 0x4000_0000_u32);
    }
    if (mask & 0x8000_0000_u32) != 0 {
        mask &= ubc_eq!(w, 44, 3, 48, 28, 0x8000_0000_u32);
    }
    if (mask & 0x0080_0000_u32) != 0 {
        mask &= ubc_ne_same!(w, 55, 58, 29, 0x0080_0000_u32);
    }
    if (mask & 0x4000_0000_u32) != 0 {
        mask &= ubc_eq!(w, 57, 4, 59, 29, 0x4000_0000_u32);
    }
    if (mask & 0x1000_0000_u32) != 0 {
        mask &= ubc_eq!(w, 57, 4, 61, 29, 0x1000_0000_u32);
    }
    if (mask & 0x4000_0000_u32) != 0 {
        mask &= ubc_eq!(w, 59, 4, 63, 29, 0x4000_0000_u32);
    }
    if (mask & 0x0800_0000_u32) != 0 {
        mask &= ubc_eq_same!(w, 59, 60, 29, 0x0800_0000_u32);
    }
    if (mask & 0x0000_0001_u32) != 0 {
        mask &= ubc_ne!(w, 61, 1, 62, 6, 0x0000_0001_u32);
    }
    if (mask & 0x0000_0002_u32) != 0 {
        mask &= ubc_ne!(w, 62, 1, 63, 6, 0x0000_0002_u32);
    }
    mask
}

#[inline]
const fn sha1_choose(x: u32, y: u32, z: u32) -> u32 {
    ((y ^ z) & x) ^ z
}

#[inline]
const fn sha1_parity(x: u32, y: u32, z: u32) -> u32 {
    x ^ y ^ z
}

#[inline]
const fn sha1_majority(x: u32, y: u32, z: u32) -> u32 {
    (x & y) | (z & (x | y))
}

macro_rules! fwd_round {
    ($f:ident, $k:expr, $w:expr, $a:ident, $b:ident, $c:ident, $d:ident, $e:ident) => {
        let tmp = $e
            .wrapping_add($w)
            .wrapping_add($k)
            .wrapping_add($f($b, $c, $d));
        $e = tmp.wrapping_add($a.rotate_left(5));
        $b = $b.rotate_left(30);
    };
}

macro_rules! bwd_round {
    ($f:ident, $k:expr, $w:expr, $na:ident, $a:ident, $b:ident, $c:ident, $d:ident) => {
        $b = $b.rotate_right(30);
        let tmp = $w
            .wrapping_add($k)
            .wrapping_add($f($b, $c, $d))
            .wrapping_add($a.rotate_left(5));
        $na = $na.wrapping_sub(tmp);
    };
}

/// Compress one block with unrolled 4-phase register renaming while capturing
/// the working states immediately prior to round 58 and round 65.
#[inline]
const fn sha1_rounds_capturing_states(
    ihv_in: [u32; 5],
    sched: &[u32; 80],
) -> ([u32; 5], [u32; 5], [u32; 5]) {
    let [mut wa, mut wb, mut wc, mut wd, mut we] = ihv_in;

    // Rounds 0..20
    let mut round = 0;
    while round < 20 {
        fwd_round!(
            sha1_choose,
            SHA1_ROUND_CONSTANTS[0],
            sched[round],
            wa,
            wb,
            wc,
            wd,
            we
        );
        fwd_round!(
            sha1_choose,
            SHA1_ROUND_CONSTANTS[0],
            sched[round + 1],
            we,
            wa,
            wb,
            wc,
            wd
        );
        fwd_round!(
            sha1_choose,
            SHA1_ROUND_CONSTANTS[0],
            sched[round + 2],
            wd,
            we,
            wa,
            wb,
            wc
        );
        fwd_round!(
            sha1_choose,
            SHA1_ROUND_CONSTANTS[0],
            sched[round + 3],
            wc,
            wd,
            we,
            wa,
            wb
        );
        fwd_round!(
            sha1_choose,
            SHA1_ROUND_CONSTANTS[0],
            sched[round + 4],
            wb,
            wc,
            wd,
            we,
            wa
        );
        round += 5;
    }
    // Rounds 20..40
    while round < 40 {
        fwd_round!(
            sha1_parity,
            SHA1_ROUND_CONSTANTS[1],
            sched[round],
            wa,
            wb,
            wc,
            wd,
            we
        );
        fwd_round!(
            sha1_parity,
            SHA1_ROUND_CONSTANTS[1],
            sched[round + 1],
            we,
            wa,
            wb,
            wc,
            wd
        );
        fwd_round!(
            sha1_parity,
            SHA1_ROUND_CONSTANTS[1],
            sched[round + 2],
            wd,
            we,
            wa,
            wb,
            wc
        );
        fwd_round!(
            sha1_parity,
            SHA1_ROUND_CONSTANTS[1],
            sched[round + 3],
            wc,
            wd,
            we,
            wa,
            wb
        );
        fwd_round!(
            sha1_parity,
            SHA1_ROUND_CONSTANTS[1],
            sched[round + 4],
            wb,
            wc,
            wd,
            we,
            wa
        );
        round += 5;
    }
    // Rounds 40..55
    while round < 55 {
        fwd_round!(
            sha1_majority,
            SHA1_ROUND_CONSTANTS[2],
            sched[round],
            wa,
            wb,
            wc,
            wd,
            we
        );
        fwd_round!(
            sha1_majority,
            SHA1_ROUND_CONSTANTS[2],
            sched[round + 1],
            we,
            wa,
            wb,
            wc,
            wd
        );
        fwd_round!(
            sha1_majority,
            SHA1_ROUND_CONSTANTS[2],
            sched[round + 2],
            wd,
            we,
            wa,
            wb,
            wc
        );
        fwd_round!(
            sha1_majority,
            SHA1_ROUND_CONSTANTS[2],
            sched[round + 3],
            wc,
            wd,
            we,
            wa,
            wb
        );
        fwd_round!(
            sha1_majority,
            SHA1_ROUND_CONSTANTS[2],
            sched[round + 4],
            wb,
            wc,
            wd,
            we,
            wa
        );
        round += 5;
    }
    // Rounds 55..58, then capture state_58, then rounds 58..60
    fwd_round!(
        sha1_majority,
        SHA1_ROUND_CONSTANTS[2],
        sched[55],
        wa,
        wb,
        wc,
        wd,
        we
    );
    fwd_round!(
        sha1_majority,
        SHA1_ROUND_CONSTANTS[2],
        sched[56],
        we,
        wa,
        wb,
        wc,
        wd
    );
    fwd_round!(
        sha1_majority,
        SHA1_ROUND_CONSTANTS[2],
        sched[57],
        wd,
        we,
        wa,
        wb,
        wc
    );
    let state_58 = [wc, wd, we, wa, wb];
    fwd_round!(
        sha1_majority,
        SHA1_ROUND_CONSTANTS[2],
        sched[58],
        wc,
        wd,
        we,
        wa,
        wb
    );
    fwd_round!(
        sha1_majority,
        SHA1_ROUND_CONSTANTS[2],
        sched[59],
        wb,
        wc,
        wd,
        we,
        wa
    );
    // Rounds 60..65, then capture state_65, then rounds 65..80
    fwd_round!(
        sha1_parity,
        SHA1_ROUND_CONSTANTS[3],
        sched[60],
        wa,
        wb,
        wc,
        wd,
        we
    );
    fwd_round!(
        sha1_parity,
        SHA1_ROUND_CONSTANTS[3],
        sched[61],
        we,
        wa,
        wb,
        wc,
        wd
    );
    fwd_round!(
        sha1_parity,
        SHA1_ROUND_CONSTANTS[3],
        sched[62],
        wd,
        we,
        wa,
        wb,
        wc
    );
    fwd_round!(
        sha1_parity,
        SHA1_ROUND_CONSTANTS[3],
        sched[63],
        wc,
        wd,
        we,
        wa,
        wb
    );
    fwd_round!(
        sha1_parity,
        SHA1_ROUND_CONSTANTS[3],
        sched[64],
        wb,
        wc,
        wd,
        we,
        wa
    );
    let state_65 = [wa, wb, wc, wd, we];
    round = 65;
    while round < 80 {
        fwd_round!(
            sha1_parity,
            SHA1_ROUND_CONSTANTS[3],
            sched[round],
            wa,
            wb,
            wc,
            wd,
            we
        );
        fwd_round!(
            sha1_parity,
            SHA1_ROUND_CONSTANTS[3],
            sched[round + 1],
            we,
            wa,
            wb,
            wc,
            wd
        );
        fwd_round!(
            sha1_parity,
            SHA1_ROUND_CONSTANTS[3],
            sched[round + 2],
            wd,
            we,
            wa,
            wb,
            wc
        );
        fwd_round!(
            sha1_parity,
            SHA1_ROUND_CONSTANTS[3],
            sched[round + 3],
            wc,
            wd,
            we,
            wa,
            wb
        );
        fwd_round!(
            sha1_parity,
            SHA1_ROUND_CONSTANTS[3],
            sched[round + 4],
            wb,
            wc,
            wd,
            we,
            wa
        );
        round += 5;
    }

    let ihv_out = [
        ihv_in[0].wrapping_add(wa),
        ihv_in[1].wrapping_add(wb),
        ihv_in[2].wrapping_add(wc),
        ihv_in[3].wrapping_add(wd),
        ihv_in[4].wrapping_add(we),
    ];
    (ihv_out, state_58, state_65)
}

/// Compact Op-Cache-friendly backward-to-0 + forward-to-80 recompression from
/// step 58 or 65.
#[inline]
const fn recompress_from_step(
    test_step: usize,
    state_at_step: [u32; 5],
    sched: &[u32; 80],
) -> [u32; 5] {
    let [mut wa, mut wb, mut wc, mut wd, mut we] = state_at_step;
    let ihv_in_prime = if test_step == 65 {
        bwd_round!(
            sha1_parity,
            SHA1_ROUND_CONSTANTS[3],
            sched[64],
            wa,
            wb,
            wc,
            wd,
            we
        );
        bwd_round!(
            sha1_parity,
            SHA1_ROUND_CONSTANTS[3],
            sched[63],
            wb,
            wc,
            wd,
            we,
            wa
        );
        bwd_round!(
            sha1_parity,
            SHA1_ROUND_CONSTANTS[3],
            sched[62],
            wc,
            wd,
            we,
            wa,
            wb
        );
        bwd_round!(
            sha1_parity,
            SHA1_ROUND_CONSTANTS[3],
            sched[61],
            wd,
            we,
            wa,
            wb,
            wc
        );
        bwd_round!(
            sha1_parity,
            SHA1_ROUND_CONSTANTS[3],
            sched[60],
            we,
            wa,
            wb,
            wc,
            wd
        );
        let mut round = 60;
        while round > 40 {
            round -= 5;
            bwd_round!(
                sha1_majority,
                SHA1_ROUND_CONSTANTS[2],
                sched[round + 4],
                wa,
                wb,
                wc,
                wd,
                we
            );
            bwd_round!(
                sha1_majority,
                SHA1_ROUND_CONSTANTS[2],
                sched[round + 3],
                wb,
                wc,
                wd,
                we,
                wa
            );
            bwd_round!(
                sha1_majority,
                SHA1_ROUND_CONSTANTS[2],
                sched[round + 2],
                wc,
                wd,
                we,
                wa,
                wb
            );
            bwd_round!(
                sha1_majority,
                SHA1_ROUND_CONSTANTS[2],
                sched[round + 1],
                wd,
                we,
                wa,
                wb,
                wc
            );
            bwd_round!(
                sha1_majority,
                SHA1_ROUND_CONSTANTS[2],
                sched[round],
                we,
                wa,
                wb,
                wc,
                wd
            );
        }
        while round > 20 {
            round -= 5;
            bwd_round!(
                sha1_parity,
                SHA1_ROUND_CONSTANTS[1],
                sched[round + 4],
                wa,
                wb,
                wc,
                wd,
                we
            );
            bwd_round!(
                sha1_parity,
                SHA1_ROUND_CONSTANTS[1],
                sched[round + 3],
                wb,
                wc,
                wd,
                we,
                wa
            );
            bwd_round!(
                sha1_parity,
                SHA1_ROUND_CONSTANTS[1],
                sched[round + 2],
                wc,
                wd,
                we,
                wa,
                wb
            );
            bwd_round!(
                sha1_parity,
                SHA1_ROUND_CONSTANTS[1],
                sched[round + 1],
                wd,
                we,
                wa,
                wb,
                wc
            );
            bwd_round!(
                sha1_parity,
                SHA1_ROUND_CONSTANTS[1],
                sched[round],
                we,
                wa,
                wb,
                wc,
                wd
            );
        }
        while round > 0 {
            round -= 5;
            bwd_round!(
                sha1_choose,
                SHA1_ROUND_CONSTANTS[0],
                sched[round + 4],
                wa,
                wb,
                wc,
                wd,
                we
            );
            bwd_round!(
                sha1_choose,
                SHA1_ROUND_CONSTANTS[0],
                sched[round + 3],
                wb,
                wc,
                wd,
                we,
                wa
            );
            bwd_round!(
                sha1_choose,
                SHA1_ROUND_CONSTANTS[0],
                sched[round + 2],
                wc,
                wd,
                we,
                wa,
                wb
            );
            bwd_round!(
                sha1_choose,
                SHA1_ROUND_CONSTANTS[0],
                sched[round + 1],
                wd,
                we,
                wa,
                wb,
                wc
            );
            bwd_round!(
                sha1_choose,
                SHA1_ROUND_CONSTANTS[0],
                sched[round],
                we,
                wa,
                wb,
                wc,
                wd
            );
        }
        [wa, wb, wc, wd, we]
    } else {
        bwd_round!(
            sha1_majority,
            SHA1_ROUND_CONSTANTS[2],
            sched[57],
            wa,
            wb,
            wc,
            wd,
            we
        );
        bwd_round!(
            sha1_majority,
            SHA1_ROUND_CONSTANTS[2],
            sched[56],
            wb,
            wc,
            wd,
            we,
            wa
        );
        bwd_round!(
            sha1_majority,
            SHA1_ROUND_CONSTANTS[2],
            sched[55],
            wc,
            wd,
            we,
            wa,
            wb
        );
        let [mut pa, mut pb, mut pc, mut pd, mut pe] = [wd, we, wa, wb, wc];
        let mut round = 55;
        while round > 40 {
            round -= 5;
            bwd_round!(
                sha1_majority,
                SHA1_ROUND_CONSTANTS[2],
                sched[round + 4],
                pa,
                pb,
                pc,
                pd,
                pe
            );
            bwd_round!(
                sha1_majority,
                SHA1_ROUND_CONSTANTS[2],
                sched[round + 3],
                pb,
                pc,
                pd,
                pe,
                pa
            );
            bwd_round!(
                sha1_majority,
                SHA1_ROUND_CONSTANTS[2],
                sched[round + 2],
                pc,
                pd,
                pe,
                pa,
                pb
            );
            bwd_round!(
                sha1_majority,
                SHA1_ROUND_CONSTANTS[2],
                sched[round + 1],
                pd,
                pe,
                pa,
                pb,
                pc
            );
            bwd_round!(
                sha1_majority,
                SHA1_ROUND_CONSTANTS[2],
                sched[round],
                pe,
                pa,
                pb,
                pc,
                pd
            );
        }
        while round > 20 {
            round -= 5;
            bwd_round!(
                sha1_parity,
                SHA1_ROUND_CONSTANTS[1],
                sched[round + 4],
                pa,
                pb,
                pc,
                pd,
                pe
            );
            bwd_round!(
                sha1_parity,
                SHA1_ROUND_CONSTANTS[1],
                sched[round + 3],
                pb,
                pc,
                pd,
                pe,
                pa
            );
            bwd_round!(
                sha1_parity,
                SHA1_ROUND_CONSTANTS[1],
                sched[round + 2],
                pc,
                pd,
                pe,
                pa,
                pb
            );
            bwd_round!(
                sha1_parity,
                SHA1_ROUND_CONSTANTS[1],
                sched[round + 1],
                pd,
                pe,
                pa,
                pb,
                pc
            );
            bwd_round!(
                sha1_parity,
                SHA1_ROUND_CONSTANTS[1],
                sched[round],
                pe,
                pa,
                pb,
                pc,
                pd
            );
        }
        while round > 0 {
            round -= 5;
            bwd_round!(
                sha1_choose,
                SHA1_ROUND_CONSTANTS[0],
                sched[round + 4],
                pa,
                pb,
                pc,
                pd,
                pe
            );
            bwd_round!(
                sha1_choose,
                SHA1_ROUND_CONSTANTS[0],
                sched[round + 3],
                pb,
                pc,
                pd,
                pe,
                pa
            );
            bwd_round!(
                sha1_choose,
                SHA1_ROUND_CONSTANTS[0],
                sched[round + 2],
                pc,
                pd,
                pe,
                pa,
                pb
            );
            bwd_round!(
                sha1_choose,
                SHA1_ROUND_CONSTANTS[0],
                sched[round + 1],
                pd,
                pe,
                pa,
                pb,
                pc
            );
            bwd_round!(
                sha1_choose,
                SHA1_ROUND_CONSTANTS[0],
                sched[round],
                pe,
                pa,
                pb,
                pc,
                pd
            );
        }
        [pa, pb, pc, pd, pe]
    };

    let [mut fa, mut fb, mut fc, mut fd, mut fe] = state_at_step;
    let final_working = if test_step == 65 {
        let mut round = 65;
        while round < 80 {
            fwd_round!(
                sha1_parity,
                SHA1_ROUND_CONSTANTS[3],
                sched[round],
                fa,
                fb,
                fc,
                fd,
                fe
            );
            fwd_round!(
                sha1_parity,
                SHA1_ROUND_CONSTANTS[3],
                sched[round + 1],
                fe,
                fa,
                fb,
                fc,
                fd
            );
            fwd_round!(
                sha1_parity,
                SHA1_ROUND_CONSTANTS[3],
                sched[round + 2],
                fd,
                fe,
                fa,
                fb,
                fc
            );
            fwd_round!(
                sha1_parity,
                SHA1_ROUND_CONSTANTS[3],
                sched[round + 3],
                fc,
                fd,
                fe,
                fa,
                fb
            );
            fwd_round!(
                sha1_parity,
                SHA1_ROUND_CONSTANTS[3],
                sched[round + 4],
                fb,
                fc,
                fd,
                fe,
                fa
            );
            round += 5;
        }
        [fa, fb, fc, fd, fe]
    } else {
        fwd_round!(
            sha1_majority,
            SHA1_ROUND_CONSTANTS[2],
            sched[58],
            fa,
            fb,
            fc,
            fd,
            fe
        );
        fwd_round!(
            sha1_majority,
            SHA1_ROUND_CONSTANTS[2],
            sched[59],
            fe,
            fa,
            fb,
            fc,
            fd
        );
        let [mut qa, mut qb, mut qc, mut qd, mut qe] = [fd, fe, fa, fb, fc];
        let mut round = 60;
        while round < 80 {
            fwd_round!(
                sha1_parity,
                SHA1_ROUND_CONSTANTS[3],
                sched[round],
                qa,
                qb,
                qc,
                qd,
                qe
            );
            fwd_round!(
                sha1_parity,
                SHA1_ROUND_CONSTANTS[3],
                sched[round + 1],
                qe,
                qa,
                qb,
                qc,
                qd
            );
            fwd_round!(
                sha1_parity,
                SHA1_ROUND_CONSTANTS[3],
                sched[round + 2],
                qd,
                qe,
                qa,
                qb,
                qc
            );
            fwd_round!(
                sha1_parity,
                SHA1_ROUND_CONSTANTS[3],
                sched[round + 3],
                qc,
                qd,
                qe,
                qa,
                qb
            );
            fwd_round!(
                sha1_parity,
                SHA1_ROUND_CONSTANTS[3],
                sched[round + 4],
                qb,
                qc,
                qd,
                qe,
                qa
            );
            round += 5;
        }
        [qa, qb, qc, qd, qe]
    };

    [
        ihv_in_prime[0].wrapping_add(final_working[0]),
        ihv_in_prime[1].wrapping_add(final_working[1]),
        ihv_in_prime[2].wrapping_add(final_working[2]),
        ihv_in_prime[3].wrapping_add(final_working[3]),
        ihv_in_prime[4].wrapping_add(final_working[4]),
    ]
}

/// Slow path executed only when `ubc_mask != 0`: verifies every surviving
/// disturbance vector bit against already-captured `state_58`, `state_65`, and
/// `ihv_out`.
#[inline]
fn verify_dvs_with_states(
    ihv_out: [u32; 5],
    state_58: [u32; 5],
    state_65: [u32; 5],
    schedule: &[u32; 80],
    ubc_mask: u32,
    block_index: u64,
) -> Option<CollisionEvidence> {
    let mut remaining = ubc_mask;
    let mut paired = [0_u32; 80];
    while remaining != 0 {
        let bit = remaining.trailing_zeros();
        remaining &= remaining - 1;
        let dv_idx = usize::try_from(bit).expect("u32 trailing_zeros is in 0..32");
        let spec = DISTURBANCE_VECTORS[dv_idx];
        let dv_mask = &DV_MASKS[dv_idx];
        for i in 0..80 {
            paired[i] = schedule[i] ^ dv_mask[i];
        }
        let test_step = usize::from(spec.test_step);
        let saved = if test_step == 58 { state_58 } else { state_65 };
        let ihv_out_prime = recompress_from_step(test_step, saved, &paired);
        if ihv_out_prime == ihv_out {
            return Some(CollisionEvidence {
                block_index,
                disturbance_vector: Some(u16::from(spec.bit_index)),
                detail: spec.detail,
            });
        }
    }
    None
}

const B0_DV_MASK: u32 = 0xFABB_AAAF_u32;

const fn build_b0_lut<const N: usize, const K: usize>(entries: [(u8, u32); K]) -> [u32; N] {
    let mut lut = [B0_DV_MASK; N];
    let mut idx = 0;
    while idx < N {
        let mut mask = B0_DV_MASK;
        let mut bit = 0;
        while bit < K {
            let (expected, dv_mask) = entries[bit];
            if ((idx >> bit) & 1) != (expected as usize) {
                mask &= !dv_mask;
            }
            bit += 1;
        }
        lut[idx] = mask;
        idx += 1;
    }
    lut
}

const fn build_b2_sparse_lut<const N: usize, const K: usize>(
    entries: [(u8, u8, u16); K],
) -> [u16; N] {
    let mut lut = [0x03FF_u16; N];
    let mut idx = 0;
    while idx < N {
        let mut mask = 0x03FF_u16;
        let mut e = 0;
        while e < K {
            let (bit_pos, expected, dv_mask) = entries[e];
            if ((idx >> (bit_pos as usize)) & 1) != (expected as usize) {
                mask &= !dv_mask;
            }
            e += 1;
        }
        lut[idx] = mask;
        idx += 1;
    }
    lut
}

#[inline]
fn expand_b2_u16(mut b2_u16: u16) -> u32 {
    const B2_BITS: [u8; 10] = [4, 6, 8, 10, 12, 14, 18, 22, 24, 26];
    let mut out = 0_u32;
    while b2_u16 != 0 {
        let idx = usize::try_from(b2_u16.trailing_zeros()).expect("u16 trailing_zeros fits usize");
        b2_u16 &= b2_u16 - 1;
        if idx < B2_BITS.len() {
            out |= 1_u32 << u32::from(B2_BITS[idx]);
        }
    }
    out
}

const LUT_D29_LO: [u32; 256] = build_b0_lut::<256, 8>([
    (0, 0x800A00A2_u32),
    (0, 0x00180284_u32),
    (0, 0x00300A08_u32),
    (0, 0x00A12820_u32),
    (0, 0x0283A080_u32),
    (0, 0x0A0A8200_u32),
    (0, 0x18180801_u32),
    (0, 0x30302002_u32),
]);
const LUT_D29_HI: [u32; 256] = build_b0_lut::<256, 8>([
    (0, 0x60A08004_u32),
    (0, 0xC2810008_u32),
    (0, 0x8A020020_u32),
    (0, 0x18080080_u32),
    (0, 0x30110200_u32),
    (0, 0x60220800_u32),
    (0, 0xC0882000_u32),
    (0, 0x82108000_u32),
]);
const LUT_D4_29_LO: [u32; 256] = build_b0_lut::<256, 8>([
    (0, 0x50020021_u32),
    (0, 0xA0080082_u32),
    (0, 0x40100205_u32),
    (0, 0x8020080A_u32),
    (0, 0x00812025_u32),
    (0, 0x0202808A_u32),
    (0, 0x08080225_u32),
    (0, 0x1010088A_u32),
]);
const LUT_D4_29_HI: [u32; 256] = build_b0_lut::<256, 8>([
    (0, 0x20202224_u32),
    (0, 0x40808888_u32),
    (0, 0x82012220_u32),
    (0, 0x08028880_u32),
    (0, 0x10092200_u32),
    (0, 0x20128800_u32),
    (0, 0x40282000_u32),
    (0, 0x80908000_u32),
]);
const LUT_D29_2: [u32; 128] = build_b0_lut::<128, 7>([
    (1, 0x00000025_u32),
    (1, 0x0000008A_u32),
    (1, 0x00000224_u32),
    (1, 0x00000888_u32),
    (1, 0x00002220_u32),
    (1, 0x00008880_u32),
    (1, 0x00012200_u32),
]);
const LUT_D4_29_4_LO: [u32; 32] = build_b0_lut::<32, 5>([
    (0, 0x00080084_u32),
    (0, 0x00110208_u32),
    (0, 0x00200800_u32),
    (0, 0x00802000_u32),
    (0, 0x02008000_u32),
]);
const LUT_D4_29_4_HI: [u32; 32] = build_b0_lut::<32, 5>([
    (0, 0x08000000_u32),
    (0, 0x10000000_u32),
    (0, 0x20000000_u32),
    (0, 0x40000000_u32),
    (0, 0x80000000_u32),
]);
const LUT_D4_EXTRA: [u32; 256] = build_b0_lut::<256, 8>([
    (1, 0x28000000_u32),
    (1, 0x50000001_u32),
    (1, 0xA0000002_u32),
    (1, 0x40000005_u32),
    (1, 0x8000000A_u32),
    (1, 0x00000800_u32),
    (1, 0x00002000_u32),
    (1, 0x00008000_u32),
]);
const LUT16_X16: [u16; 128] = build_b2_sparse_lut::<128, 7>([
    (0, 1, 0x0009_u16),
    (1, 1, 0x0052_u16),
    (2, 1, 0x0024_u16),
    (3, 1, 0x0091_u16),
    (4, 1, 0x0122_u16),
    (5, 1, 0x0244_u16),
    (6, 1, 0x00A0_u16),
]);
const LUT16_X61_LO: [u16; 256] = build_b2_sparse_lut::<256, 6>([
    (0, 0, 0x0008_u16),
    (1, 0, 0x0090_u16),
    (2, 0, 0x0120_u16),
    (3, 0, 0x0240_u16),
    (6, 0, 0x0080_u16),
    (7, 0, 0x0101_u16),
]);
const LUT16_X61_HI: [u16; 256] = build_b2_sparse_lut::<256, 8>([
    (0, 0, 0x0202_u16),
    (1, 0, 0x0004_u16),
    (2, 0, 0x0008_u16),
    (3, 0, 0x0050_u16),
    (4, 0, 0x0020_u16),
    (5, 0, 0x0080_u16),
    (6, 0, 0x0100_u16),
    (7, 0, 0x0200_u16),
]);
const LUT16_X66_LO: [u16; 256] = build_b2_sparse_lut::<256, 8>([
    (0, 0, 0x0001_u16),
    (1, 0, 0x0002_u16),
    (2, 0, 0x0005_u16),
    (3, 0, 0x000A_u16),
    (4, 0, 0x0015_u16),
    (5, 0, 0x002A_u16),
    (6, 0, 0x0014_u16),
    (7, 0, 0x0028_u16),
]);
const LUT16_X66_HI: [u16; 64] = build_b2_sparse_lut::<64, 5>([
    (0, 0, 0x0050_u16),
    (1, 0, 0x0020_u16),
    (3, 0, 0x0080_u16),
    (4, 0, 0x0100_u16),
    (5, 0, 0x0200_u16),
]);
const LUT16_D1_EXTRA: [u16; 256] = build_b2_sparse_lut::<256, 8>([
    (0, 1, 0x0040_u16),
    (1, 1, 0x0080_u16),
    (2, 1, 0x0100_u16),
    (3, 1, 0x0200_u16),
    (4, 1, 0x0008_u16),
    (5, 1, 0x0100_u16),
    (6, 1, 0x0200_u16),
    (7, 0, 0x0020_u16),
]);
const LUT16_B2_TAIL5: [u16; 32] = build_b2_sparse_lut::<32, 5>([
    (0, 1, 0x0041_u16),
    (1, 1, 0x0002_u16),
    (2, 1, 0x0004_u16),
    (3, 1, 0x0008_u16),
    (4, 1, 0x0010_u16),
]);

#[inline]
const fn ubc_check_tail_after_swar(w_mid: &[u32; 30], mut mask: u32) -> u32 {
    if (mask & 0xFABBAAAF_u32) != 0 {
        if (mask & 0x000A0800_u32) != 0 {
            mask &= ubc_ne_same!(w_mid, 16, 19, 29, 0x000A0800_u32);
        }
        if (mask & 0x00308000_u32) != 0 {
            mask &= ubc_ne_same!(w_mid, 18, 21, 29, 0x00308000_u32);
        }
        if (mask & 0x00082000_u32) != 0 {
            mask &= ubc_eq!(w_mid, 0, 3, 4, 28, 0x00082000_u32);
        }
        if (mask & 0x0000A000_u32) != 0 {
            mask &= ubc_ne_same!(w_mid, 13, 20, 29, 0x0000A000_u32);
        }
        if (mask & 0x02200000_u32) != 0 {
            mask &= ubc_eq!(w_mid, 18, 4, 21, 29, 0x02200000_u32);
        }
        if (mask & 0x08800000_u32) != 0 {
            mask &= ubc_eq!(w_mid, 19, 4, 22, 29, 0x08800000_u32);
        }
        if (mask & 0x12000000_u32) != 0 {
            mask &= ubc_eq!(w_mid, 20, 4, 23, 29, 0x12000000_u32);
        }
        if (mask & 0x08200000_u32) != 0 {
            mask &= ubc_eq_same!(w_mid, 21, 22, 29, 0x08200000_u32);
        }
        if (mask & 0x28000000_u32) != 0 {
            mask &= ubc_eq!(w_mid, 21, 4, 24, 29, 0x28000000_u32);
        }
        if (mask & 0x0A000000_u32) != 0 {
            mask &= ubc_ne_same!(w_mid, 21, 24, 29, 0x0A000000_u32);
        }
        if (mask & 0x10800000_u32) != 0 {
            mask &= ubc_eq_same!(w_mid, 22, 23, 29, 0x10800000_u32);
        }
        if (mask & 0x22000000_u32) != 0 {
            mask &= ubc_eq_same!(w_mid, 23, 24, 29, 0x22000000_u32);
        }
        if (mask & 0x00010004_u32) != 0 {
            mask &= ubc_ne!(w_mid, 25, 0, 26, 5, 0x00010004_u32);
        }
        if (mask & 0x00020008_u32) != 0 {
            mask &= ubc_ne!(w_mid, 26, 0, 27, 5, 0x00020008_u32);
        }
        if (mask & 0x00080020_u32) != 0 {
            mask &= ubc_ne!(w_mid, 27, 0, 28, 5, 0x00080020_u32);
        }
        if (mask & 0x00010004_u32) != 0 {
            mask &= ubc_ne!(w_mid, 28, 1, 29, 6, 0x00010004_u32);
        }
        if (mask & 0x00100080_u32) != 0 {
            mask &= ubc_ne!(w_mid, 28, 0, 29, 5, 0x00100080_u32);
        }
        if (mask & 0x00100000_u32) != 0 {
            mask &= ubc_ne!(w_mid, 0, 30, 5, 28, 0x00100000_u32);
        }
        if (mask & 0x00100000_u32) != 0 {
            mask &= ubc_eq!(w_mid, 1, 3, 5, 28, 0x00100000_u32);
        }
        if (mask & 0x00200000_u32) != 0 {
            mask &= ubc_ne!(w_mid, 1, 30, 6, 28, 0x00200000_u32);
        }
        if (mask & 0x00200000_u32) != 0 {
            mask &= ubc_eq!(w_mid, 2, 3, 6, 28, 0x00200000_u32);
        }
        if (mask & 0x00800000_u32) != 0 {
            mask &= ubc_ne!(w_mid, 2, 30, 7, 28, 0x00800000_u32);
        }
        if (mask & 0x00800000_u32) != 0 {
            mask &= ubc_eq!(w_mid, 3, 3, 7, 28, 0x00800000_u32);
        }
        if (mask & 0x02000000_u32) != 0 {
            mask &= ubc_ne!(w_mid, 3, 30, 8, 28, 0x02000000_u32);
        }
        if (mask & 0x02000000_u32) != 0 {
            mask &= ubc_eq!(w_mid, 4, 3, 8, 28, 0x02000000_u32);
        }
        if (mask & 0x08000000_u32) != 0 {
            mask &= ubc_ne!(w_mid, 4, 30, 9, 28, 0x08000000_u32);
        }
        if (mask & 0x08000000_u32) != 0 {
            mask &= ubc_eq!(w_mid, 5, 3, 9, 28, 0x08000000_u32);
        }
        if (mask & 0x10000000_u32) != 0 {
            mask &= ubc_eq!(w_mid, 6, 3, 10, 28, 0x10000000_u32);
        }
        if (mask & 0x20000000_u32) != 0 {
            mask &= ubc_eq!(w_mid, 7, 3, 11, 28, 0x20000000_u32);
        }
        if (mask & 0x40000000_u32) != 0 {
            mask &= ubc_eq!(w_mid, 8, 3, 12, 28, 0x40000000_u32);
        }
        if (mask & 0x80000000_u32) != 0 {
            mask &= ubc_eq!(w_mid, 9, 3, 13, 28, 0x80000000_u32);
        }
        if (mask & 0x00800000_u32) != 0 {
            mask &= ubc_ne_same!(w_mid, 20, 23, 29, 0x00800000_u32);
        }
        if (mask & 0x40000000_u32) != 0 {
            mask &= ubc_eq!(w_mid, 22, 4, 24, 29, 0x40000000_u32);
        }
        if (mask & 0x10000000_u32) != 0 {
            mask &= ubc_eq!(w_mid, 22, 4, 26, 29, 0x10000000_u32);
        }
        if (mask & 0x10000000_u32) != 0 {
            mask &= ubc_ne_same!(w_mid, 23, 26, 29, 0x10000000_u32);
        }
        if (mask & 0x20000000_u32) != 0 {
            mask &= ubc_eq!(w_mid, 23, 4, 27, 29, 0x20000000_u32);
        }
        if (mask & 0x00000001_u32) != 0 {
            mask &= ubc_ne!(w_mid, 23, 0, 28, 30, 0x00000001_u32);
        }
        if (mask & 0x08000000_u32) != 0 {
            mask &= ubc_eq_same!(w_mid, 24, 25, 29, 0x08000000_u32);
        }
        if (mask & 0x00000001_u32) != 0 {
            mask &= ubc_eq!(w_mid, 24, 5, 28, 30, 0x00000001_u32);
        }
        if (mask & 0x40000000_u32) != 0 {
            mask &= ubc_eq!(w_mid, 24, 4, 28, 29, 0x40000000_u32);
        }
        if (mask & 0x00000002_u32) != 0 {
            mask &= ubc_ne!(w_mid, 24, 0, 29, 30, 0x00000002_u32);
        }
        if (mask & 0x80000000_u32) != 0 {
            mask &= ubc_eq!(w_mid, 25, 4, 29, 29, 0x80000000_u32);
        }
        if (mask & 0x00000002_u32) != 0 {
            mask &= ubc_eq!(w_mid, 25, 5, 29, 30, 0x00000002_u32);
        }
        if (mask & 0x00000001_u32) != 0 {
            mask &= ubc_ne!(w_mid, 26, 1, 27, 6, 0x00000001_u32);
        }
        if (mask & 0x00000002_u32) != 0 {
            mask &= ubc_ne!(w_mid, 27, 1, 28, 6, 0x00000002_u32);
        }
    }
    if (mask & 0x05445550_u32) != 0 {
        if (mask & 0x00004000_u32) != 0 {
            mask &= ubc_eq!(w_mid, 0, 5, 4, 30, 0x00004000_u32);
        }
        if (mask & 0x00400000_u32) != 0 {
            mask &= ubc_ne!(w_mid, 1, 0, 6, 30, 0x00400000_u32);
        }
        if (mask & 0x00400000_u32) != 0 {
            mask &= ubc_eq!(w_mid, 2, 5, 6, 30, 0x00400000_u32);
        }
        if (mask & 0x01000000_u32) != 0 {
            mask &= ubc_ne!(w_mid, 2, 0, 7, 30, 0x01000000_u32);
        }
        if (mask & 0x01000000_u32) != 0 {
            mask &= ubc_eq!(w_mid, 3, 5, 7, 30, 0x01000000_u32);
        }
        if (mask & 0x04000000_u32) != 0 {
            mask &= ubc_ne!(w_mid, 3, 0, 8, 30, 0x04000000_u32);
        }
        if (mask & 0x04000000_u32) != 0 {
            mask &= ubc_eq!(w_mid, 4, 5, 8, 30, 0x04000000_u32);
        }
    }
    mask
}

/// Reused per-block 16-byte-aligned stack scratch hoisted outside the
/// multi-block loop so:
/// * `sha1_compress_into_scratch` pre-expands `W[0..80] + K` via 4-lane
///   portable SIMD (`Simd<u32, 4>`) without heap allocation or per-block
///   zero-initialization;
/// * `w_mid32[0..32]` (`W[32..64]`) is written by 16-byte SIMD stores and
///   read by 16-byte aligned `Simd<u32, 16>`/`Simd<u32, 8>` loads with zero
///   store-to-load forwarding stalls;
/// * `w_mid32[3..33]` is `W[35..65]` (`w_mid[0..30]`) for tail UBC checks and
///   slow-path schedule recovery.
#[repr(align(16))]
struct BlockScratch {
    wk: [u32; 80],
    w_mid32: [u32; 36],
    state_58: [u32; 5],
    state_65: [u32; 5],
}

impl BlockScratch {
    const fn new() -> Self {
        Self {
            wk: [0; 80],
            w_mid32: [0; 36],
            state_58: [0; 5],
            state_65: [0; 5],
        }
    }

    #[inline]
    fn w_mid_30(&self) -> &[u32; 30] {
        self.w_mid32[3..33]
            .try_into()
            .expect("3..33 slice has exact length 30")
    }
}

#[inline]
fn simd_rol1(v: Simd<u32, 4>) -> Simd<u32, 4> {
    (v << Simd::splat(1)) | (v >> Simd::splat(31))
}

#[inline]
fn simd_rol2(v: Simd<u32, 4>) -> Simd<u32, 4> {
    (v << Simd::splat(2)) | (v >> Simd::splat(30))
}

/// 4-lane portable-SIMD SHA-1 message schedule for rounds `16..32`:
/// `W[t] = rol1(W[t-3] ^ W[t-8] ^ W[t-14] ^ W[t-16])`.
/// Lane 3 depends on lane 0 of the new quad; a single `simd_swizzle!` fixup
/// resolves it cleanly without unsafe code.
#[inline]
fn simd_sched_16_32(
    w_m16: Simd<u32, 4>,
    w_m12: Simd<u32, 4>,
    w_m8: Simd<u32, 4>,
    w_m4: Simd<u32, 4>,
) -> Simd<u32, 4> {
    let w_m14 = simd_swizzle!(w_m16, w_m12, [2, 3, 4, 5]);
    let w_m3_0 = simd_swizzle!(w_m4, Simd::splat(0), [1, 2, 3, 4]);
    let t = simd_rol1(w_m16 ^ w_m14 ^ w_m8 ^ w_m3_0);
    let lane0_fix = simd_swizzle!(Simd::splat(0), simd_rol1(t), [0, 1, 2, 4]);
    t ^ lane0_fix
}

/// 4-lane portable-SIMD SHA-1 message schedule for rounds `32..80`:
/// `W[t] = rol2(W[t-6] ^ W[t-16] ^ W[t-28] ^ W[t-32])` (all 4 lanes
/// data-independent).
#[inline]
fn simd_sched_32_80(
    w_m32: Simd<u32, 4>,
    w_m28: Simd<u32, 4>,
    w_m16: Simd<u32, 4>,
    w_m8: Simd<u32, 4>,
    w_m4: Simd<u32, 4>,
) -> Simd<u32, 4> {
    let w_m6 = simd_swizzle!(w_m8, w_m4, [2, 3, 4, 5]);
    simd_rol2(w_m32 ^ w_m28 ^ w_m16 ^ w_m6)
}

#[inline]
fn simd_sign_mask16(v: Simd<u32, 16>) -> u32 {
    let bits = v
        .cast::<i32>()
        .simd_lt(Simd::splat(0))
        .to_bitmask()
        .to_le_bytes();
    u32::from(u16::from_le_bytes([bits[0], bits[1]]))
}

#[inline]
fn simd_sign_mask8(v: Simd<u32, 8>) -> u32 {
    let bits = v
        .cast::<i32>()
        .simd_lt(Simd::splat(0))
        .to_bitmask()
        .to_le_bytes();
    u32::from(bits[0])
}

macro_rules! fwd_round_wk {
    ($f:ident, $wk:expr, $a:ident, $b:ident, $c:ident, $d:ident, $e:ident) => {
        let tmp = $e.wrapping_add($wk).wrapping_add($f($b, $c, $d));
        $e = tmp.wrapping_add($a.rotate_left(5));
        $b = $b.rotate_left(30);
    };
}

/// Single-block portable-SIMD SHA-1 compression (`W[0..80] + K`, capturing
/// aligned `W[32..=64]`, `state_58`, and `state_65`) fused with the branchless
/// 15-LUT split-domain UBC filter. Expands inline inside
/// `Sha1DcHasher::compress_blocks` without needing `#[inline(always)]`.
macro_rules! compress_and_filter_block {
    ($ihv_in:expr, $block:expr, $scratch:expr, $vk0:expr, $vk1:expr, $vk2:expr, $vk3:expr) => {{
        let ch = $block.as_slice().as_chunks::<4>().0;
        let mut ring = [
            Simd::from_array([
                u32::from_be_bytes(ch[0]),
                u32::from_be_bytes(ch[1]),
                u32::from_be_bytes(ch[2]),
                u32::from_be_bytes(ch[3]),
            ]),
            Simd::from_array([
                u32::from_be_bytes(ch[4]),
                u32::from_be_bytes(ch[5]),
                u32::from_be_bytes(ch[6]),
                u32::from_be_bytes(ch[7]),
            ]),
            Simd::from_array([
                u32::from_be_bytes(ch[8]),
                u32::from_be_bytes(ch[9]),
                u32::from_be_bytes(ch[10]),
                u32::from_be_bytes(ch[11]),
            ]),
            Simd::from_array([
                u32::from_be_bytes(ch[12]),
                u32::from_be_bytes(ch[13]),
                u32::from_be_bytes(ch[14]),
                u32::from_be_bytes(ch[15]),
            ]),
            Simd::splat(0),
            Simd::splat(0),
            Simd::splat(0),
            Simd::splat(0),
        ];

        (ring[0] + $vk0).copy_to_slice(&mut $scratch.wk[0..4]);
        (ring[1] + $vk0).copy_to_slice(&mut $scratch.wk[4..8]);
        (ring[2] + $vk0).copy_to_slice(&mut $scratch.wk[8..12]);
        (ring[3] + $vk0).copy_to_slice(&mut $scratch.wk[12..16]);

        ring[4] = simd_sched_16_32(ring[0], ring[1], ring[2], ring[3]);
        (ring[4] + $vk0).copy_to_slice(&mut $scratch.wk[16..20]);
        ring[5] = simd_sched_16_32(ring[1], ring[2], ring[3], ring[4]);
        (ring[5] + $vk1).copy_to_slice(&mut $scratch.wk[20..24]);
        ring[6] = simd_sched_16_32(ring[2], ring[3], ring[4], ring[5]);
        (ring[6] + $vk1).copy_to_slice(&mut $scratch.wk[24..28]);
        ring[7] = simd_sched_16_32(ring[3], ring[4], ring[5], ring[6]);
        (ring[7] + $vk1).copy_to_slice(&mut $scratch.wk[28..32]);

        let mut qi = 8_usize;
        while qi < 20 {
            let next = simd_sched_32_80(
                ring[qi & 7],
                ring[(qi + 1) & 7],
                ring[(qi + 4) & 7],
                ring[(qi + 6) & 7],
                ring[(qi + 7) & 7],
            );
            ring[qi & 7] = next;
            if qi < 16 {
                let off = (qi - 8) * 4;
                next.copy_to_slice(&mut $scratch.w_mid32[off..off + 4]);
            } else if qi == 16 {
                $scratch.w_mid32[32] = next[0];
            }
            let vk = if qi < 10 {
                $vk1
            } else if qi < 15 {
                $vk2
            } else {
                $vk3
            };
            (next + vk).copy_to_slice(&mut $scratch.wk[qi * 4..qi * 4 + 4]);
            qi += 1;
        }

        let [mut wa, mut wb, mut wc, mut wd, mut we] = $ihv_in;
        let wk = &$scratch.wk;

        let mut round = 0;
        while round < 20 {
            fwd_round_wk!(sha1_choose, wk[round], wa, wb, wc, wd, we);
            fwd_round_wk!(sha1_choose, wk[round + 1], we, wa, wb, wc, wd);
            fwd_round_wk!(sha1_choose, wk[round + 2], wd, we, wa, wb, wc);
            fwd_round_wk!(sha1_choose, wk[round + 3], wc, wd, we, wa, wb);
            fwd_round_wk!(sha1_choose, wk[round + 4], wb, wc, wd, we, wa);
            round += 5;
        }
        while round < 40 {
            fwd_round_wk!(sha1_parity, wk[round], wa, wb, wc, wd, we);
            fwd_round_wk!(sha1_parity, wk[round + 1], we, wa, wb, wc, wd);
            fwd_round_wk!(sha1_parity, wk[round + 2], wd, we, wa, wb, wc);
            fwd_round_wk!(sha1_parity, wk[round + 3], wc, wd, we, wa, wb);
            fwd_round_wk!(sha1_parity, wk[round + 4], wb, wc, wd, we, wa);
            round += 5;
        }
        while round < 55 {
            fwd_round_wk!(sha1_majority, wk[round], wa, wb, wc, wd, we);
            fwd_round_wk!(sha1_majority, wk[round + 1], we, wa, wb, wc, wd);
            fwd_round_wk!(sha1_majority, wk[round + 2], wd, we, wa, wb, wc);
            fwd_round_wk!(sha1_majority, wk[round + 3], wc, wd, we, wa, wb);
            fwd_round_wk!(sha1_majority, wk[round + 4], wb, wc, wd, we, wa);
            round += 5;
        }
        fwd_round_wk!(sha1_majority, wk[55], wa, wb, wc, wd, we);
        fwd_round_wk!(sha1_majority, wk[56], we, wa, wb, wc, wd);
        fwd_round_wk!(sha1_majority, wk[57], wd, we, wa, wb, wc);
        $scratch.state_58 = [wc, wd, we, wa, wb];
        fwd_round_wk!(sha1_majority, wk[58], wc, wd, we, wa, wb);
        fwd_round_wk!(sha1_majority, wk[59], wb, wc, wd, we, wa);

        fwd_round_wk!(sha1_parity, wk[60], wa, wb, wc, wd, we);
        fwd_round_wk!(sha1_parity, wk[61], we, wa, wb, wc, wd);
        fwd_round_wk!(sha1_parity, wk[62], wd, we, wa, wb, wc);
        fwd_round_wk!(sha1_parity, wk[63], wc, wd, we, wa, wb);
        fwd_round_wk!(sha1_parity, wk[64], wb, wc, wd, we, wa);
        $scratch.state_65 = [wa, wb, wc, wd, we];

        round = 65;
        while round < 80 {
            fwd_round_wk!(sha1_parity, wk[round], wa, wb, wc, wd, we);
            fwd_round_wk!(sha1_parity, wk[round + 1], we, wa, wb, wc, wd);
            fwd_round_wk!(sha1_parity, wk[round + 2], wd, we, wa, wb, wc);
            fwd_round_wk!(sha1_parity, wk[round + 3], wc, wd, we, wa, wb);
            fwd_round_wk!(sha1_parity, wk[round + 4], wb, wc, wd, we, wa);
            round += 5;
        }

        let next_state = [
            $ihv_in[0].wrapping_add(wa),
            $ihv_in[1].wrapping_add(wb),
            $ihv_in[2].wrapping_add(wc),
            $ihv_in[3].wrapping_add(wd),
            $ihv_in[4].wrapping_add(we),
        ];

        let w_mid32 = &$scratch.w_mid32;
        let lo = Simd::<u32, 16>::from_slice(&w_mid32[0..16]);
        let hi8 = Simd::<u32, 8>::from_slice(&w_mid32[16..24]);
        let w56 = w_mid32[24];

        let b29 = (simd_sign_mask16(lo << Simd::splat(2)) >> 3)
            | (simd_sign_mask8(hi8 << Simd::splat(2)) << 13)
            | (((w56 >> 29) & 1) << 21);
        let b1 = (simd_sign_mask16(lo << Simd::splat(30)) >> 3)
            | (simd_sign_mask8(hi8 << Simd::splat(30)) << 13)
            | (((w56 >> 1) & 1) << 21);
        let b4 = (simd_sign_mask16(lo << Simd::splat(27)) >> 3)
            | (simd_sign_mask8(hi8 << Simd::splat(27)) << 13);
        let b6 = (simd_sign_mask16(lo << Simd::splat(25)) >> 3)
            | (simd_sign_mask8(hi8 << Simd::splat(25)) << 13);

        let v29 = b29 >> 5;
        let d29 = v29 ^ (v29 >> 1);
        let d4_29_3 = (b4 >> 2) ^ v29;
        let d29_2 = (v29 >> 4) ^ (v29 >> 6);
        let d4_29_4 = b4 ^ (b29 >> 4);
        let d4_ex = (((b4 >> 1) ^ (b4 >> 3)) & 0x1F) | ((((b4 >> 1) ^ (b4 >> 2)) & 0x7) << 5);

        let b0_mask = LUT_D29_LO[usize::from((d29 & 0xFF) as u8)]
            & LUT_D29_HI[usize::from(((d29 >> 8) & 0xFF) as u8)]
            & LUT_D4_29_LO[usize::from((d4_29_3 & 0xFF) as u8)]
            & LUT_D4_29_HI[usize::from(((d4_29_3 >> 8) & 0xFF) as u8)]
            & LUT_D29_2[usize::from((d29_2 & 0x7F) as u8)]
            & LUT_D4_29_4_LO[usize::from((d4_29_4 & 0x1F) as u8)]
            & LUT_D4_29_4_HI[usize::from(((d4_29_4 >> 5) & 0x1F) as u8)]
            & LUT_D4_EXTRA[usize::from((d4_ex & 0xFF) as u8)];

        let x16 = b1 ^ (b6 >> 1);
        let d1_6 = (x16 & 0x7) | ((x16 >> 1) & 0x38) | ((x16 >> 3) & 0x40);
        let x61 = (b6 >> 4) ^ (b1 >> 5);
        let x61_hi = x61 >> 8;
        let d6_1_hi = (x61_hi & 0x1F) | ((x61_hi >> 1) & 0xE0);
        let x66 = (b6 >> 5) ^ (b6 >> 7);
        let x14 = (b1 >> 12) ^ (b1 >> 16);
        let x12 = (b1 >> 3) ^ (b1 >> 5);
        let d1_ex = (x14 & 1)
            | ((x14 >> 2) & 0xE)
            | ((x12 & 1) << 4)
            | (((x12 >> 7) & 3) << 5)
            | ((((b1 ^ b6) >> 2) & 1) << 7);
        let t5 = (((w_mid32[29] ^ (w_mid32[30] >> 5)) >> 2) & 1)
            | ((((w_mid32[30] ^ (w_mid32[31] >> 5)) >> 2) & 1) << 1)
            | ((((w_mid32[31] ^ (w_mid32[32] >> 5)) >> 2) & 1) << 2)
            | ((((b1 >> 7) ^ (b1 >> 15)) & 3) << 3);

        let b2_u16 = LUT16_X16[usize::from((d1_6 & 0x7F) as u8)]
            & LUT16_X61_LO[usize::from((x61 & 0xFF) as u8)]
            & LUT16_X61_HI[usize::from((d6_1_hi & 0xFF) as u8)]
            & LUT16_X66_LO[usize::from((x66 & 0xFF) as u8)]
            & LUT16_X66_HI[usize::from(((x66 >> 8) & 0x3F) as u8)]
            & LUT16_D1_EXTRA[usize::from((d1_ex & 0xFF) as u8)]
            & LUT16_B2_TAIL5[usize::from((t5 & 0x1F) as u8)];

        (next_state, b0_mask, b2_u16)
    }};
}

/// Cold slow path entered only on the ~8.5% of blocks surviving the 15-LUT
/// filter. Takes only 6 register arguments (zero stack-ABI copies).
#[inline(never)]
fn slow_ubc_and_verify(
    block: &[u8; BLOCK_BYTES],
    ihv_out: &[u32; 5],
    scratch: &BlockScratch,
    b0_mask: u32,
    b2_u16: u16,
    block_index: u64,
) -> (bool, Option<CollisionEvidence>) {
    let initial_mask = b0_mask | expand_b2_u16(b2_u16);
    let w_mid = scratch.w_mid_30();
    let ubc_mask = ubc_check_tail_after_swar(w_mid, initial_mask);
    if ubc_mask == 0 {
        return (false, None);
    }
    let mut schedule = [0_u32; 80];
    for (word, source) in schedule
        .iter_mut()
        .take(16)
        .zip(block.as_slice().as_chunks::<4>().0)
    {
        *word = u32::from_be_bytes(*source);
    }
    for i in 16..32 {
        schedule[i] = (schedule[i - 3] ^ schedule[i - 8] ^ schedule[i - 14] ^ schedule[i - 16])
            .rotate_left(1);
    }
    schedule[32..65].copy_from_slice(&scratch.w_mid32[..33]);
    for i in 65..80 {
        schedule[i] = (schedule[i - 6] ^ schedule[i - 16] ^ schedule[i - 28] ^ schedule[i - 32])
            .rotate_left(2);
    }
    let evidence = verify_dvs_with_states(
        *ihv_out,
        scratch.state_58,
        scratch.state_65,
        &schedule,
        ubc_mask,
        block_index,
    );
    (true, evidence)
}
#[inline(never)]
fn compress_and_verify_dvs(
    ihv_in: [u32; 5],
    schedule: &[u32; 80],
    ubc_mask: u32,
    block_index: u64,
) -> ([u32; 5], Option<CollisionEvidence>) {
    let (ihv_out, state_58, state_65) = sha1_rounds_capturing_states(ihv_in, schedule);
    let evidence =
        verify_dvs_with_states(ihv_out, state_58, state_65, schedule, ubc_mask, block_index);
    (ihv_out, evidence)
}

/// Production [`Sha1CollisionDetector`] backed by Marc Stevens' 32-DV
/// unavoidable bit-condition filter and exact differential-path recompression.
///
/// On non-collision blocks where `ubc_check` returns `0` (~95.3% of random
/// blocks), [`Self::inspect_block`] performs zero SHA-1 compression rounds.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Sha1DcDetector {
    blocks_inspected: u64,
    ubc_triggers: u64,
    first_collision: Option<CollisionEvidence>,
}

impl Sha1DcDetector {
    /// Create a fresh collision detector.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            blocks_inspected: 0,
            ubc_triggers: 0,
            first_collision: None,
        }
    }

    /// Number of 64-byte compression blocks inspected so far.
    #[must_use]
    pub const fn blocks_inspected(&self) -> u64 {
        self.blocks_inspected
    }

    /// Number of blocks where at least one disturbance vector passed UBC
    /// filtering and triggered recompression verification.
    #[must_use]
    pub const fn ubc_triggers(&self) -> u64 {
        self.ubc_triggers
    }

    /// First confirmed collision witness, if any.
    #[must_use]
    pub const fn first_collision(&self) -> Option<CollisionEvidence> {
        self.first_collision
    }
}

impl Sha1CollisionDetector for Sha1DcDetector {
    fn inspect_block(&mut self, context: &Sha1BlockContext<'_>) -> BlockVerdict {
        self.blocks_inspected = self.blocks_inspected.wrapping_add(1);
        let ubc_mask = ubc_check(context.schedule);
        if ubc_mask == 0 {
            return BlockVerdict::Clean;
        }
        self.ubc_triggers = self.ubc_triggers.wrapping_add(1);
        let (_, evidence) = compress_and_verify_dvs(
            context.chaining_value,
            context.schedule,
            ubc_mask,
            context.block_index,
        );
        if let Some(evidence) = evidence {
            if self.first_collision.is_none() {
                self.first_collision = Some(evidence);
            }
            BlockVerdict::Suspected(evidence)
        } else {
            BlockVerdict::Clean
        }
    }

    fn finish(&mut self) -> CollisionVerdict {
        match self.first_collision {
            Some(evidence) => CollisionVerdict::Suspected(evidence),
            None => CollisionVerdict::Clean,
        }
    }
}

/// Fused single-pass streaming SHA-1 hasher with built-in Marc Stevens
/// collision detection.
///
/// Uses fixed stack arrays only (zero heap allocations per block), reuses the
/// unrolled SHA-1 compression core on the UBC-clean fast path, and supports
/// both [`Sha1DcMode::StrictFailClosed`] (default) and
/// [`Sha1DcMode::ForensicReadonly`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Sha1DcHasher {
    state: [u32; 5],
    buffer: [u8; BLOCK_BYTES],
    buffered: usize,
    message_bytes: u64,
    block_index: u64,
    ubc_triggers: u64,
    mode: Sha1DcMode,
    first_collision: Option<CollisionEvidence>,
}

impl Default for Sha1DcHasher {
    fn default() -> Self {
        Self::strict()
    }
}

impl Sha1DcHasher {
    /// Start a new collision-detecting SHA-1 hasher in the requested mode.
    #[must_use]
    pub const fn new(mode: Sha1DcMode) -> Self {
        Self {
            state: SHA1_INITIAL_STATE,
            buffer: [0; BLOCK_BYTES],
            buffered: 0,
            message_bytes: 0,
            block_index: 0,
            ubc_triggers: 0,
            mode,
            first_collision: None,
        }
    }

    /// Start a new fail-closed collision-detecting SHA-1 hasher.
    #[must_use]
    pub const fn strict() -> Self {
        Self::new(Sha1DcMode::StrictFailClosed)
    }

    /// Start a new read-only forensic collision-detecting SHA-1 hasher.
    #[must_use]
    pub const fn forensic() -> Self {
        Self::new(Sha1DcMode::ForensicReadonly)
    }

    /// Active operating mode.
    #[must_use]
    pub const fn mode(&self) -> Sha1DcMode {
        self.mode
    }

    /// Number of blocks processed so far.
    #[must_use]
    pub const fn blocks_processed(&self) -> u64 {
        self.block_index
    }

    /// Number of blocks that passed UBC filtering and underwent recompression.
    #[must_use]
    pub const fn ubc_triggers(&self) -> u64 {
        self.ubc_triggers
    }

    /// First confirmed collision witness observed so far, if any.
    #[must_use]
    pub const fn collision_evidence(&self) -> Option<CollisionEvidence> {
        self.first_collision
    }

    /// Absorb `chunk`. In [`Sha1DcMode::StrictFailClosed`], returns
    /// `Err(CollisionDefenseError::Suspected(evidence))` immediately at the
    /// colliding block; in [`Sha1DcMode::ForensicReadonly`], records the
    /// witness and returns `Ok(())`.
    pub fn update(&mut self, chunk: &[u8]) -> Result<(), CollisionDefenseError> {
        if self.mode == Sha1DcMode::StrictFailClosed
            && let Some(evidence) = self.first_collision
        {
            return Err(CollisionDefenseError::Suspected(evidence));
        }
        let chunk_len = u64::try_from(chunk.len())
            .expect("a slice length always fits in u64 on supported targets");
        self.message_bytes = self.message_bytes.wrapping_add(chunk_len);

        let mut rest = chunk;
        if self.buffered > 0 {
            let take = (BLOCK_BYTES - self.buffered).min(rest.len());
            self.buffer[self.buffered..self.buffered + take].copy_from_slice(&rest[..take]);
            self.buffered += take;
            rest = &rest[take..];
            if self.buffered == BLOCK_BYTES {
                let block = self.buffer;
                self.buffered = 0;
                self.compress_block(&block)?;
            }
        }
        if self.buffered == 0 {
            let (blocks, tail) = rest.as_chunks::<BLOCK_BYTES>();
            if !blocks.is_empty() {
                self.compress_blocks(blocks)?;
            }
            rest = tail;
        }
        self.buffer[self.buffered..self.buffered + rest.len()].copy_from_slice(rest);
        self.buffered += rest.len();
        Ok(())
    }

    /// Absorb `chunk` while polling a cooperative cancellation predicate
    /// before each compression block.
    ///
    /// Returns `Ok(true)` if the chunk was absorbed, `Ok(false)` if
    /// `should_continue()` returned `false` (cancellation requested), or
    /// `Err(CollisionDefenseError::Suspected(_))` in strict mode if a
    /// collision block was encountered before cancellation.
    pub fn update_cooperative<F>(
        &mut self,
        chunk: &[u8],
        mut should_continue: F,
    ) -> Result<bool, CollisionDefenseError>
    where
        F: FnMut() -> bool,
    {
        if self.mode == Sha1DcMode::StrictFailClosed
            && let Some(evidence) = self.first_collision
        {
            return Err(CollisionDefenseError::Suspected(evidence));
        }
        let mut rest = chunk;
        while !rest.is_empty() {
            if !should_continue() {
                return Ok(false);
            }
            let step = rest.len().min(BLOCK_BYTES * 64);
            self.update(&rest[..step])?;
            rest = &rest[step..];
        }
        Ok(true)
    }

    /// Pad and finalize in fail-closed mode, returning the exact FIPS 180-4
    /// SHA-1 digest if no collision evidence was observed, or
    /// `Err(CollisionDefenseError::Suspected(evidence))` if any block carried
    /// confirmed collision evidence.
    pub fn finish(self) -> Result<[u8; 20], CollisionDefenseError> {
        let forensic = self.finish_internal()?;
        #[cfg(debug_assertions)]
        if let Some(evidence) = debug_test_collision_hook(&forensic.digest) {
            return Err(CollisionDefenseError::Suspected(evidence));
        }
        match forensic.collision {
            Some(evidence) => Err(CollisionDefenseError::Suspected(evidence)),
            None => Ok(forensic.digest),
        }
    }

    /// Pad and finalize in forensic read-only mode, returning the exact native
    /// FIPS 180-4 SHA-1 digest alongside any observed collision witness.
    #[must_use]
    pub fn finish_forensic(mut self) -> ForensicSha1Result {
        self.mode = Sha1DcMode::ForensicReadonly;
        self.finish_internal()
            .expect("forensic mode never short-circuits compression")
    }

    fn finish_internal(mut self) -> Result<ForensicSha1Result, CollisionDefenseError> {
        if self.mode == Sha1DcMode::StrictFailClosed
            && let Some(evidence) = self.first_collision
        {
            return Err(CollisionDefenseError::Suspected(evidence));
        }
        let message_bits = self.message_bytes.wrapping_mul(8);
        self.buffer[self.buffered] = 0x80;
        self.buffered += 1;
        if self.buffered > LENGTH_OFFSET {
            self.buffer[self.buffered..].fill(0);
            let block = self.buffer;
            self.buffered = 0;
            self.compress_block(&block)?;
        }
        self.buffer[self.buffered..LENGTH_OFFSET].fill(0);
        self.buffer[LENGTH_OFFSET..].copy_from_slice(&message_bits.to_be_bytes());
        let block = self.buffer;
        self.buffered = 0;
        self.compress_block(&block)?;

        let mut digest = [0_u8; 20];
        for (slot, word) in digest
            .as_mut_slice()
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(self.state.iter())
        {
            *slot = word.to_be_bytes();
        }
        Ok(ForensicSha1Result {
            digest,
            collision: self.first_collision,
        })
    }

    #[inline(never)]
    fn compress_blocks(
        &mut self,
        blocks: &[[u8; BLOCK_BYTES]],
    ) -> Result<(), CollisionDefenseError> {
        let mut state = self.state;
        let mut block_index = self.block_index;
        let mut ubc_triggers = self.ubc_triggers;
        let mut scratch = BlockScratch::new();
        let vk0 = Simd::splat(SHA1_ROUND_CONSTANTS[0]);
        let vk1 = Simd::splat(SHA1_ROUND_CONSTANTS[1]);
        let vk2 = Simd::splat(SHA1_ROUND_CONSTANTS[2]);
        let vk3 = Simd::splat(SHA1_ROUND_CONSTANTS[3]);
        for block in blocks {
            let (next_state, b0_mask, b2_u16) =
                compress_and_filter_block!(state, block, scratch, vk0, vk1, vk2, vk3);
            if (b0_mask | u32::from(b2_u16)) != 0 {
                let (triggered, collision) =
                    slow_ubc_and_verify(block, &next_state, &scratch, b0_mask, b2_u16, block_index);
                if triggered {
                    ubc_triggers = ubc_triggers.wrapping_add(1);
                }
                if let Some(evidence) = collision {
                    if self.first_collision.is_none() {
                        self.first_collision = Some(evidence);
                    }
                    if self.mode == Sha1DcMode::StrictFailClosed {
                        self.state = state;
                        self.block_index = block_index.wrapping_add(1);
                        self.ubc_triggers = ubc_triggers;
                        return Err(CollisionDefenseError::Suspected(evidence));
                    }
                }
            }
            state = next_state;
            block_index = block_index.wrapping_add(1);
        }
        self.state = state;
        self.block_index = block_index;
        self.ubc_triggers = ubc_triggers;
        Ok(())
    }

    #[inline]
    fn compress_block(&mut self, block: &[u8; BLOCK_BYTES]) -> Result<(), CollisionDefenseError> {
        self.compress_blocks(core::slice::from_ref(block))
    }
}

/// One-shot fail-closed collision-detecting SHA-1 digest over a raw message.
pub fn sha1dc_digest(message: &[u8]) -> Result<[u8; 20], CollisionDefenseError> {
    let mut hasher = Sha1DcHasher::strict();
    hasher.update(message)?;
    hasher.finish()
}

/// One-shot read-only forensic collision-detecting SHA-1 digest over a raw
/// message.
#[must_use]
pub fn sha1dc_digest_forensic(message: &[u8]) -> ForensicSha1Result {
    let mut hasher = Sha1DcHasher::forensic();
    let _ = hasher.update(message);
    hasher.finish_forensic()
}

/// Debug/test-only SHA-1 collision hook (`frankengit-sha1-screening-all-admission-paths-k9a94`).
///
/// No public Git-framed SHA-1 collision exists; to drive real `fg` binaries
/// end-to-end across every admission path (push, import, bundle buffered and
/// file-backed, loose import, ATP fetch, backup restore), debug builds accept
/// `FGIT_TEST_SHA1_COLLISION_OID=<40-char lowercase hex>`. The entire function
/// is compiled out under `#[cfg(debug_assertions)]` and is completely
/// unreachable in release builds.
#[cfg(debug_assertions)]
fn debug_test_collision_hook(digest: &[u8; 20]) -> Option<CollisionEvidence> {
    use std::sync::OnceLock;

    static TARGET_OID: OnceLock<Option<[u8; 20]>> = OnceLock::new();
    let target = *TARGET_OID.get_or_init(|| {
        let raw = std::env::var("FGIT_TEST_SHA1_COLLISION_OID").ok()?;
        let bytes = raw.trim().as_bytes();
        if bytes.len() != 40 {
            return None;
        }
        let mut out = [0_u8; 20];
        for (slot, pair) in out.iter_mut().zip(bytes.chunks_exact(2)) {
            let hi = match pair[0] {
                b'0'..=b'9' => pair[0] - b'0',
                b'a'..=b'f' => pair[0] - b'a' + 10,
                _ => return None,
            };
            let lo = match pair[1] {
                b'0'..=b'9' => pair[1] - b'0',
                b'a'..=b'f' => pair[1] - b'a' + 10,
                _ => return None,
            };
            *slot = (hi << 4) | lo;
        }
        Some(out)
    });
    if target.as_ref() == Some(digest) {
        Some(CollisionEvidence {
            block_index: 0,
            disturbance_vector: Some(0),
            detail: "debug-only test collision hook (FGIT_TEST_SHA1_COLLISION_OID)",
        })
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simd_15lut_plus_wmid_tail_matches_exact_ubc_check_over_4096_blocks() {
        let mut seed = 0xD1CE_CAFE_2026_1219_u64;
        let mut scratch = BlockScratch::new();
        for _ in 0..4096 {
            let mut block = [0_u8; BLOCK_BYTES];
            for byte in &mut block {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                *byte = (seed >> 24) as u8;
            }
            let schedule = crate::hashing::sha1_schedule(&block);
            let expected = ubc_check(&schedule);
            let vk0 = Simd::splat(SHA1_ROUND_CONSTANTS[0]);
            let vk1 = Simd::splat(SHA1_ROUND_CONSTANTS[1]);
            let vk2 = Simd::splat(SHA1_ROUND_CONSTANTS[2]);
            let vk3 = Simd::splat(SHA1_ROUND_CONSTANTS[3]);
            let (_, b0_mask, b2_u16) =
                compress_and_filter_block!(SHA1_INITIAL_STATE, &block, scratch, vk0, vk1, vk2, vk3);
            let observed = if (b0_mask | u32::from(b2_u16)) == 0 {
                0
            } else {
                ubc_check_tail_after_swar(scratch.w_mid_30(), b0_mask | expand_b2_u16(b2_u16))
            };
            assert_eq!(observed, expected);
        }
    }
}
