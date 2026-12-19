//! Clean-room, pure-Rust `#![forbid(unsafe_code)]` RFC 7748 X25519
//! Diffie-Hellman primitive promoted from `fgit-ssh` into `fgit-crypto`.
//!
//! Provides constant-time Montgomery ladder scalar multiplication over
//! Curve25519 without external dependencies or `unsafe`, plus fail-closed
//! constant-time all-zero low-order shared-secret rejection (`x25519_checked`)
//! and drop-wiped secret containers.
//!
//! # Zeroization non-claim
//!
//! Under `#![forbid(unsafe_code)]` without an external volatile-write crate,
//! [`X25519SecretKey`] and [`X25519SharedSecret`] overwrite their owned buffers
//! with zeros through a [`core::hint::black_box`] barrier on [`Drop`]. That
//! prevents dead-store elimination of the owned buffer wipe, while making no
//! claim about compiler-generated register or stack temporaries.

use core::fmt;
use core::hint::black_box;

/// RFC 7748 Curve25519 base point `u = 9`.
pub const BASE_POINT: [u8; 32] = [
    9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

/// Typed refusal for RFC 7748 X25519 key agreement.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum X25519Error {
    /// The computed shared secret was all zeros (low-order or non-contributory
    /// peer public key), which RFC 7748 §6.1 requires protocols to reject.
    LowOrderPoint,
}

impl fmt::Display for X25519Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LowOrderPoint => formatter.write_str(
                "X25519 Diffie-Hellman produced an all-zero shared secret (low-order point)",
            ),
        }
    }
}

impl std::error::Error for X25519Error {}

/// Best-effort constant-flow overwrite of a fixed-size secret buffer in safe
/// Rust using [`core::hint::black_box`] to inhibit dead-store elimination.
#[inline]
pub fn zeroize_bytes_best_effort<const N: usize>(buf: &mut [u8; N]) {
    for byte in buf.iter_mut() {
        *byte = 0;
    }
    let _ = black_box(buf);
}

/// Constant-time check for whether every byte of `bytes` is zero.
#[must_use]
pub const fn is_all_zero_ct(bytes: &[u8; 32]) -> bool {
    let mut acc = 0_u8;
    let mut i = 0;
    while i < 32 {
        acc |= bytes[i];
        i += 1;
    }
    acc == 0
}

/// A 32-byte X25519 public key (u-coordinate).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct X25519PublicKey([u8; 32]);

impl X25519PublicKey {
    /// Construct a public key from raw 32-byte wire encoding.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Raw 32-byte wire encoding.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// A 32-byte X25519 shared secret that redacts `Debug` output and overwrites
/// its buffer on [`Drop`].
#[derive(Eq, PartialEq)]
pub struct X25519SharedSecret([u8; 32]);

impl X25519SharedSecret {
    /// Borrow the 32-byte shared secret for immediate KDF consumption.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for X25519SharedSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("X25519SharedSecret([REDACTED])")
    }
}

impl Drop for X25519SharedSecret {
    fn drop(&mut self) {
        zeroize_bytes_best_effort(&mut self.0);
    }
}

/// A 32-byte X25519 private scalar that redacts `Debug` output, forbids `Copy`,
/// and overwrites its scalar buffer on [`Drop`].
pub struct X25519SecretKey([u8; 32]);

impl X25519SecretKey {
    /// Adopt a caller-supplied 32-byte scalar seed.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Compute the corresponding public key `X25519(self, 9)`.
    #[must_use]
    pub const fn public_key(&self) -> X25519PublicKey {
        X25519PublicKey(x25519_base(&self.0))
    }

    /// Perform fail-closed RFC 7748 Diffie-Hellman against `peer`, refusing
    /// low-order points whose shared secret is all zeros.
    pub const fn diffie_hellman(
        &self,
        peer: &X25519PublicKey,
    ) -> Result<X25519SharedSecret, X25519Error> {
        match x25519_checked(&self.0, &peer.0) {
            Ok(shared) => Ok(X25519SharedSecret(shared)),
            Err(err) => Err(err),
        }
    }

    /// Borrow the raw scalar bytes (for deterministic test/persistence callers).
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; 32] {
        self.0
    }
}

impl fmt::Debug for X25519SecretKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("X25519SecretKey([REDACTED])")
    }
}

impl Drop for X25519SecretKey {
    fn drop(&mut self) {
        zeroize_bytes_best_effort(&mut self.0);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Fe([u64; 5]);

impl Fe {
    const ZERO: Self = Self([0, 0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);
    const A24: Self = Self([121_665, 0, 0, 0, 0]);

    const fn from_bytes(bytes: &[u8; 32]) -> Self {
        let mut raw = *bytes;
        raw[31] &= 0x7f; // mask 255th bit per RFC 7748 section 5

        let w0 = u64::from_le_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]);
        let w1 = u64::from_le_bytes([
            raw[6], raw[7], raw[8], raw[9], raw[10], raw[11], raw[12], raw[13],
        ]);
        let w2 = u64::from_le_bytes([
            raw[12], raw[13], raw[14], raw[15], raw[16], raw[17], raw[18], raw[19],
        ]);
        let w3 = u64::from_le_bytes([
            raw[19], raw[20], raw[21], raw[22], raw[23], raw[24], raw[25], raw[26],
        ]);
        let w4 = u64::from_le_bytes([
            raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
        ]);

        Self([
            w0 & 0x0007_ffff_ffff_ffff,
            (w1 >> 3) & 0x0007_ffff_ffff_ffff,
            (w2 >> 6) & 0x0007_ffff_ffff_ffff,
            (w3 >> 1) & 0x0007_ffff_ffff_ffff,
            (w4 >> 12) & 0x0007_ffff_ffff_ffff,
        ])
    }

    const fn carry(&mut self) {
        let mask = 0x0007_ffff_ffff_ffff;
        let mut carry = 0_u64;
        let mut idx = 0;
        while idx < 5 {
            let sum = self.0[idx] + carry;
            self.0[idx] = sum & mask;
            carry = sum >> 51;
            idx += 1;
        }
        let sum0 = self.0[0] + carry * 19;
        self.0[0] = sum0 & mask;
        carry = sum0 >> 51;
        idx = 1;
        while idx < 5 {
            let sum = self.0[idx] + carry;
            self.0[idx] = sum & mask;
            carry = sum >> 51;
            idx += 1;
        }
        self.0[0] += carry * 19;
    }

    const fn to_bytes(mut self) -> [u8; 32] {
        self.carry();
        self.carry();

        // Constant-time canonical reduction modulo 2^255 - 19:
        // compute `reduced = self + 19` and select it iff carry out of bit 255 is 1.
        let mask = 0x0007_ffff_ffff_ffff;
        let mut reduced = [0_u64; 5];
        let mut carry = 19_u64;
        let mut idx = 0;
        while idx < 5 {
            let sum = self.0[idx] + carry;
            reduced[idx] = sum & mask;
            carry = sum >> 51;
            idx += 1;
        }
        let select_reduced = 0_u64.wrapping_sub(carry);
        let select_self = !select_reduced;
        idx = 0;
        while idx < 5 {
            self.0[idx] = (self.0[idx] & select_self) | (reduced[idx] & select_reduced);
            idx += 1;
        }

        let w0 = (self.0[0] | (self.0[1] << 51)).to_le_bytes();
        let w1 = ((self.0[1] >> 13) | (self.0[2] << 38)).to_le_bytes();
        let w2 = ((self.0[2] >> 26) | (self.0[3] << 25)).to_le_bytes();
        let w3 = ((self.0[3] >> 39) | (self.0[4] << 12)).to_le_bytes();

        [
            w0[0], w0[1], w0[2], w0[3], w0[4], w0[5], w0[6], w0[7], w1[0], w1[1], w1[2], w1[3],
            w1[4], w1[5], w1[6], w1[7], w2[0], w2[1], w2[2], w2[3], w2[4], w2[5], w2[6], w2[7],
            w3[0], w3[1], w3[2], w3[3], w3[4], w3[5], w3[6], w3[7],
        ]
    }

    #[inline]
    const fn add(&self, rhs: &Self) -> Self {
        let mut res = Self([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ]);
        res.carry();
        res
    }

    #[inline]
    const fn sub(&self, rhs: &Self) -> Self {
        let mut res = Self([
            (self.0[0] + 0x000f_ffff_ffff_ffda) - rhs.0[0],
            (self.0[1] + 0x000f_ffff_ffff_fffe) - rhs.0[1],
            (self.0[2] + 0x000f_ffff_ffff_fffe) - rhs.0[2],
            (self.0[3] + 0x000f_ffff_ffff_fffe) - rhs.0[3],
            (self.0[4] + 0x000f_ffff_ffff_fffe) - rhs.0[4],
        ]);
        res.carry();
        res
    }

    #[inline]
    const fn mul(&self, rhs: &Self) -> Self {
        let lhs0 = self.0[0] as u128;
        let lhs1 = self.0[1] as u128;
        let lhs2 = self.0[2] as u128;
        let lhs3 = self.0[3] as u128;
        let lhs4 = self.0[4] as u128;

        let rhs0 = rhs.0[0] as u128;
        let rhs1 = rhs.0[1] as u128;
        let rhs2 = rhs.0[2] as u128;
        let rhs3 = rhs.0[3] as u128;
        let rhs4 = rhs.0[4] as u128;

        let rhs1_19 = rhs1 * 19;
        let rhs2_19 = rhs2 * 19;
        let rhs3_19 = rhs3 * 19;
        let rhs4_19 = rhs4 * 19;

        let acc0 = lhs0 * rhs0 + lhs1 * rhs4_19 + lhs2 * rhs3_19 + lhs3 * rhs2_19 + lhs4 * rhs1_19;
        let acc1 = lhs0 * rhs1 + lhs1 * rhs0 + lhs2 * rhs4_19 + lhs3 * rhs3_19 + lhs4 * rhs2_19;
        let acc2 = lhs0 * rhs2 + lhs1 * rhs1 + lhs2 * rhs0 + lhs3 * rhs4_19 + lhs4 * rhs3_19;
        let acc3 = lhs0 * rhs3 + lhs1 * rhs2 + lhs2 * rhs1 + lhs3 * rhs0 + lhs4 * rhs4_19;
        let acc4 = lhs0 * rhs4 + lhs1 * rhs3 + lhs2 * rhs2 + lhs3 * rhs1 + lhs4 * rhs0;

        let mask = 0x0007_ffff_ffff_ffff_u128;
        let limb0 = acc0 & mask;
        let sum1 = acc1 + (acc0 >> 51);
        let limb1 = sum1 & mask;
        let sum2 = acc2 + (sum1 >> 51);
        let limb2 = sum2 & mask;
        let sum3 = acc3 + (sum2 >> 51);
        let limb3 = sum3 & mask;
        let sum4 = acc4 + (sum3 >> 51);
        let limb4 = sum4 & mask;

        let sum0 = limb0 + (sum4 >> 51) * 19;
        let out0 = sum0 & mask;
        let out1 = limb1 + (sum0 >> 51);
        Self([
            out0 as u64,
            (out1 & mask) as u64,
            (limb2 + (out1 >> 51)) as u64,
            limb3 as u64,
            limb4 as u64,
        ])
    }

    #[inline]
    const fn square(&self) -> Self {
        self.mul(self)
    }

    const fn square_n(&self, count: usize) -> Self {
        let mut cur = *self;
        let mut idx = 0;
        while idx < count {
            cur = cur.square();
            idx += 1;
        }
        cur
    }

    /// Standard constant-time Curve25519 addition chain for `self^(p - 2)`
    /// (`p - 2 = 2^255 - 21`), requiring 254 squarings and 11 multiplications.
    const fn invert(&self) -> Self {
        let z2 = self.square();
        let z9 = z2.square_n(2).mul(self);
        let z11 = z9.mul(&z2);
        let z2_5_0 = z11.square().mul(&z9);
        let z2_10_0 = z2_5_0.square_n(5).mul(&z2_5_0);
        let z2_20_0 = z2_10_0.square_n(10).mul(&z2_10_0);
        let z2_40_0 = z2_20_0.square_n(20).mul(&z2_20_0);
        let z2_50_0 = z2_40_0.square_n(10).mul(&z2_10_0);
        let z2_100_0 = z2_50_0.square_n(50).mul(&z2_50_0);
        let z2_200_0 = z2_100_0.square_n(100).mul(&z2_100_0);
        let z2_250_0 = z2_200_0.square_n(50).mul(&z2_50_0);
        z2_250_0.square_n(5).mul(&z11)
    }

    #[inline]
    const fn cswap(swap: u64, lhs: &mut Self, rhs: &mut Self) {
        let mask = 0_u64.wrapping_sub(swap);
        let mut idx = 0;
        while idx < 5 {
            let dummy = mask & (lhs.0[idx] ^ rhs.0[idx]);
            lhs.0[idx] ^= dummy;
            rhs.0[idx] ^= dummy;
            idx += 1;
        }
    }
}

/// Performs RFC 7748 X25519 scalar multiplication.
#[must_use]
pub const fn x25519(scalar: &[u8; 32], point_u: &[u8; 32]) -> [u8; 32] {
    let mut scalar_k = *scalar;
    scalar_k[0] &= 0xf8;
    scalar_k[31] &= 127;
    scalar_k[31] |= 64;

    let x_1 = Fe::from_bytes(point_u);
    let mut x_2 = Fe::ONE;
    let mut z_2 = Fe::ZERO;
    let mut x_3 = x_1;
    let mut z_3 = Fe::ONE;
    let mut swap = 0_u64;

    let mut bit_idx = 255;
    while bit_idx > 0 {
        bit_idx -= 1;
        let k_t = ((scalar_k[bit_idx / 8] >> (bit_idx % 8)) & 1) as u64;
        swap ^= k_t;
        Fe::cswap(swap, &mut x_2, &mut x_3);
        Fe::cswap(swap, &mut z_2, &mut z_3);
        swap = k_t;

        let sum_a = x_2.add(&z_2);
        let sq_aa = sum_a.square();
        let diff_b = x_2.sub(&z_2);
        let sq_bb = diff_b.square();
        let diff_e = sq_aa.sub(&sq_bb);
        let sum_c = x_3.add(&z_3);
        let diff_d = x_3.sub(&z_3);
        let prod_da = diff_d.mul(&sum_a);
        let prod_cb = sum_c.mul(&diff_b);

        x_3 = prod_da.add(&prod_cb).square();
        z_3 = x_1.mul(&prod_da.sub(&prod_cb).square());
        x_2 = sq_aa.mul(&sq_bb);
        z_2 = diff_e.mul(&sq_aa.add(&Fe::A24.mul(&diff_e)));
    }

    Fe::cswap(swap, &mut x_2, &mut x_3);
    Fe::cswap(swap, &mut z_2, &mut z_3);

    x_2.mul(&z_2.invert()).to_bytes()
}

/// Computes the X25519 public key from a private scalar using base point `9`.
#[must_use]
pub const fn x25519_base(scalar: &[u8; 32]) -> [u8; 32] {
    x25519(scalar, &BASE_POINT)
}

/// Performs RFC 7748 X25519 Diffie-Hellman and fails closed with
/// [`X25519Error::LowOrderPoint`] if the shared secret is all zeros.
pub const fn x25519_checked(
    scalar: &[u8; 32],
    point_u: &[u8; 32],
) -> Result<[u8; 32], X25519Error> {
    let shared = x25519(scalar, point_u);
    if is_all_zero_ct(&shared) {
        return Err(X25519Error::LowOrderPoint);
    }
    Ok(shared)
}
