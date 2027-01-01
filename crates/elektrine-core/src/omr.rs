//! EXPERIMENTAL v1 Single-Server RLWE Oblivious Message Retrieval (`elektrine-omr-rlwe-v1`)
//! for the Elektrine Monarch Ghost Pool (Liu-Tromer EUROCRYPT 2022 architecture).
//!
//! SECURITY WARNING (CRIT-03): The v1 parameter set (`N = 256, log2(Q) ~= 200` BFV and
//! `n = 64, m = 128, q = 257` PVW LWE with ternary noise) provides <40-bit lattice security
//! and MUST NOT be enabled in production without explicit experimental opt-in
//! (`MONARCH_OMR_ALLOW_EXPERIMENTAL_PARAMS=true`). Use `crate::omr_v2` (`N = 8192`,
//! `log2(Q) = 200 <= 218`, `t = 65537`, `n = 512, m = 1024, q = 65537, sigma = 3.24 >= 3.2`)
//! for >=128-bit lattice-secure production deployments.
//!
//! Eliminates `mailbox_id` and `user_id` columns from PostgreSQL completely:
//! all messages live in a single shared pool with PVW LWE clues and fixed
//! 256-byte payloads. The server scans the pool homomorphically using the
//! recipient's encrypted `OmrDetectionKey`, evaluates an exact degree-128 even
//! range indicator polynomial over `F_257` via Paterson-Stockmeyer, packs
//! pertinence bits into `pertinence_ct = sum_i Enc(p_i) * X^i`, and compresses
//! matching 256-byte payloads into `B` random linear combination buckets over
//! `F_257`. The recipient decrypts the compact digest and solves the tiny
//! `B x k` linear system over `F_257` via Gaussian elimination to recover all
//! pertinent messages with zero server knowledge of which messages matched.
//!
//! ## Parameters
//! - BFV ring: `R_Q = Z_Q[X] / (X^256 + 1)` (`N = 256`)
//! - Plaintext field: `t = 257` (Fermat prime `2^8 + 1`, holds all bytes `0..255` directly)
//! - Ciphertext modulus: `Q = q0 * q1 * q2 * q3` (200-bit 4-prime NTT-friendly RNS)
//! - Extended mul modulus: `M = Q * p0 * p1 * p2 * p3 * p4` (450-bit 9-prime NTT for exact BFV scaling)
//! - Relinearization: base `2^20` (`10` digits covering 200 bits)
//! - Range indicator: exact degree-128 even polynomial evaluated via balanced binary splitting (depth 8)
//! - PVW LWE clue: `n = 64`, `m = 128`, weight `w = 10`, `q_clue = 257`, `r = 4` coords, `|d| <= 10`
//!   (multiplied in a balanced depth-2 tree for total depth 10, cutting false-positive rate to `~1/22,445`)
//!
//! Matches `Elektrine.Monarch.Omr` (Elixir) and `omr_client.js` (JS) byte-for-byte.

#![allow(clippy::needless_range_loop)]

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead as AesAead, KeyInit as AesKeyInit, Payload as AesPayload};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use zeroize::Zeroize;

use crate::{CoreError, fill_random, hmac_sha256_slices};

/// Runtime marker indicating that `omr` v1 parameters (`N=256`, `n=64, q=257`) are
/// experimental and below 128-bit lattice security. Production callers must migrate
/// to `crate::omr_v2` (`N=8192`, `n=512, m=1024, q=65537, sigma >= 3.2`).
pub const OMR_V1_IS_EXPERIMENTAL_INSECURE: bool = true;

/// Fail-closed runtime guard for callers gating experimental OMR v1 operations
/// behind `MONARCH_OMR_ALLOW_EXPERIMENTAL_PARAMS=true`.
pub fn omr_v1_assert_experimental_opt_in(allow_experimental: bool) -> Result<(), CoreError> {
    if allow_experimental {
        Ok(())
    } else {
        Err(CoreError::UnsupportedSuite(1))
    }
}

pub const OMR_N: usize = 256;
pub const OMR_T: u64 = 257;
pub const OMR_LWE_N: usize = 64;
pub const OMR_LWE_M: usize = 128;
pub const OMR_LWE_W: usize = 10;
pub const OMR_CLUE_COORDS: usize = 4;
pub const OMR_CLUE_BYTES: usize = OMR_CLUE_COORDS * (OMR_LWE_N + 1) * 2;
pub const OMR_CLUE_PK_BYTES: usize = OMR_LWE_M * (OMR_LWE_N + 1) * 2;
pub const OMR_CAS_POINTER_MAGIC: &[u8; 8] = b"EKOMRCAS";
pub const OMR_CAS_POINTER_VERSION: u8 = 1;
pub const OMR_CAS_POINTER_VERSION_V2: u8 = 2;
pub const OMR_CAS_FLAG_SPLIT_MX_2PC: u8 = 0x01;
pub const OMR_CAS_FLAG_CTX_TAG: u8 = 0x02;
pub const OMR_CAS_FLAG_X25519_WRAPPED_KEY: u8 = 0x04;
pub const OMR_RANGE_BOUND: u64 = 10;
pub const OMR_CLUE_MIN_NONZERO: usize = 16;
pub const OMR_CLUE_MIN_L1_NORM: u64 = 512;
pub const OMR_PAYLOAD_LEN: usize = 256;
pub const OMR_RLK_DIGITS: usize = 10;
pub const OMR_RLK_BASE_BITS: u32 = 20;
pub const OMR_Q_LIMBS: usize = 4;
pub const OMR_TOTAL_LIMBS: usize = 9;

/// 9 verified 50-bit NTT primes (`q = k * 512 + 1`) with `(q, psi, psi_inv, n_inv)`.
/// First 4 form 200-bit `Q`; remaining 5 form 250-bit auxiliary `P` (`Q * P ~ 2^450 > 256 * Q^2`).
pub const OMR_PRIMES: [(u64, u64, u64, u64); OMR_TOTAL_LIMBS] = [
    (1125899906826241, 793218081992636, 231129268353496, 1121501860315201),
    (1125899906822657, 1067900756849591, 854876316625443, 1121501860311631),
    (1125899906820097, 533335228904199, 449234762230438, 1121501860309081),
    (1125899906802689, 449255912045106, 108369752914397, 1121501860291741),
    (1125899906785793, 409912004419485, 131236447819134, 1121501860274911),
    (1125899906774017, 636931316052022, 190457218126768, 1121501860263181),
    (1125899906769409, 752795273548402, 408092909617617, 1121501860258591),
    (1125899906760193, 759871769802674, 998167849725204, 1121501860249411),
    (1125899906757121, 808626843095594, 386142815830724, 1121501860246351),
];

/// Exact degree-128 even range indicator polynomial `Q(y)` over `F_257`:
/// `Q(d^2 mod 257) == 1` iff `d in [-10..=10] (mod 257)`, else `0`.
pub const OMR_INDICATOR_EVEN_COEFFS: [u16; 129] = [
    1, 142, 25, 140, 72, 227, 55, 163, 101, 64, 197, 156, 241, 42, 93, 224, 226, 104, 16, 45, 34,
    160, 58, 129, 142, 144, 89, 53, 181, 123, 155, 213, 219, 101, 244, 236, 184, 37, 198, 60, 54,
    72, 102, 20, 18, 37, 48, 139, 136, 114, 26, 27, 219, 235, 72, 225, 217, 105, 50, 150, 84, 223,
    7, 106, 0, 44, 43, 233, 57, 29, 65, 22, 156, 81, 45, 143, 14, 187, 198, 163, 208, 205, 44, 36,
    231, 177, 63, 221, 98, 23, 185, 129, 44, 39, 132, 28, 26, 120, 202, 56, 201, 54, 196, 103, 171,
    190, 170, 89, 241, 81, 175, 79, 169, 241, 171, 43, 30, 32, 64, 30, 25, 135, 190, 76, 205, 219,
    220, 1, 236,
];

// ---------------------------------------------------------------------------
// Exact Fixed-Width 512-bit Unsigned Integer Arithmetic (for Exact 9-Prime CRT)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
struct U384([u64; 8]);

impl U384 {
    const ZERO: Self = Self([0; 8]);
    const ONE: Self = Self([1, 0, 0, 0, 0, 0, 0, 0]);

    fn cmp_val(&self, other: &Self) -> core::cmp::Ordering {
        for i in (0..8).rev() {
            if self.0[i] != other.0[i] {
                return self.0[i].cmp(&other.0[i]);
            }
        }
        core::cmp::Ordering::Equal
    }

    fn add(&self, other: &Self) -> (Self, bool) {
        let mut out = [0u64; 8];
        let mut carry = 0u128;
        for i in 0..8 {
            let sum = self.0[i] as u128 + other.0[i] as u128 + carry;
            out[i] = sum as u64;
            carry = sum >> 64;
        }
        (Self(out), carry != 0)
    }

    fn sub(&self, other: &Self) -> (Self, bool) {
        let mut out = [0u64; 8];
        let mut borrow = 0u128;
        for i in 0..8 {
            let a = self.0[i] as u128;
            let b = other.0[i] as u128 + borrow;
            if a >= b {
                out[i] = (a - b) as u64;
                borrow = 0;
            } else {
                out[i] = ((1u128 << 64) + a - b) as u64;
                borrow = 1;
            }
        }
        (Self(out), borrow != 0)
    }

    fn mul_u64(&self, k: u64) -> Self {
        let mut out = [0u64; 8];
        let mut carry = 0u128;
        for i in 0..8 {
            let prod = self.0[i] as u128 * k as u128 + carry;
            out[i] = prod as u64;
            carry = prod >> 64;
        }
        Self(out)
    }

    fn rem_u64(&self, m: u64) -> u64 {
        let m128 = m as u128;
        let mut rem = 0u128;
        for i in (0..8).rev() {
            rem = ((rem << 64) | (self.0[i] as u128)) % m128;
        }
        rem as u64
    }

    fn div_rem_u64(&self, d: u64) -> (Self, u64) {
        let d128 = d as u128;
        let mut q = [0u64; 8];
        let mut rem = 0u128;
        for i in (0..8).rev() {
            let cur = (rem << 64) | (self.0[i] as u128);
            q[i] = (cur / d128) as u64;
            rem = cur % d128;
        }
        (Self(q), rem as u64)
    }

    fn bit(&self, idx: usize) -> bool {
        ((self.0[idx / 64] >> (idx % 64)) & 1) != 0
    }

    fn set_bit(&mut self, idx: usize) {
        self.0[idx / 64] |= 1u64 << (idx % 64);
    }

    fn shl1(&mut self) {
        let mut carry = 0u64;
        for i in 0..8 {
            let next_carry = self.0[i] >> 63;
            self.0[i] = (self.0[i] << 1) | carry;
            carry = next_carry;
        }
    }

    fn div_rem(&self, divisor: &Self) -> (Self, Self) {
        let mut q = Self::ZERO;
        let mut r = Self::ZERO;
        for i in (0..512).rev() {
            r.shl1();
            if self.bit(i) {
                r.0[0] |= 1;
            }
            if r.cmp_val(divisor) != core::cmp::Ordering::Less {
                r = r.sub(divisor).0;
                q.set_bit(i);
            }
        }
        (q, r)
    }

    fn shr(&self, shift: u32) -> Self {
        let word_shift = (shift / 64) as usize;
        let bit_shift = shift % 64;
        let mut out = [0u64; 8];
        for i in 0..8 {
            if i + word_shift < 8 {
                out[i] = self.0[i + word_shift] >> bit_shift;
                if bit_shift > 0 && i + word_shift + 1 < 8 {
                    out[i] |= self.0[i + word_shift + 1] << (64 - bit_shift);
                }
            }
        }
        Self(out)
    }
}

#[inline]
fn mul_mod(a: u64, b: u64, q: u64) -> u64 {
    ((a as u128 * b as u128) % q as u128) as u64
}

#[inline]
fn add_mod(a: u64, b: u64, q: u64) -> u64 {
    let s = a + b;
    if s >= q { s - q } else { s }
}

#[inline]
fn sub_mod(a: u64, b: u64, q: u64) -> u64 {
    if a >= b { a - b } else { a + (q - b) }
}

fn pow_mod(mut base: u64, mut exp: u64, q: u64) -> u64 {
    let mut res = 1u64;
    base %= q;
    while exp > 0 {
        if exp & 1 == 1 {
            res = mul_mod(res, base, q);
        }
        base = mul_mod(base, base, q);
        exp >>= 1;
    }
    res
}

fn inv_mod(a: u64, q: u64) -> u64 {
    pow_mod(a, q - 2, q)
}

struct CrtPrecomp {
    q_big: U384,
    q_half: U384,
    delta_limbs: [u64; OMR_Q_LIMBS],
    q_basis: [U384; OMR_Q_LIMBS],
    q_basis_inv: [u64; OMR_Q_LIMBS],
    m_big: U384,
    m_half: U384,
    m_basis: [U384; OMR_TOTAL_LIMBS],
    m_basis_inv: [u64; OMR_TOTAL_LIMBS],
    rlk_base_pows: [[u64; OMR_Q_LIMBS]; OMR_RLK_DIGITS],
}

impl CrtPrecomp {
    fn new() -> Self {
        let mut q_big = U384::ONE;
        for i in 0..OMR_Q_LIMBS {
            q_big = q_big.mul_u64(OMR_PRIMES[i].0);
        }
        let q_half = q_big.div_rem_u64(2).0;
        let (delta_big, _) = q_big.div_rem_u64(OMR_T);
        let mut delta_limbs = [0u64; OMR_Q_LIMBS];
        for i in 0..OMR_Q_LIMBS {
            delta_limbs[i] = delta_big.rem_u64(OMR_PRIMES[i].0);
        }

        let mut q_basis = [U384::ZERO; OMR_Q_LIMBS];
        let mut q_basis_inv = [0u64; OMR_Q_LIMBS];
        for i in 0..OMR_Q_LIMBS {
            let qi = OMR_PRIMES[i].0;
            let (bi, _) = q_big.div_rem_u64(qi);
            q_basis[i] = bi;
            q_basis_inv[i] = inv_mod(bi.rem_u64(qi), qi);
        }

        let mut m_big = q_big;
        for i in OMR_Q_LIMBS..OMR_TOTAL_LIMBS {
            m_big = m_big.mul_u64(OMR_PRIMES[i].0);
        }
        let m_half = m_big.div_rem_u64(2).0;
        let mut m_basis = [U384::ZERO; OMR_TOTAL_LIMBS];
        let mut m_basis_inv = [0u64; OMR_TOTAL_LIMBS];
        for i in 0..OMR_TOTAL_LIMBS {
            let mi = OMR_PRIMES[i].0;
            let (bi, _) = m_big.div_rem_u64(mi);
            m_basis[i] = bi;
            m_basis_inv[i] = inv_mod(bi.rem_u64(mi), mi);
        }

        let mut rlk_base_pows = [[0u64; OMR_Q_LIMBS]; OMR_RLK_DIGITS];
        let base_val = 1u64 << OMR_RLK_BASE_BITS;
        for l in 0..OMR_Q_LIMBS {
            let ql = OMR_PRIMES[l].0;
            let mut cur = 1u64;
            for d in 0..OMR_RLK_DIGITS {
                rlk_base_pows[d][l] = cur;
                cur = mul_mod(cur, base_val % ql, ql);
            }
        }

        Self {
            q_big,
            q_half,
            delta_limbs,
            q_basis,
            q_basis_inv,
            m_big,
            m_half,
            m_basis,
            m_basis_inv,
            rlk_base_pows,
        }
    }

    fn crt_q(&self, limbs: [u64; OMR_Q_LIMBS]) -> U384 {
        let mut acc = U384::ZERO;
        for i in 0..OMR_Q_LIMBS {
            let qi = OMR_PRIMES[i].0;
            let coef = mul_mod(limbs[i], self.q_basis_inv[i], qi);
            let term = self.q_basis[i].mul_u64(coef);
            acc = acc.add(&term).0;
            while acc.cmp_val(&self.q_big) != core::cmp::Ordering::Less {
                acc = acc.sub(&self.q_big).0;
            }
        }
        acc
    }

    fn crt_m(&self, limbs: [u64; OMR_TOTAL_LIMBS]) -> U384 {
        let mut acc = U384::ZERO;
        for i in 0..OMR_TOTAL_LIMBS {
            let mi = OMR_PRIMES[i].0;
            let coef = mul_mod(limbs[i], self.m_basis_inv[i], mi);
            let term = self.m_basis[i].mul_u64(coef);
            acc = acc.add(&term).0;
            while acc.cmp_val(&self.m_big) != core::cmp::Ordering::Less {
                acc = acc.sub(&self.m_big).0;
            }
        }
        acc
    }

    /// Converts signed centered `x in R_Q` to exact residues across all 7 primes.
    fn extend_q_to_m(&self, limbs: [u64; OMR_Q_LIMBS]) -> [u64; OMR_TOTAL_LIMBS] {
        let x = self.crt_q(limbs);
        let mut out = [0u64; OMR_TOTAL_LIMBS];
        if x.cmp_val(&self.q_half) == core::cmp::Ordering::Greater {
            let mag = self.q_big.sub(&x).0;
            for i in 0..OMR_TOTAL_LIMBS {
                let mi = OMR_PRIMES[i].0;
                let r = mag.rem_u64(mi);
                out[i] = if r == 0 { 0 } else { mi - r };
            }
        } else {
            for i in 0..OMR_TOTAL_LIMBS {
                out[i] = x.rem_u64(OMR_PRIMES[i].0);
            }
        }
        out
    }

    /// Given exact signed product in 7-prime RNS, computes `round(t * C / Q) mod Q` in 3-prime RNS.
    fn scale_m_to_q(&self, limbs: [u64; OMR_TOTAL_LIMBS]) -> [u64; OMR_Q_LIMBS] {
        let c_pos = self.crt_m(limbs);
        let neg = c_pos.cmp_val(&self.m_half) == core::cmp::Ordering::Greater;
        let mag = if neg { self.m_big.sub(&c_pos).0 } else { c_pos };
        let scaled = mag.mul_u64(OMR_T).add(&self.q_half).0;
        let (quot, _) = scaled.div_rem(&self.q_big);
        let mut out = [0u64; OMR_Q_LIMBS];
        for i in 0..OMR_Q_LIMBS {
            let qi = OMR_PRIMES[i].0;
            let r = quot.rem_u64(qi);
            out[i] = if neg && r != 0 { qi - r } else { r };
        }
        out
    }

    /// Decrypts a single phase coefficient `x in [0, Q)` to `round(t * x / Q) mod t`.
    fn decrypt_coeff(&self, limbs: [u64; OMR_Q_LIMBS]) -> u16 {
        let x = self.crt_q(limbs);
        let scaled = x.mul_u64(OMR_T).add(&self.q_half).0;
        let (quot, _) = scaled.div_rem(&self.q_big);
        (quot.rem_u64(OMR_T)) as u16
    }

    /// Decomposes a centered `R_Q` coefficient into 5 signed 30-bit digits for relinearization.
    fn gadget_decompose(&self, limbs: [u64; OMR_Q_LIMBS]) -> [[u64; OMR_Q_LIMBS]; OMR_RLK_DIGITS] {
        let x = self.crt_q(limbs);
        let neg = x.cmp_val(&self.q_half) == core::cmp::Ordering::Greater;
        let mut mag = if neg { self.q_big.sub(&x).0 } else { x };
        let mask = (1u64 << OMR_RLK_BASE_BITS) - 1;
        let mut digits = [[0u64; OMR_Q_LIMBS]; OMR_RLK_DIGITS];
        for d in 0..OMR_RLK_DIGITS {
            let dig = mag.0[0] & mask;
            mag = mag.shr(OMR_RLK_BASE_BITS);
            for l in 0..OMR_Q_LIMBS {
                let ql = OMR_PRIMES[l].0;
                digits[d][l] = if neg && dig != 0 { ql - dig } else { dig };
            }
        }
        digits
    }
}

// ---------------------------------------------------------------------------
// Negacyclic Number-Theoretic Transform (NTT) over Z_q[X]/(X^256 + 1)
// ---------------------------------------------------------------------------

fn ntt_forward(a: &mut [u64; OMR_N], prime_idx: usize) {
    let (q, psi, _, _) = OMR_PRIMES[prime_idx];
    // Twist by psi^i
    let mut pw = 1u64;
    for slot in a.iter_mut() {
        *slot = mul_mod(*slot, pw, q);
        pw = mul_mod(pw, psi, q);
    }
    // Bit-reversal permutation
    let mut j = 0usize;
    for i in 1..OMR_N {
        let mut bit = OMR_N >> 1;
        while j & bit != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            a.swap(i, j);
        }
    }
    // Iterative Cooley-Tukey butterflies (omega = psi^2 is primitive N-th root of unity)
    let omega = mul_mod(psi, psi, q);
    let mut len = 2usize;
    while len <= OMR_N {
        let half = len >> 1;
        let wlen = pow_mod(omega, (OMR_N / len) as u64, q);
        let mut i = 0usize;
        while i < OMR_N {
            let mut w = 1u64;
            for k in 0..half {
                let u = a[i + k];
                let v = mul_mod(a[i + k + half], w, q);
                a[i + k] = add_mod(u, v, q);
                a[i + k + half] = sub_mod(u, v, q);
                w = mul_mod(w, wlen, q);
            }
            i += len;
        }
        len <<= 1;
    }
}

fn ntt_inverse(a: &mut [u64; OMR_N], prime_idx: usize) {
    let (q, _, psi_inv, n_inv) = OMR_PRIMES[prime_idx];
    let mut j = 0usize;
    for i in 1..OMR_N {
        let mut bit = OMR_N >> 1;
        while j & bit != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            a.swap(i, j);
        }
    }
    let omega_inv = mul_mod(psi_inv, psi_inv, q);
    let mut len = 2usize;
    while len <= OMR_N {
        let half = len >> 1;
        let wlen = pow_mod(omega_inv, (OMR_N / len) as u64, q);
        let mut i = 0usize;
        while i < OMR_N {
            let mut w = 1u64;
            for k in 0..half {
                let u = a[i + k];
                let v = mul_mod(a[i + k + half], w, q);
                a[i + k] = add_mod(u, v, q);
                a[i + k + half] = sub_mod(u, v, q);
                w = mul_mod(w, wlen, q);
            }
            i += len;
        }
        len <<= 1;
    }
    let mut pw = n_inv;
    for slot in a.iter_mut() {
        *slot = mul_mod(*slot, pw, q);
        pw = mul_mod(pw, psi_inv, q);
    }
}

fn poly_mul_mod_prime(a: &[u64; OMR_N], b: &[u64; OMR_N], prime_idx: usize) -> [u64; OMR_N] {
    let q = OMR_PRIMES[prime_idx].0;
    let mut fa = *a;
    let mut fb = *b;
    ntt_forward(&mut fa, prime_idx);
    ntt_forward(&mut fb, prime_idx);
    for i in 0..OMR_N {
        fa[i] = mul_mod(fa[i], fb[i], q);
    }
    ntt_inverse(&mut fa, prime_idx);
    fa
}

// ---------------------------------------------------------------------------
// RNS-BFV Polynomial & Ciphertext Types
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RnsPoly {
    pub limbs: [[u64; OMR_N]; OMR_Q_LIMBS],
}

impl RnsPoly {
    pub fn zero() -> Self {
        Self {
            limbs: [[0u64; OMR_N]; OMR_Q_LIMBS],
        }
    }

    pub fn from_signed_small(vals: &[i64; OMR_N]) -> Self {
        let mut p = Self::zero();
        for l in 0..OMR_Q_LIMBS {
            let ql = OMR_PRIMES[l].0;
            for i in 0..OMR_N {
                p.limbs[l][i] = if vals[i] < 0 {
                    ql - ((-vals[i]) as u64 % ql)
                } else {
                    (vals[i] as u64) % ql
                };
            }
        }
        p
    }

    pub fn random_uniform() -> Result<Self, CoreError> {
        let mut p = Self::zero();
        let mut buf = [0u8; 8];
        for l in 0..OMR_Q_LIMBS {
            let ql = OMR_PRIMES[l].0;
            for i in 0..OMR_N {
                fill_random(&mut buf)?;
                p.limbs[l][i] = u64::from_le_bytes(buf) % ql;
            }
        }
        Ok(p)
    }

    pub fn add(&self, other: &Self) -> Self {
        let mut out = Self::zero();
        for l in 0..OMR_Q_LIMBS {
            let ql = OMR_PRIMES[l].0;
            for i in 0..OMR_N {
                out.limbs[l][i] = add_mod(self.limbs[l][i], other.limbs[l][i], ql);
            }
        }
        out
    }

    pub fn sub(&self, other: &Self) -> Self {
        let mut out = Self::zero();
        for l in 0..OMR_Q_LIMBS {
            let ql = OMR_PRIMES[l].0;
            for i in 0..OMR_N {
                out.limbs[l][i] = sub_mod(self.limbs[l][i], other.limbs[l][i], ql);
            }
        }
        out
    }

    pub fn mul_mod_q(&self, other: &Self) -> Self {
        let mut out = Self::zero();
        for l in 0..OMR_Q_LIMBS {
            out.limbs[l] = poly_mul_mod_prime(&self.limbs[l], &other.limbs[l], l);
        }
        out
    }

    pub fn scale_signed_i64(&self, s: i64) -> Self {
        let mut out = Self::zero();
        for l in 0..OMR_Q_LIMBS {
            let ql = OMR_PRIMES[l].0;
            let sv = if s < 0 {
                ql - ((-s) as u64 % ql)
            } else {
                (s as u64) % ql
            };
            for i in 0..OMR_N {
                out.limbs[l][i] = mul_mod(self.limbs[l][i], sv, ql);
            }
        }
        out
    }

    /// Multiplies polynomial by monomial `X^shift` mod `X^N + 1` (zero noise!).
    pub fn mul_monomial(&self, shift: usize) -> Self {
        let s = shift % (2 * OMR_N);
        let mut out = Self::zero();
        for l in 0..OMR_Q_LIMBS {
            let ql = OMR_PRIMES[l].0;
            for i in 0..OMR_N {
                let target = i + s;
                let v = self.limbs[l][i];
                if v == 0 {
                    continue;
                }
                if target < OMR_N {
                    out.limbs[l][target] = v;
                } else if target < 2 * OMR_N {
                    out.limbs[l][target - OMR_N] = ql - v;
                } else {
                    out.limbs[l][target - 2 * OMR_N] = v;
                }
            }
        }
        out
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(OMR_Q_LIMBS * OMR_N * 8);
        for l in 0..OMR_Q_LIMBS {
            for i in 0..OMR_N {
                out.extend_from_slice(&self.limbs[l][i].to_le_bytes());
            }
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
        if bytes.len() != OMR_Q_LIMBS * OMR_N * 8 {
            return Err(CoreError::MalformedEnvelope);
        }
        let mut p = Self::zero();
        let mut off = 0;
        for l in 0..OMR_Q_LIMBS {
            let ql = OMR_PRIMES[l].0;
            for i in 0..OMR_N {
                let v = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
                if v >= ql {
                    return Err(CoreError::MalformedEnvelope);
                }
                p.limbs[l][i] = v;
                off += 8;
            }
        }
        Ok(p)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BfvCiphertext {
    pub c0: RnsPoly,
    pub c1: RnsPoly,
}

impl BfvCiphertext {
    pub fn zero() -> Self {
        Self {
            c0: RnsPoly::zero(),
            c1: RnsPoly::zero(),
        }
    }

    pub fn add(&self, other: &Self) -> Self {
        Self {
            c0: self.c0.add(&other.c0),
            c1: self.c1.add(&other.c1),
        }
    }

    pub fn sub(&self, other: &Self) -> Self {
        Self {
            c0: self.c0.sub(&other.c0),
            c1: self.c1.sub(&other.c1),
        }
    }

    pub fn scale_plain_scalar(&self, s_mod_t: u16) -> Self {
        let v = (s_mod_t as u64) % OMR_T;
        let signed = if v > OMR_T / 2 {
            (v as i64) - (OMR_T as i64)
        } else {
            v as i64
        };
        Self {
            c0: self.c0.scale_signed_i64(signed),
            c1: self.c1.scale_signed_i64(signed),
        }
    }

    pub fn mul_plain_poly(&self, plain_coeffs: &[u16; OMR_N]) -> Self {
        let mut signed = [0i64; OMR_N];
        for i in 0..OMR_N {
            let v = (plain_coeffs[i] as u64) % OMR_T;
            signed[i] = if v > OMR_T / 2 {
                (v as i64) - (OMR_T as i64)
            } else {
                v as i64
            };
        }
        let plain_rns = RnsPoly::from_signed_small(&signed);
        Self {
            c0: self.c0.mul_mod_q(&plain_rns),
            c1: self.c1.mul_mod_q(&plain_rns),
        }
    }

    pub fn mul_monomial(&self, shift: usize) -> Self {
        Self {
            c0: self.c0.mul_monomial(shift),
            c1: self.c1.mul_monomial(shift),
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.c0.to_bytes();
        out.extend_from_slice(&self.c1.to_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
        let half = OMR_Q_LIMBS * OMR_N * 8;
        if bytes.len() != 2 * half {
            return Err(CoreError::MalformedEnvelope);
        }
        Ok(Self {
            c0: RnsPoly::from_bytes(&bytes[..half])?,
            c1: RnsPoly::from_bytes(&bytes[half..])?,
        })
    }
}

/// BFV secret key + PVW LWE clue secret key (stays strictly on client device).
#[derive(Clone)]
pub struct OmrSecretKey {
    pub bfv_s: [i64; OMR_N],
    pub lwe_s: [u16; OMR_LWE_N],
}

impl Drop for OmrSecretKey {
    fn drop(&mut self) {
        self.bfv_s.zeroize();
        self.lwe_s.zeroize();
    }
}

/// Published PVW LWE clue public key `(A_pk, b_pk)` mod 257 (allows anyone to
/// deposit a clue to this recipient without leaking the recipient's identity).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OmrCluePublicKey {
    pub a_rows: Vec<[u16; OMR_LWE_N]>,
    pub b_col: Vec<u16>,
}

/// Encrypted BFV Detection Key uploaded to the untrusted server (`Enc(lwe_s)` + `rlk`).
#[derive(Clone, Debug)]
pub struct OmrDetectionKey {
    pub enc_lwe_s: Vec<BfvCiphertext>,
    pub rlk: Vec<BfvCiphertext>,
}

/// IND-CPA PVW LWE clue attached to each Ghost Pool message (4 coordinates).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OmrClue {
    pub a: [[u16; OMR_LWE_N]; OMR_CLUE_COORDS],
    pub b: [u16; OMR_CLUE_COORDS],
}

/// Compact server OMR scan response returned to the client.
#[derive(Clone, Debug)]
pub struct OmrScanDigest {
    pub pool_size: usize,
    pub num_buckets: usize,
    pub scan_seed: [u8; 32],
    pub pertinence_ct: BfvCiphertext,
    pub bucket_cts: Vec<BfvCiphertext>,
}

fn bfv_add_plain_scalar(pre: &CrtPrecomp, ct: &BfvCiphertext, m_mod_t: u16) -> BfvCiphertext {
    let mut out = ct.clone();
    let m = (m_mod_t as u64) % OMR_T;
    for l in 0..OMR_Q_LIMBS {
        let ql = OMR_PRIMES[l].0;
        let delta_m = mul_mod(pre.delta_limbs[l], m, ql);
        out.c0.limbs[l][0] = add_mod(out.c0.limbs[l][0], delta_m, ql);
    }
    out
}

fn bfv_decrypt_poly(pre: &CrtPrecomp, sk: &OmrSecretKey, ct: &BfvCiphertext) -> [u16; OMR_N] {
    let s_poly = RnsPoly::from_signed_small(&sk.bfv_s);
    let phase = ct.c0.add(&ct.c1.mul_mod_q(&s_poly));
    let mut out = [0u16; OMR_N];
    for i in 0..OMR_N {
        let mut limbs = [0u64; OMR_Q_LIMBS];
        for l in 0..OMR_Q_LIMBS {
            limbs[l] = phase.limbs[l][i];
        }
        out[i] = pre.decrypt_coeff(limbs);
    }
    out
}

fn extend_poly_to_m(pre: &CrtPrecomp, p: &RnsPoly) -> [[u64; OMR_N]; OMR_TOTAL_LIMBS] {
    let mut out = [[0u64; OMR_N]; OMR_TOTAL_LIMBS];
    for i in 0..OMR_N {
        let mut limbs = [0u64; OMR_Q_LIMBS];
        for l in 0..OMR_Q_LIMBS {
            limbs[l] = p.limbs[l][i];
        }
        let ext = pre.extend_q_to_m(limbs);
        for l in 0..OMR_TOTAL_LIMBS {
            out[l][i] = ext[l];
        }
    }
    out
}

fn scale_poly_m_to_q(pre: &CrtPrecomp, ext: &[[u64; OMR_N]; OMR_TOTAL_LIMBS]) -> RnsPoly {
    let mut out = RnsPoly::zero();
    for i in 0..OMR_N {
        let mut limbs = [0u64; OMR_TOTAL_LIMBS];
        for l in 0..OMR_TOTAL_LIMBS {
            limbs[l] = ext[l][i];
        }
        let q_limbs = pre.scale_m_to_q(limbs);
        for l in 0..OMR_Q_LIMBS {
            out.limbs[l][i] = q_limbs[l];
        }
    }
    out
}

/// Exact RNS-BFV ciphertext-ciphertext multiplication with relinearization.
fn bfv_mul(
    pre: &CrtPrecomp,
    rlk: &[BfvCiphertext],
    a: &BfvCiphertext,
    b: &BfvCiphertext,
) -> BfvCiphertext {
    let mut a0_m = extend_poly_to_m(pre, &a.c0);
    let mut a1_m = extend_poly_to_m(pre, &a.c1);
    let mut b0_m = extend_poly_to_m(pre, &b.c0);
    let mut b1_m = extend_poly_to_m(pre, &b.c1);

    let mut d0_m = [[0u64; OMR_N]; OMR_TOTAL_LIMBS];
    let mut d1_m = [[0u64; OMR_N]; OMR_TOTAL_LIMBS];
    let mut d2_m = [[0u64; OMR_N]; OMR_TOTAL_LIMBS];

    for p in 0..OMR_TOTAL_LIMBS {
        let qp = OMR_PRIMES[p].0;
        ntt_forward(&mut a0_m[p], p);
        ntt_forward(&mut a1_m[p], p);
        ntt_forward(&mut b0_m[p], p);
        ntt_forward(&mut b1_m[p], p);

        for i in 0..OMR_N {
            d0_m[p][i] = mul_mod(a0_m[p][i], b0_m[p][i], qp);
            d1_m[p][i] = add_mod(
                mul_mod(a0_m[p][i], b1_m[p][i], qp),
                mul_mod(a1_m[p][i], b0_m[p][i], qp),
                qp,
            );
            d2_m[p][i] = mul_mod(a1_m[p][i], b1_m[p][i], qp);
        }

        ntt_inverse(&mut d0_m[p], p);
        ntt_inverse(&mut d1_m[p], p);
        ntt_inverse(&mut d2_m[p], p);
    }

    let mut c0 = scale_poly_m_to_q(pre, &d0_m);
    let mut c1 = scale_poly_m_to_q(pre, &d1_m);
    let c2 = scale_poly_m_to_q(pre, &d2_m);

    // Relinearize c2 * s^2 using 15-digit base-2^10 gadget decomposition.
    let mut digits = vec![RnsPoly::zero(); OMR_RLK_DIGITS];
    for i in 0..OMR_N {
        let mut limbs = [0u64; OMR_Q_LIMBS];
        for l in 0..OMR_Q_LIMBS {
            limbs[l] = c2.limbs[l][i];
        }
        let dec = pre.gadget_decompose(limbs);
        for d in 0..OMR_RLK_DIGITS {
            for l in 0..OMR_Q_LIMBS {
                digits[d].limbs[l][i] = dec[d][l];
            }
        }
    }
    for d in 0..OMR_RLK_DIGITS {
        c0 = c0.add(&digits[d].mul_mod_q(&rlk[d].c0));
        c1 = c1.add(&digits[d].mul_mod_q(&rlk[d].c1));
    }
    BfvCiphertext { c0, c1 }
}

/// Evaluates the exact degree-128 even indicator polynomial `Q(d^2) in {0, 1}`
/// over `F_257` using balanced recursive binary splitting (exact depth 8).
fn bfv_eval_range_indicator(
    pre: &CrtPrecomp,
    rlk: &[BfvCiphertext],
    enc_d: &BfvCiphertext,
) -> BfvCiphertext {
    let y = bfv_mul(pre, rlk, enc_d, enc_d); // depth 1: d^2
    let y2 = bfv_mul(pre, rlk, &y, &y); // depth 2: d^4
    let y3 = bfv_mul(pre, rlk, &y2, &y); // depth 3
    let y4 = bfv_mul(pre, rlk, &y2, &y2); // depth 3: d^8
    let y5 = bfv_mul(pre, rlk, &y4, &y); // depth 4
    let y6 = bfv_mul(pre, rlk, &y4, &y2); // depth 4
    let y7 = bfv_mul(pre, rlk, &y4, &y3); // depth 4
    let y8 = bfv_mul(pre, rlk, &y4, &y4); // depth 4: d^16
    let y16 = bfv_mul(pre, rlk, &y8, &y8); // depth 5: d^32
    let y32 = bfv_mul(pre, rlk, &y16, &y16); // depth 6: d^64
    let y64 = bfv_mul(pre, rlk, &y32, &y32); // depth 7: d^128
    let y128 = bfv_mul(pre, rlk, &y64, &y64); // depth 8: d^256

    let baby = [&y, &y2, &y3, &y4, &y5, &y6, &y7];

    // Level 0: 16 degree-7 leaf blocks (depth <= 4)
    let mut blocks: Vec<BfvCiphertext> = (0..16)
        .map(|blk_idx| {
            let base = blk_idx * 8;
            let mut acc = bfv_add_plain_scalar(pre, &BfvCiphertext::zero(), OMR_INDICATOR_EVEN_COEFFS[base]);
            for j in 1..8 {
                let c = OMR_INDICATOR_EVEN_COEFFS[base + j];
                if c != 0 {
                    acc = acc.add(&baby[j - 1].scale_plain_scalar(c));
                }
            }
            acc
        })
        .collect();

    // Balanced binary merge: y^8 (depth 5) -> y^16 (depth 6) -> y^32 (depth 7) -> y^64 (depth 8)
    for power in [&y8, &y16, &y32, &y64] {
        let mut next = Vec::with_capacity(blocks.len() / 2);
        for pair in blocks.as_chunks::<2>().0 {
            let hi = bfv_mul(pre, rlk, power, &pair[1]);
            next.push(pair[0].add(&hi));
        }
        blocks = next;
    }

    let mut total = blocks.pop().unwrap();
    let c128 = OMR_INDICATOR_EVEN_COEFFS[128];
    if c128 != 0 {
        total = total.add(&y128.scale_plain_scalar(c128));
    }
    total
}

// ---------------------------------------------------------------------------
// Public OMR API: Keygen, Clue Generation, Homomorphic Scan, Sparse Decoding
// ---------------------------------------------------------------------------

impl OmrCluePublicKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(OMR_CLUE_PK_BYTES);
        for (row, &b) in self.a_rows.iter().zip(self.b_col.iter()) {
            for &a in row {
                out.extend_from_slice(&a.to_le_bytes());
            }
            out.extend_from_slice(&b.to_le_bytes());
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
        if bytes.len() != OMR_CLUE_PK_BYTES {
            return Err(CoreError::InvalidPublicKeyBundle);
        }
        let stride = (OMR_LWE_N + 1) * 2;
        let mut a_rows = Vec::with_capacity(OMR_LWE_M);
        let mut b_col = Vec::with_capacity(OMR_LWE_M);
        for m in 0..OMR_LWE_M {
            let off = m * stride;
            let mut row = [0u16; OMR_LWE_N];
            for j in 0..OMR_LWE_N {
                let v = u16::from_le_bytes([bytes[off + j * 2], bytes[off + j * 2 + 1]]);
                if (v as u64) >= OMR_T {
                    return Err(CoreError::InvalidPublicKeyBundle);
                }
                row[j] = v;
            }
            let b = u16::from_le_bytes([
                bytes[off + OMR_LWE_N * 2],
                bytes[off + OMR_LWE_N * 2 + 1],
            ]);
            if (b as u64) >= OMR_T {
                return Err(CoreError::InvalidPublicKeyBundle);
            }
            a_rows.push(row);
            b_col.push(b);
        }
        Ok(Self { a_rows, b_col })
    }
}

impl OmrDetectionKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        let ct_len = 2 * OMR_Q_LIMBS * OMR_N * 8;
        let mut out = Vec::with_capacity((self.enc_lwe_s.len() + self.rlk.len()) * ct_len);
        for ct in &self.enc_lwe_s {
            out.extend_from_slice(&ct.to_bytes());
        }
        for ct in &self.rlk {
            out.extend_from_slice(&ct.to_bytes());
        }
        out
    }
}

fn clue_coord_nondegenerate(a_coord: &[u16; OMR_LWE_N]) -> bool {
    let mut nonzero = 0usize;
    let mut l1 = 0u64;
    for &v in a_coord {
        let vu = v as u64;
        if vu >= OMR_T {
            return false;
        }
        if vu != 0 {
            nonzero += 1;
            let dist = vu.min(OMR_T - vu);
            l1 += dist;
        }
    }
    nonzero >= OMR_CLUE_MIN_NONZERO && l1 >= OMR_CLUE_MIN_L1_NORM
}

/// Validates that every clue coordinate is canonical mod 257 and non-degenerate
/// (rejecting all-zero and low-norm universal-match DoS clues).
pub fn omr_clue_is_valid(clue: &OmrClue) -> bool {
    for c in 0..OMR_CLUE_COORDS {
        if (clue.b[c] as u64) >= OMR_T || !clue_coord_nondegenerate(&clue.a[c]) {
            return false;
        }
    }
    true
}

impl OmrClue {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(OMR_CLUE_BYTES);
        for c in 0..OMR_CLUE_COORDS {
            for j in 0..OMR_LWE_N {
                out.extend_from_slice(&self.a[c][j].to_le_bytes());
            }
            out.extend_from_slice(&self.b[c].to_le_bytes());
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
        if bytes.len() != OMR_CLUE_BYTES {
            return Err(CoreError::MalformedEnvelope);
        }
        let stride = (OMR_LWE_N + 1) * 2;
        let mut a = [[0u16; OMR_LWE_N]; OMR_CLUE_COORDS];
        let mut b = [0u16; OMR_CLUE_COORDS];
        for c in 0..OMR_CLUE_COORDS {
            let off = c * stride;
            for j in 0..OMR_LWE_N {
                let v = u16::from_le_bytes([bytes[off + j * 2], bytes[off + j * 2 + 1]]);
                if (v as u64) >= OMR_T {
                    return Err(CoreError::MalformedEnvelope);
                }
                a[c][j] = v;
            }
            let bv = u16::from_le_bytes([
                bytes[off + OMR_LWE_N * 2],
                bytes[off + OMR_LWE_N * 2 + 1],
            ]);
            if (bv as u64) >= OMR_T {
                return Err(CoreError::MalformedEnvelope);
            }
            b[c] = bv;
        }
        let clue = Self { a, b };
        if !omr_clue_is_valid(&clue) {
            return Err(CoreError::MalformedEnvelope);
        }
        Ok(clue)
    }
}

/// 256-byte content-addressed Ghost Pool pointer (`EKOMRCAS`) stored inside
/// `monarch_ghost_pool_messages.payload` pointing to a blind CTX-AES-256-GCM
/// encrypted inbound email blob in `monarch_ghost_cas_blobs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OmrCasPointer {
    pub flags: u8,
    pub cas_id: [u8; 32],
    pub cas_key: [u8; 32],
    pub cas_nonce: [u8; 12],
    pub cas_ctx_tag: [u8; 32],
    pub blob_size: u32,
    pub epoch: u64,
}

impl OmrCasPointer {
    pub fn to_payload_256(&self) -> [u8; OMR_PAYLOAD_LEN] {
        let mut out = [0u8; OMR_PAYLOAD_LEN];
        out[0..8].copy_from_slice(OMR_CAS_POINTER_MAGIC);
        out[8] = OMR_CAS_POINTER_VERSION;
        out[9] = self.flags;
        out[10..42].copy_from_slice(&self.cas_id);
        out[42..74].copy_from_slice(&self.cas_key);
        out[74..86].copy_from_slice(&self.cas_nonce);
        out[86..118].copy_from_slice(&self.cas_ctx_tag);
        out[118..122].copy_from_slice(&self.blob_size.to_be_bytes());
        out[122..130].copy_from_slice(&self.epoch.to_be_bytes());
        out
    }

    pub fn from_payload_256(bytes: &[u8; OMR_PAYLOAD_LEN]) -> Result<Self, CoreError> {
        if &bytes[0..8] != OMR_CAS_POINTER_MAGIC || bytes[8] != OMR_CAS_POINTER_VERSION {
            return Err(CoreError::MalformedEnvelope);
        }
        let mut cas_id = [0u8; 32];
        let mut cas_key = [0u8; 32];
        let mut cas_nonce = [0u8; 12];
        let mut cas_ctx_tag = [0u8; 32];
        cas_id.copy_from_slice(&bytes[10..42]);
        cas_key.copy_from_slice(&bytes[42..74]);
        cas_nonce.copy_from_slice(&bytes[74..86]);
        cas_ctx_tag.copy_from_slice(&bytes[86..118]);
        let blob_size = u32::from_be_bytes([bytes[118], bytes[119], bytes[120], bytes[121]]);
        let epoch = u64::from_be_bytes([
            bytes[122], bytes[123], bytes[124], bytes[125], bytes[126], bytes[127], bytes[128],
            bytes[129],
        ]);
        Ok(Self {
            flags: bytes[9],
            cas_id,
            cas_key,
            cas_nonce,
            cas_ctx_tag,
            blob_size,
            epoch,
        })
    }
}

pub fn omr_cas_aad(epoch: u64, flags: u8) -> [u8; 30] {
    let mut aad = [0u8; 30];
    aad[0..21].copy_from_slice(b"elektrine:omr:cas:v1|");
    aad[21..29].copy_from_slice(&epoch.to_be_bytes());
    aad[29] = flags;
    aad
}

pub fn omr_cas_id(cas_ciphertext: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"elektrine:omr:cas:v1|");
    h.update(cas_ciphertext);
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

/// Version 2 256-byte Ghost Pool pointer (`EKOMRCAS` v2) where `cas_key` is
/// AES-256-GCM wrapped under an ephemeral X25519 KEM shared secret to the
/// recipient's mailbox X25519 public key so false-positive third parties
/// cannot unwrap `cas_key` or read outer CAS JSON metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OmrCasPointerV2 {
    pub flags: u8,
    pub cas_id: [u8; 32],
    pub wrapped_cas_key_ct: [u8; 32],
    pub cas_nonce: [u8; 12],
    pub cas_ctx_tag: [u8; 32],
    pub blob_size: u32,
    pub epoch: u64,
    pub eph_x25519_pk: [u8; 32],
    pub wrapped_cas_key_tag: [u8; 16],
}

impl OmrCasPointerV2 {
    pub fn to_payload_256(&self) -> [u8; OMR_PAYLOAD_LEN] {
        let mut out = [0u8; OMR_PAYLOAD_LEN];
        out[0..8].copy_from_slice(OMR_CAS_POINTER_MAGIC);
        out[8] = OMR_CAS_POINTER_VERSION_V2;
        out[9] = self.flags;
        out[10..42].copy_from_slice(&self.cas_id);
        out[42..74].copy_from_slice(&self.wrapped_cas_key_ct);
        out[74..86].copy_from_slice(&self.cas_nonce);
        out[86..118].copy_from_slice(&self.cas_ctx_tag);
        out[118..122].copy_from_slice(&self.blob_size.to_be_bytes());
        out[122..130].copy_from_slice(&self.epoch.to_be_bytes());
        out[130..162].copy_from_slice(&self.eph_x25519_pk);
        out[162..178].copy_from_slice(&self.wrapped_cas_key_tag);
        out
    }

    pub fn from_payload_256(bytes: &[u8; OMR_PAYLOAD_LEN]) -> Result<Self, CoreError> {
        if &bytes[0..8] != OMR_CAS_POINTER_MAGIC || bytes[8] != OMR_CAS_POINTER_VERSION_V2 {
            return Err(CoreError::MalformedEnvelope);
        }
        let mut cas_id = [0u8; 32];
        let mut wrapped_cas_key_ct = [0u8; 32];
        let mut cas_nonce = [0u8; 12];
        let mut cas_ctx_tag = [0u8; 32];
        let mut eph_x25519_pk = [0u8; 32];
        let mut wrapped_cas_key_tag = [0u8; 16];
        cas_id.copy_from_slice(&bytes[10..42]);
        wrapped_cas_key_ct.copy_from_slice(&bytes[42..74]);
        cas_nonce.copy_from_slice(&bytes[74..86]);
        cas_ctx_tag.copy_from_slice(&bytes[86..118]);
        let blob_size = u32::from_be_bytes([bytes[118], bytes[119], bytes[120], bytes[121]]);
        let epoch = u64::from_be_bytes([
            bytes[122], bytes[123], bytes[124], bytes[125], bytes[126], bytes[127], bytes[128],
            bytes[129],
        ]);
        eph_x25519_pk.copy_from_slice(&bytes[130..162]);
        wrapped_cas_key_tag.copy_from_slice(&bytes[162..178]);
        Ok(Self {
            flags: bytes[9],
            cas_id,
            wrapped_cas_key_ct,
            cas_nonce,
            cas_ctx_tag,
            blob_size,
            epoch,
            eph_x25519_pk,
            wrapped_cas_key_tag,
        })
    }
}

fn omr_cas_wrap_info(cas_id: &[u8; 32], epoch: u64, flags: u8) -> [u8; 67] {
    let mut info = [0u8; 67];
    info[0..26].copy_from_slice(b"elektrine:omr:cas-wrap:v2|");
    info[26..58].copy_from_slice(cas_id);
    info[58..66].copy_from_slice(&epoch.to_be_bytes());
    info[66] = flags;
    info
}

fn derive_cas_wrap_key_and_nonce(
    shared: &[u8; 32],
    eph_pk: &[u8; 32],
    recipient_pk: &[u8; 32],
    cas_id: &[u8; 32],
    epoch: u64,
    flags: u8,
) -> ([u8; 32], [u8; 12], [u8; 67]) {
    let mut salt = [0u8; 64];
    salt[0..32].copy_from_slice(eph_pk);
    salt[32..64].copy_from_slice(recipient_pk);
    let info = omr_cas_wrap_info(cas_id, epoch, flags);
    let mut prk = hmac_sha256_slices(&salt, &[shared]);
    let wrap_key = hmac_sha256_slices(&prk, &[&info, &[1u8]]);
    crate::zeroize_with_fence(&mut prk);

    let mut nh = Sha256::new();
    nh.update(b"elektrine:omr:cas-wrap-nonce:v2|");
    nh.update(eph_pk);
    nh.update(cas_id);
    let nd = nh.finalize();
    let mut wrap_nonce = [0u8; 12];
    wrap_nonce.copy_from_slice(&nd[..12]);
    (wrap_key, wrap_nonce, info)
}

/// Outer-seals an inbound E2EE email envelope into a blind CTX-AES-256-GCM CAS
/// blob with an X25519-wrapped `cas_key` (`EKOMRCAS` v2 pointer).
pub fn seal_ghost_inbound_cas_envelope_v2(
    inner_envelope_bytes: &[u8],
    epoch: u64,
    split_mx_2pc: bool,
    recipient_x25519_pk: &[u8; 32],
) -> Result<([u8; OMR_PAYLOAD_LEN], Vec<u8>), CoreError> {
    let mut cas_key = [0u8; 32];
    let mut cas_nonce = [0u8; 12];
    let mut eph_sk_bytes = [0u8; 32];
    fill_random(&mut cas_key)?;
    fill_random(&mut cas_nonce)?;
    fill_random(&mut eph_sk_bytes)?;

    let eph_sk = X25519Secret::from(eph_sk_bytes);
    crate::zeroize_with_fence(&mut eph_sk_bytes);
    let eph_pk = X25519PublicKey::from(&eph_sk).to_bytes();
    let shared_obj = eph_sk.diffie_hellman(&X25519PublicKey::from(*recipient_x25519_pk));
    let mut shared = shared_obj.to_bytes();
    if bool::from(subtle::ConstantTimeEq::ct_eq(&shared[..], &[0u8; 32][..])) {
        crate::zeroize_with_fence(&mut cas_key);
        return Err(CoreError::InvalidPublicKeyBundle);
    }

    let flags = OMR_CAS_FLAG_CTX_TAG
        | OMR_CAS_FLAG_X25519_WRAPPED_KEY
        | if split_mx_2pc { OMR_CAS_FLAG_SPLIT_MX_2PC } else { 0 };
    let aad = omr_cas_aad(epoch, flags);
    let (ciphertext_and_tag, ctx_tag) = crate::ctx_aead::ctx_aes256gcm_encrypt(
        &cas_key,
        &cas_nonce,
        inner_envelope_bytes,
        &aad,
    )?;
    let cas_id = omr_cas_id(&ciphertext_and_tag);
    let blob_size = u32::try_from(ciphertext_and_tag.len())
        .map_err(|_| CoreError::MalformedEnvelope)?;

    let (mut wrap_key, wrap_nonce, wrap_aad) = derive_cas_wrap_key_and_nonce(
        &shared,
        &eph_pk,
        recipient_x25519_pk,
        &cas_id,
        epoch,
        flags,
    );
    crate::zeroize_with_fence(&mut shared);

    let cipher = Aes256Gcm::new_from_slice(&wrap_key).map_err(|_| CoreError::AeadSealFailed)?;
    let wrapped_ct_and_tag = cipher
        .encrypt(
            (&wrap_nonce).into(),
            AesPayload {
                msg: &cas_key,
                aad: &wrap_aad,
            },
        )
        .map_err(|_| CoreError::AeadSealFailed)?;
    crate::zeroize_with_fence(&mut wrap_key);
    crate::zeroize_with_fence(&mut cas_key);

    if wrapped_ct_and_tag.len() != 48 {
        return Err(CoreError::AeadSealFailed);
    }
    let mut wrapped_cas_key_ct = [0u8; 32];
    let mut wrapped_cas_key_tag = [0u8; 16];
    wrapped_cas_key_ct.copy_from_slice(&wrapped_ct_and_tag[0..32]);
    wrapped_cas_key_tag.copy_from_slice(&wrapped_ct_and_tag[32..48]);

    let ptr = OmrCasPointerV2 {
        flags,
        cas_id,
        wrapped_cas_key_ct,
        cas_nonce,
        cas_ctx_tag: ctx_tag,
        blob_size,
        epoch,
        eph_x25519_pk: eph_pk,
        wrapped_cas_key_tag,
    };
    Ok((ptr.to_payload_256(), ciphertext_and_tag))
}

/// Opens a v2 X25519-wrapped `EKOMRCAS` pointer (or v1 pointer when version == 1)
/// and verifies `cas_id` + CTX-AES-256-GCM commitment.
pub fn open_ghost_inbound_cas_envelope_v2(
    pointer_256: &[u8; OMR_PAYLOAD_LEN],
    cas_ciphertext: &[u8],
    recipient_x25519_sk: Option<&[u8; 32]>,
) -> Result<Vec<u8>, CoreError> {
    if &pointer_256[0..8] != OMR_CAS_POINTER_MAGIC {
        return Err(CoreError::MalformedEnvelope);
    }
    if pointer_256[8] == OMR_CAS_POINTER_VERSION {
        return open_ghost_inbound_cas_envelope(pointer_256, cas_ciphertext);
    }
    let ptr = OmrCasPointerV2::from_payload_256(pointer_256)?;
    let actual_id = omr_cas_id(cas_ciphertext);
    if !bool::from(subtle::ConstantTimeEq::ct_eq(&actual_id[..], &ptr.cas_id[..])) {
        return Err(CoreError::AeadOpenFailed);
    }
    let sk_bytes = recipient_x25519_sk.ok_or(CoreError::AeadOpenFailed)?;
    let recip_sk = X25519Secret::from(*sk_bytes);
    let recip_pk = X25519PublicKey::from(&recip_sk).to_bytes();
    let shared_obj = recip_sk.diffie_hellman(&X25519PublicKey::from(ptr.eph_x25519_pk));
    let mut shared = shared_obj.to_bytes();
    if bool::from(subtle::ConstantTimeEq::ct_eq(&shared[..], &[0u8; 32][..])) {
        return Err(CoreError::AeadOpenFailed);
    }

    let (mut wrap_key, wrap_nonce, wrap_aad) = derive_cas_wrap_key_and_nonce(
        &shared,
        &ptr.eph_x25519_pk,
        &recip_pk,
        &ptr.cas_id,
        ptr.epoch,
        ptr.flags,
    );
    crate::zeroize_with_fence(&mut shared);

    let mut wrapped_full = [0u8; 48];
    wrapped_full[0..32].copy_from_slice(&ptr.wrapped_cas_key_ct);
    wrapped_full[32..48].copy_from_slice(&ptr.wrapped_cas_key_tag);

    let cipher = Aes256Gcm::new_from_slice(&wrap_key).map_err(|_| CoreError::AeadOpenFailed)?;
    let unwrapped = cipher
        .decrypt(
            (&wrap_nonce).into(),
            AesPayload {
                msg: &wrapped_full,
                aad: &wrap_aad,
            },
        )
        .map_err(|_| CoreError::AeadOpenFailed)?;
    crate::zeroize_with_fence(&mut wrap_key);

    if unwrapped.len() != 32 {
        return Err(CoreError::AeadOpenFailed);
    }
    let mut cas_key = [0u8; 32];
    cas_key.copy_from_slice(&unwrapped);

    let aad = omr_cas_aad(ptr.epoch, ptr.flags);
    let res = crate::ctx_aead::ctx_aes256gcm_decrypt(
        &cas_key,
        &ptr.cas_nonce,
        cas_ciphertext,
        &aad,
        &ptr.cas_ctx_tag,
    );
    crate::zeroize_with_fence(&mut cas_key);
    res
}

/// Derives the authoritative 32-char lowercase hex `key_handle` deterministically
/// from the serialized BFV `detection_key` bytes so callers cannot overwrite
/// another user's handle (`SHA256("elektrine:omr:handle:v1|" || det_key)[0..16]`).
pub fn derive_omr_key_handle(det_key_bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"elektrine:omr:handle:v1|");
    h.update(det_key_bytes);
    let d = h.finalize();
    d[..16].iter().map(|b| format!("{b:02x}")).collect()
}

/// Generates an independently randomized PVW `OmrCluePublicKey` for an existing
/// `lwe_s` secret (fresh uniform matrix `A'`), breaking SQL joins between
/// `monarch_omr_keys.clue_public_key` and `mailboxes.omr_clue_public_key`.
pub fn omr_generate_clue_public_key(
    lwe_s: &[u16; OMR_LWE_N],
) -> Result<OmrCluePublicKey, CoreError> {
    let mut a_rows = Vec::with_capacity(OMR_LWE_M);
    let mut b_col = Vec::with_capacity(OMR_LWE_M);
    let mut row_rand = [0u8; OMR_LWE_N * 2 + 1];
    for _ in 0..OMR_LWE_M {
        fill_random(&mut row_rand)?;
        let mut row = [0u16; OMR_LWE_N];
        let mut dot = 0u64;
        for j in 0..OMR_LWE_N {
            let v = u16::from_le_bytes([row_rand[2 * j], row_rand[2 * j + 1]]) % (OMR_T as u16);
            row[j] = v;
            dot = (dot + (v as u64) * (lwe_s[j] as u64)) % OMR_T;
        }
        let e_b0 = (row_rand[OMR_LWE_N * 2] & 1) as i64;
        let e_b1 = ((row_rand[OMR_LWE_N * 2] >> 1) & 1) as i64;
        let e = e_b0 - e_b1;
        let b_val = ((dot as i64 + e).rem_euclid(OMR_T as i64)) as u16;
        a_rows.push(row);
        b_col.push(b_val);
    }
    Ok(OmrCluePublicKey { a_rows, b_col })
}

/// Outer-seals an inbound edge-sealed email envelope JSON into a blind
/// CTX-AES-256-GCM CAS blob and returns `(pointer_256, cas_ciphertext)`.
pub fn seal_ghost_inbound_cas_envelope(
    inner_envelope_bytes: &[u8],
    epoch: u64,
    split_mx_2pc: bool,
) -> Result<([u8; OMR_PAYLOAD_LEN], Vec<u8>), CoreError> {
    let mut cas_key = [0u8; 32];
    let mut cas_nonce = [0u8; 12];
    fill_random(&mut cas_key)?;
    fill_random(&mut cas_nonce)?;
    let flags = OMR_CAS_FLAG_CTX_TAG | if split_mx_2pc { OMR_CAS_FLAG_SPLIT_MX_2PC } else { 0 };
    let aad = omr_cas_aad(epoch, flags);
    let (ciphertext_and_tag, ctx_tag) = crate::ctx_aead::ctx_aes256gcm_encrypt(
        &cas_key,
        &cas_nonce,
        inner_envelope_bytes,
        &aad,
    )?;
    let cas_id = omr_cas_id(&ciphertext_and_tag);
    let blob_size = u32::try_from(ciphertext_and_tag.len())
        .map_err(|_| CoreError::MalformedEnvelope)?;
    let ptr = OmrCasPointer {
        flags,
        cas_id,
        cas_key,
        cas_nonce,
        cas_ctx_tag: ctx_tag,
        blob_size,
        epoch,
    };
    let payload_256 = ptr.to_payload_256();
    crate::zeroize_with_fence(&mut cas_key);
    Ok((payload_256, ciphertext_and_tag))
}

/// Verifies `cas_id` and CTX-AES-256-GCM commitment and decrypts a blind CAS
/// blob recovered via a 256-byte `EKOMRCAS` OMR Ghost Pool pointer.
pub fn open_ghost_inbound_cas_envelope(
    pointer_256: &[u8; OMR_PAYLOAD_LEN],
    cas_ciphertext: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let mut ptr = OmrCasPointer::from_payload_256(pointer_256)?;
    let actual_id = omr_cas_id(cas_ciphertext);
    if !bool::from(subtle::ConstantTimeEq::ct_eq(&actual_id[..], &ptr.cas_id[..])) {
        crate::zeroize_with_fence(&mut ptr.cas_key);
        return Err(CoreError::AeadOpenFailed);
    }
    let aad = omr_cas_aad(ptr.epoch, ptr.flags);
    let res = crate::ctx_aead::ctx_aes256gcm_decrypt(
        &ptr.cas_key,
        &ptr.cas_nonce,
        cas_ciphertext,
        &aad,
        &ptr.cas_ctx_tag,
    );
    crate::zeroize_with_fence(&mut ptr.cas_key);
    res
}

/// Deterministic SHA-256 counter DRBG for cross-device (Browser + elektrined)
/// OMR key derivation from a 32-byte vault seed.
struct Sha256CtrDrbg {
    seed: [u8; 32],
    counter: u32,
    buf: [u8; 32],
    pos: usize,
}

impl Sha256CtrDrbg {
    fn new(seed: [u8; 32]) -> Self {
        Self {
            seed,
            counter: 0,
            buf: [0u8; 32],
            pos: 32,
        }
    }

    fn fill(&mut self, out: &mut [u8]) -> Result<(), CoreError> {
        let mut idx = 0usize;
        while idx < out.len() {
            if self.pos >= 32 {
                let mut h = Sha256::new();
                h.update(b"elektrine:omr:drbg:v1|");
                h.update(self.seed);
                h.update(self.counter.to_be_bytes());
                self.buf.copy_from_slice(&h.finalize());
                self.counter = self.counter.wrapping_add(1);
                self.pos = 0;
            }
            let take = (out.len() - idx).min(32 - self.pos);
            out[idx..idx + take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            idx += take;
        }
        Ok(())
    }
}

/// Derives deterministic `(omr_seed_32, key_handle_hex_32)` from a 32-byte
/// vault email feature key so Browser Webmail and `elektrined` share the exact
/// same OMR Ghost Pool identity without persisting OMR secret keys on disk.
pub fn derive_omr_seed_and_handle(email_key: &[u8; 32]) -> ([u8; 32], String) {
    let mut hs = Sha256::new();
    hs.update(b"elektrine:omr:seed:v1|");
    hs.update(email_key);
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&hs.finalize());

    let mut hh = Sha256::new();
    hh.update(b"elektrine:omr:handle:v1|");
    hh.update(email_key);
    let hd = hh.finalize();
    let handle: String = hd[..16].iter().map(|b| format!("{b:02x}")).collect();
    (seed, handle)
}

fn rns_random_uniform_with<F>(rng: &mut F) -> Result<RnsPoly, CoreError>
where
    F: FnMut(&mut [u8]) -> Result<(), CoreError>,
{
    let mut p = RnsPoly::zero();
    for l in 0..OMR_Q_LIMBS {
        let ql = OMR_PRIMES[l].0;
        for i in 0..OMR_N {
            let mut buf = [0u8; 8];
            rng(&mut buf)?;
            p.limbs[l][i] = u64::from_le_bytes(buf) % ql;
        }
    }
    Ok(p)
}

fn sample_sparse_ternary_secret_with<F>(weight: usize, rng: &mut F) -> Result<[i64; OMR_N], CoreError>
where
    F: FnMut(&mut [u8]) -> Result<(), CoreError>,
{
    let mut s = [0i64; OMR_N];
    let mut placed = 0usize;
    let mut buf = [0u8; 2];
    while placed < weight {
        rng(&mut buf)?;
        let idx = (buf[0] as usize) % OMR_N;
        if s[idx] == 0 {
            s[idx] = if buf[1] & 1 == 0 { 1 } else { -1 };
            placed += 1;
        }
    }
    Ok(s)
}

fn sample_small_error_with<F>(rng: &mut F) -> Result<[i64; OMR_N], CoreError>
where
    F: FnMut(&mut [u8]) -> Result<(), CoreError>,
{
    let mut e = [0i64; OMR_N];
    let mut buf = [0u8; OMR_N];
    rng(&mut buf)?;
    for i in 0..OMR_N {
        let b0 = (buf[i] & 1) as i64;
        let b1 = ((buf[i] >> 1) & 1) as i64;
        e[i] = b0 - b1;
    }
    Ok(e)
}

fn bfv_encrypt_scalar_with<F>(
    pre: &CrtPrecomp,
    s_poly: &RnsPoly,
    m_mod_t: u16,
    rng: &mut F,
) -> Result<BfvCiphertext, CoreError>
where
    F: FnMut(&mut [u8]) -> Result<(), CoreError>,
{
    let a = rns_random_uniform_with(rng)?;
    let e = RnsPoly::from_signed_small(&sample_small_error_with(rng)?);
    let a_s = a.mul_mod_q(s_poly);
    let mut c0 = e.sub(&a_s);
    let m = (m_mod_t as u64) % OMR_T;
    for l in 0..OMR_Q_LIMBS {
        let ql = OMR_PRIMES[l].0;
        let delta_m = mul_mod(pre.delta_limbs[l], m, ql);
        c0.limbs[l][0] = add_mod(c0.limbs[l][0], delta_m, ql);
    }
    Ok(BfvCiphertext { c0, c1: a })
}

#[cfg(test)]
fn bfv_encrypt_scalar(
    pre: &CrtPrecomp,
    s_poly: &RnsPoly,
    m_mod_t: u16,
) -> Result<BfvCiphertext, CoreError> {
    bfv_encrypt_scalar_with(pre, s_poly, m_mod_t, &mut fill_random)
}

fn omr_keygen_with_rng<F>(
    mut rng: F,
) -> Result<(OmrSecretKey, OmrCluePublicKey, OmrDetectionKey), CoreError>
where
    F: FnMut(&mut [u8]) -> Result<(), CoreError>,
{
    let pre = CrtPrecomp::new();
    let bfv_s = sample_sparse_ternary_secret_with(64, &mut rng)?;
    let s_poly = RnsPoly::from_signed_small(&bfv_s);
    let s2_poly = s_poly.mul_mod_q(&s_poly);

    let mut lwe_s = [0u16; OMR_LWE_N];
    let mut s_rand = [0u8; OMR_LWE_N];
    rng(&mut s_rand)?;
    for i in 0..OMR_LWE_N {
        lwe_s[i] = match s_rand[i] & 3 {
            0 => 1,
            1 => (OMR_T - 1) as u16,
            _ => 0,
        };
    }

    let mut a_rows = Vec::with_capacity(OMR_LWE_M);
    let mut b_col = Vec::with_capacity(OMR_LWE_M);
    let mut row_rand = [0u8; OMR_LWE_N * 2 + 1];
    for _ in 0..OMR_LWE_M {
        rng(&mut row_rand)?;
        let mut row = [0u16; OMR_LWE_N];
        let mut dot = 0u64;
        for j in 0..OMR_LWE_N {
            let v = u16::from_le_bytes([row_rand[2 * j], row_rand[2 * j + 1]]) % (OMR_T as u16);
            row[j] = v;
            dot = (dot + (v as u64) * (lwe_s[j] as u64)) % OMR_T;
        }
        let e_b0 = (row_rand[OMR_LWE_N * 2] & 1) as i64;
        let e_b1 = ((row_rand[OMR_LWE_N * 2] >> 1) & 1) as i64;
        let e = e_b0 - e_b1;
        let b_val = ((dot as i64 + e).rem_euclid(OMR_T as i64)) as u16;
        a_rows.push(row);
        b_col.push(b_val);
    }

    let mut enc_lwe_s = Vec::with_capacity(OMR_LWE_N);
    for &sj in &lwe_s {
        enc_lwe_s.push(bfv_encrypt_scalar_with(&pre, &s_poly, sj, &mut rng)?);
    }

    let mut rlk = Vec::with_capacity(OMR_RLK_DIGITS);
    for d in 0..OMR_RLK_DIGITS {
        let a = rns_random_uniform_with(&mut rng)?;
        let e = RnsPoly::from_signed_small(&sample_small_error_with(&mut rng)?);
        let mut c0 = e.sub(&a.mul_mod_q(&s_poly));
        for l in 0..OMR_Q_LIMBS {
            let ql = OMR_PRIMES[l].0;
            let bd = pre.rlk_base_pows[d][l];
            for i in 0..OMR_N {
                let term = mul_mod(s2_poly.limbs[l][i], bd, ql);
                c0.limbs[l][i] = add_mod(c0.limbs[l][i], term, ql);
            }
        }
        rlk.push(BfvCiphertext { c0, c1: a });
    }

    Ok((
        OmrSecretKey { bfv_s, lwe_s },
        OmrCluePublicKey { a_rows, b_col },
        OmrDetectionKey { enc_lwe_s, rlk },
    ))
}

/// Deterministically derives `(OmrSecretKey, OmrCluePublicKey, OmrDetectionKey)`
/// from a 32-byte seed (matching `omrKeygenFromSeed` in `omr_client.js` byte-for-byte).
pub fn omr_keygen_from_seed(
    seed: &[u8; 32],
) -> Result<(OmrSecretKey, OmrCluePublicKey, OmrDetectionKey), CoreError> {
    let mut drbg = Sha256CtrDrbg::new(*seed);
    omr_keygen_with_rng(|buf| drbg.fill(buf))
}

/// Generates `(OmrSecretKey, OmrCluePublicKey, OmrDetectionKey)`.
pub fn omr_keygen() -> Result<(OmrSecretKey, OmrCluePublicKey, OmrDetectionKey), CoreError> {
    omr_keygen_with_rng(fill_random)
}

/// Sender creates an IND-CPA PVW LWE clue of `0` under recipient's `clue_pk`.
pub fn omr_generate_clue(clue_pk: &OmrCluePublicKey) -> Result<OmrClue, CoreError> {
    if clue_pk.a_rows.len() != OMR_LWE_M || clue_pk.b_col.len() != OMR_LWE_M {
        return Err(CoreError::InvalidPublicKeyBundle);
    }
    let mut a_out = [[0u16; OMR_LWE_N]; OMR_CLUE_COORDS];
    let mut b_out = [0u16; OMR_CLUE_COORDS];
    let mut rand_buf = [0u8; 2];

    for coord in 0..OMR_CLUE_COORDS {
        for _attempt in 0..16 {
            let mut chosen = [false; OMR_LWE_M];
            let mut count = 0usize;
            let mut acc_a = [0u64; OMR_LWE_N];
            let mut acc_b = 0u64;
            while count < OMR_LWE_W {
                fill_random(&mut rand_buf)?;
                let idx = (rand_buf[0] as usize) % OMR_LWE_M;
                if !chosen[idx] {
                    chosen[idx] = true;
                    count += 1;
                    for j in 0..OMR_LWE_N {
                        acc_a[j] = (acc_a[j] + clue_pk.a_rows[idx][j] as u64) % OMR_T;
                    }
                    acc_b = (acc_b + clue_pk.b_col[idx] as u64) % OMR_T;
                }
            }
            fill_random(&mut rand_buf)?;
            let e = ((rand_buf[0] & 1) as i64) - (((rand_buf[0] >> 1) & 1) as i64);
            let mut candidate = [0u16; OMR_LWE_N];
            for j in 0..OMR_LWE_N {
                candidate[j] = acc_a[j] as u16;
            }
            if clue_coord_nondegenerate(&candidate) {
                a_out[coord] = candidate;
                b_out[coord] = ((acc_b as i64 + e).rem_euclid(OMR_T as i64)) as u16;
                break;
            }
        }
        if !clue_coord_nondegenerate(&a_out[coord]) {
            return Err(CoreError::InvalidPublicKeyBundle);
        }
    }

    Ok(OmrClue { a: a_out, b: b_out })
}

fn bucket_weight(scan_seed: &[u8; 32], bucket: usize, msg_idx: usize) -> u16 {
    let mut h = Sha256::new();
    h.update(b"elektrine:omr:weight:v1|");
    h.update(scan_seed);
    h.update((bucket as u32).to_be_bytes());
    h.update((msg_idx as u32).to_be_bytes());
    let d = h.finalize();
    let v = u16::from_be_bytes([d[0], d[1]]) % ((OMR_T - 1) as u16);
    v + 1 // non-zero in 1..256
}

/// Server scans an entire shared Ghost Pool homomorphically without knowing
/// which messages belong to the recipient, returning `pertinence_ct` + `num_buckets`
/// compressed BFV payload ciphertexts.
pub fn omr_server_scan(
    det_key: &OmrDetectionKey,
    pool: &[(OmrClue, [u8; OMR_PAYLOAD_LEN])],
    num_buckets: usize,
) -> Result<OmrScanDigest, CoreError> {
    if det_key.enc_lwe_s.len() != OMR_LWE_N
        || det_key.rlk.len() != OMR_RLK_DIGITS
        || pool.len() > OMR_N
        || num_buckets == 0
    {
        return Err(CoreError::MalformedEnvelope);
    }

    let pre = CrtPrecomp::new();
    let mut scan_seed = [0u8; 32];
    fill_random(&mut scan_seed)?;

    let mut pertinence_ct = BfvCiphertext::zero();
    let mut bucket_cts = vec![BfvCiphertext::zero(); num_buckets];

    for (idx, (clue, payload)) in pool.iter().enumerate() {
        if !omr_clue_is_valid(clue) {
            return Err(CoreError::MalformedEnvelope);
        }
        // Compute homomorphic pertinence p_i = prod_{c=0..4} Q((b_c - <a_c, Enc(s)>)^2)
        // using a balanced depth-2 multiplication tree (total multiplicative depth 10).
        let mut inds = Vec::with_capacity(OMR_CLUE_COORDS);
        for c in 0..OMR_CLUE_COORDS {
            let mut dot_ct = BfvCiphertext::zero();
            for j in 0..OMR_LWE_N {
                let aij = clue.a[c][j];
                if aij != 0 {
                    dot_ct = dot_ct.add(&det_key.enc_lwe_s[j].scale_plain_scalar(aij));
                }
            }
            // enc_d = b_c - dot_ct (mod t)
            let neg_dot = BfvCiphertext::zero().sub(&dot_ct);
            let enc_d = bfv_add_plain_scalar(&pre, &neg_dot, clue.b[c]);
            inds.push(bfv_eval_range_indicator(&pre, &det_key.rlk, &enc_d));
        }
        while inds.len() > 1 {
            let mut next = Vec::with_capacity(inds.len().div_ceil(2));
            let mut iter = inds.into_iter();
            while let Some(left) = iter.next() {
                if let Some(right) = iter.next() {
                    next.push(bfv_mul(&pre, &det_key.rlk, &left, &right));
                } else {
                    next.push(left);
                }
            }
            inds = next;
        }
        let p_i = inds.pop().unwrap();

        // Pack p_i into coefficient `idx` of `pertinence_ct`
        pertinence_ct = pertinence_ct.add(&p_i.mul_monomial(idx));

        // Multiply p_i by payload polynomial (256 bytes in F_257) and accumulate into buckets
        let mut payload_poly = [0u16; OMR_N];
        for k in 0..OMR_PAYLOAD_LEN {
            payload_poly[k] = payload[k] as u16;
        }
        let gated_payload = p_i.mul_plain_poly(&payload_poly);
        for b in 0..num_buckets {
            let w = bucket_weight(&scan_seed, b, idx);
            bucket_cts[b] = bucket_cts[b].add(&gated_payload.scale_plain_scalar(w));
        }
    }

    Ok(OmrScanDigest {
        pool_size: pool.len(),
        num_buckets,
        scan_seed,
        pertinence_ct,
        bucket_cts,
    })
}

/// Client decrypts `OmrScanDigest` and solves the sparse linear system over `F_257`
/// via exact Gaussian elimination to recover `(pool_index, payload_256b)` pairs.
pub fn omr_client_decode(
    sk: &OmrSecretKey,
    digest: &OmrScanDigest,
) -> Result<Vec<(usize, [u8; OMR_PAYLOAD_LEN])>, CoreError> {
    let pre = CrtPrecomp::new();
    let pert_poly = bfv_decrypt_poly(&pre, sk, &digest.pertinence_ct);
    let mut indices = Vec::new();
    for i in 0..digest.pool_size.min(OMR_N) {
        if pert_poly[i] == 1 {
            indices.push(i);
        }
    }
    let k = indices.len();
    if k == 0 {
        return Ok(Vec::new());
    }
    if k > digest.num_buckets {
        return Err(CoreError::PayloadTooLarge {
            len: k,
            max: digest.num_buckets,
        });
    }

    let m = digest.num_buckets;
    let mut rhs = Vec::with_capacity(m);
    for ct in &digest.bucket_cts {
        rhs.push(bfv_decrypt_poly(&pre, sk, ct));
    }

    // Build augmented matrix [W (m x k) | Y (m x OMR_PAYLOAD_LEN)] over F_257
    let mut mat = vec![vec![0u16; k]; m];
    for r in 0..m {
        for (c, &msg_idx) in indices.iter().enumerate() {
            mat[r][c] = bucket_weight(&digest.scan_seed, r, msg_idx);
        }
    }

    // Gaussian elimination over F_257
    for (pivot_row, col) in (0..k).enumerate() {
        let mut found = None;
        for r in pivot_row..m {
            if mat[r][col] != 0 {
                found = Some(r);
                break;
            }
        }
        let pr = found.ok_or(CoreError::AeadOpenFailed)?;
        if pr != pivot_row {
            mat.swap(pr, pivot_row);
            rhs.swap(pr, pivot_row);
        }
        let inv = inv_mod(mat[pivot_row][col] as u64, OMR_T);
        for c in col..k {
            mat[pivot_row][c] = mul_mod(mat[pivot_row][c] as u64, inv, OMR_T) as u16;
        }
        for j in 0..OMR_PAYLOAD_LEN {
            rhs[pivot_row][j] = mul_mod(rhs[pivot_row][j] as u64, inv, OMR_T) as u16;
        }
        for r in 0..m {
            if r != pivot_row && mat[r][col] != 0 {
                let factor = mat[r][col] as u64;
                for c in col..k {
                    let sub = mul_mod(factor, mat[pivot_row][c] as u64, OMR_T);
                    mat[r][c] = sub_mod(mat[r][c] as u64, sub, OMR_T) as u16;
                }
                for j in 0..OMR_PAYLOAD_LEN {
                    let sub = mul_mod(factor, rhs[pivot_row][j] as u64, OMR_T);
                    rhs[r][j] = sub_mod(rhs[r][j] as u64, sub, OMR_T) as u16;
                }
            }
        }
    }

    let mut recovered = Vec::with_capacity(k);
    for (r, &msg_idx) in indices.iter().enumerate() {
        let mut payload = [0u8; OMR_PAYLOAD_LEN];
        for j in 0..OMR_PAYLOAD_LEN {
            if rhs[r][j] >= 256 {
                return Err(CoreError::AeadOpenFailed);
            }
            payload[j] = rhs[r][j] as u8;
        }
        recovered.push((msg_idx, payload));
    }
    Ok(recovered)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bfv_homomorphic_mul_and_range_indicator_exact() {
        let pre = CrtPrecomp::new();
        let (sk, _pk, det) = omr_keygen().unwrap();
        let s_poly = RnsPoly::from_signed_small(&sk.bfv_s);
        let c5 = bfv_encrypt_scalar(&pre, &s_poly, 5).unwrap();
        let c7 = bfv_encrypt_scalar(&pre, &s_poly, 7).unwrap();
        let c35 = bfv_mul(&pre, &det.rlk, &c5, &c7);
        assert_eq!(bfv_decrypt_poly(&pre, &sk, &c35)[0], 35);

        let ind_in = bfv_eval_range_indicator(&pre, &det.rlk, &bfv_encrypt_scalar(&pre, &s_poly, 4).unwrap());
        assert_eq!(bfv_decrypt_poly(&pre, &sk, &ind_in)[0], 1);
        let ind_out = bfv_eval_range_indicator(&pre, &det.rlk, &bfv_encrypt_scalar(&pre, &s_poly, 42).unwrap());
        assert_eq!(bfv_decrypt_poly(&pre, &sk, &ind_out)[0], 0);
    }

    #[test]
    fn single_server_rlwe_omr_recovers_only_pertinent_messages_from_shared_pool() {
        let (alice_sk, alice_pk, alice_det) = omr_keygen().unwrap();
        let (_bob_sk, bob_pk, _bob_det) = omr_keygen().unwrap();

        let mut msg_a1 = [0u8; OMR_PAYLOAD_LEN];
        msg_a1[..19].copy_from_slice(b"MONARCH-GHOST-MSG-1");
        msg_a1[255] = 0xAA;

        let mut msg_a2 = [0u8; OMR_PAYLOAD_LEN];
        msg_a2[..19].copy_from_slice(b"MONARCH-GHOST-MSG-2");
        msg_a2[255] = 0x55;

        let mut pool = Vec::new();
        for i in 0..3usize {
            let mut payload = [0u8; OMR_PAYLOAD_LEN];
            payload[0] = i as u8;
            let clue = if i == 0 {
                payload = msg_a1;
                omr_generate_clue(&alice_pk).unwrap()
            } else if i == 2 {
                payload = msg_a2;
                omr_generate_clue(&alice_pk).unwrap()
            } else {
                omr_generate_clue(&bob_pk).unwrap()
            };
            pool.push((clue, payload));
        }

        // Untrusted server scans all 3 pool entries with zero mailbox_id!
        let digest = omr_server_scan(&alice_det, &pool, 3).unwrap();
        assert_eq!(digest.pool_size, 3);
        assert_eq!(digest.num_buckets, 3);

        // Alice decrypts and solves the sparse F_257 linear system.
        let recovered = omr_client_decode(&alice_sk, &digest).unwrap();
        assert_eq!(recovered.len(), 2);
        assert!(recovered.iter().any(|(idx, p)| *idx == 0 && *p == msg_a1));
        assert!(recovered.iter().any(|(idx, p)| *idx == 2 && *p == msg_a2));
    }

    #[test]
    fn ghost_inbound_cas_envelope_roundtrips_and_rejects_tamper() {
        let inner = br#"{"mta_edge_sealed":true,"split_mx_2pc":true,"client_encrypted_payload":{"v":6}}"#;
        let (ptr_256, cas_ct) = seal_ghost_inbound_cas_envelope(inner, 499_500, true).unwrap();
        let parsed = OmrCasPointer::from_payload_256(&ptr_256).unwrap();
        assert_eq!(parsed.flags, OMR_CAS_FLAG_CTX_TAG | OMR_CAS_FLAG_SPLIT_MX_2PC);
        assert_eq!(parsed.epoch, 499_500);
        assert_eq!(parsed.blob_size as usize, cas_ct.len());

        let opened = open_ghost_inbound_cas_envelope(&ptr_256, &cas_ct).unwrap();
        assert_eq!(opened.as_slice(), inner);

        // Tamper CTX commitment tag -> must fail closed!
        let mut bad_ptr = ptr_256;
        bad_ptr[90] ^= 0x01;
        assert!(open_ghost_inbound_cas_envelope(&bad_ptr, &cas_ct).is_err());

        // Tamper CAS ciphertext -> must fail cas_id check!
        let mut bad_ct = cas_ct.clone();
        bad_ct[0] ^= 0xFF;
        assert!(open_ghost_inbound_cas_envelope(&ptr_256, &bad_ct).is_err());
    }

    #[test]
    fn ghost_inbound_cas_v2_wraps_cas_key_for_recipient_and_blocks_third_party() {
        let mut alice_sk_bytes = [0u8; 32];
        let mut mallory_sk_bytes = [0u8; 32];
        fill_random(&mut alice_sk_bytes).unwrap();
        fill_random(&mut mallory_sk_bytes).unwrap();
        let alice_pk = X25519PublicKey::from(&X25519Secret::from(alice_sk_bytes)).to_bytes();

        let inner = br#"{"client_encrypted_payload":{"v":4,"blob":"ciphertext"}}"#;
        let (ptr_v2, cas_ct) =
            seal_ghost_inbound_cas_envelope_v2(inner, 500_000, false, &alice_pk).unwrap();
        assert_eq!(ptr_v2[8], OMR_CAS_POINTER_VERSION_V2);
        assert_ne!(ptr_v2[9] & OMR_CAS_FLAG_X25519_WRAPPED_KEY, 0);

        // Recipient opens cleanly
        let opened =
            open_ghost_inbound_cas_envelope_v2(&ptr_v2, &cas_ct, Some(&alice_sk_bytes)).unwrap();
        assert_eq!(opened.as_slice(), inner);

        // Third party with wrong X25519 secret key cannot unwrap cas_key
        assert!(
            open_ghost_inbound_cas_envelope_v2(&ptr_v2, &cas_ct, Some(&mallory_sk_bytes)).is_err()
        );
        assert!(open_ghost_inbound_cas_envelope_v2(&ptr_v2, &cas_ct, None).is_err());
    }

    #[test]
    fn degenerate_all_zero_and_low_norm_clues_are_rejected() {
        let zero_bytes = vec![0u8; OMR_CLUE_BYTES];
        assert!(OmrClue::from_bytes(&zero_bytes).is_err());

        // Low-norm clue with a single 1 in each coordinate must also be rejected
        let mut low_norm = OmrClue {
            a: [[0u16; OMR_LWE_N]; OMR_CLUE_COORDS],
            b: [0u16; OMR_CLUE_COORDS],
        };
        for c in 0..OMR_CLUE_COORDS {
            low_norm.a[c][0] = 1;
        }
        assert!(!omr_clue_is_valid(&low_norm));
        assert!(OmrClue::from_bytes(&low_norm.to_bytes()).is_err());

        // Independently randomized clue public key is distinct yet valid for same lwe_s
        let (sk, pk1, _det) = omr_keygen().unwrap();
        let pk2 = omr_generate_clue_public_key(&sk.lwe_s).unwrap();
        assert_ne!(pk1.to_bytes(), pk2.to_bytes());
        let clue2 = omr_generate_clue(&pk2).unwrap();
        assert!(omr_clue_is_valid(&clue2));
    }
}
