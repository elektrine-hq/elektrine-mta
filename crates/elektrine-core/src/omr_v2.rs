//! 128-Bit Post-Quantum Lattice-Secure OMR v2 Engine (`elektrine-omr-rlwe-v2`)
//! for the Elektrine Monarch Ghost Pool (Homomorphic Encryption Standard +
//! Liu-Tromer PVW LWE parameters).
//!
//! Upgrades `omr.rs` (experimental v1 `N=256`, `n=64, q=257`) to >=128-bit
//! lattice security across both the BFV RLWE evaluation layer and the PVW LWE
//! sender clue layer:
//!
//! ## Parameters (>= 128-Bit Security)
//! - **BFV Ring**: `R_Q = Z_Q[X] / (X^8192 + 1)` (`N = 8192`)
//! - **Plaintext Modulus**: `t = 65537` (`2^16 + 1`; `2*N = 16384 | (t - 1)`,
//!   enabling full 8192-slot SIMD batching over `F_65537`)
//! - **Ciphertext Modulus**: `Q = q0 * q1 * q2 * q3` (4 verified 50-bit NTT primes
//!   with `q_i = k_i * 16384 + 1`, `log2(Q) = 200.0 <= 218` bits for 128-bit
//!   security at `N = 8192`, `sigma >= 3.2`)
//! - **Extended Multiplication Modulus**: `M = Q * p0 * p1 * p2 * p3 * p4`
//!   (9 verified 50-bit NTT primes, `log2(M) = 450.0 > log2(2 * N * Q^2) = 414.0`)
//! - **Error Distribution**: constant-time Centered Binomial `CBD_21`
//!   (variance `10.5`, `sigma = sqrt(10.5) ~= 3.240 >= 3.2`)
//! - **Secret Distribution**: dense balanced ternary `{-1, 0, +1}` (no sparse-secret weakness)
//! - **PVW LWE Clue Parameters**: `n = 512`, `m = 1024`, `q = 65537`,
//!   `e ~ CBD_21` (`sigma ~= 3.240 >= 3.2`), `r` uniform in `{0, 1}^1024`

#![allow(clippy::needless_range_loop)]

use alloc::vec;
use alloc::vec::Vec;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{CoreError, fill_random};

pub const OMR_V2_N: usize = 8192;
pub const OMR_V2_T: u64 = 65537;
pub const OMR_V2_Q_LIMBS: usize = 4;
pub const OMR_V2_TOTAL_LIMBS: usize = 9;
pub const OMR_V2_RLK_BASE_BITS: u32 = 20;
pub const OMR_V2_RLK_DIGITS: usize = 10;
pub const OMR_V2_MAX_LOG2_Q_128BIT: u32 = 218;

/// Centered Binomial Distribution parameter `eta = 21`:
/// variance `eta / 2 = 10.5`, standard deviation `sigma = sqrt(10.5) ~= 3.24037 >= 3.2`.
pub const OMR_V2_CBD_ETA: usize = 21;
/// Scaled `sigma * 1000` (`3240 >= 3200`) for `no_std` integer parameter checks.
pub const OMR_V2_SIGMA_MILLIS: u32 = 3240;

pub const OMR_V2_LWE_N: usize = 512;
pub const OMR_V2_LWE_M: usize = 1024;
pub const OMR_V2_LWE_Q: u64 = 65537;
pub const OMR_V2_CLUE_COORDS: usize = 4;
/// Pertinence acceptance bound `|d| <= 600` (`> 8.1 sigma` over `<r, e> + e_2`,
/// false-negative probability `< 2^-48`, 4-coord false-positive rate `~ 1.1e-7`).
pub const OMR_V2_RANGE_BOUND: u64 = 600;

/// 9 verified 50-bit NTT-friendly primes `q = k * 16384 + 1` (`2 * 8192 = 16384`)
/// with `(q, psi, psi_inv, n_inv)` where `psi^8192 == -1 (mod q)`,
/// `psi * psi_inv == 1 (mod q)`, and `8192 * n_inv == 1 (mod q)`.
/// First 4 form 200-bit `Q` (`log2(Q) = 200.0 <= 218`); remaining 5 form 250-bit `P`
/// (`Q * P ~= 2^450 > 2 * 8192 * Q^2 ~= 2^414`).
pub const OMR_V2_PRIMES: [(u64, u64, u64, u64); OMR_V2_TOTAL_LIMBS] = [
    (1125899906826241, 971709613313032, 352760740455219, 1125762467872771),
    (1125899906629633, 1096684567043902, 542993422463719, 1125762467676187),
    (1125899905744897, 340368873960073, 44821026610197, 1125762466791559),
    (1125899905351681, 684195787594020, 1012240892735403, 1125762466398391),
    (1125899905220609, 659201244527428, 565364883437503, 1125762466267335),
    (1125899904679937, 951222983339009, 231911610869927, 1125762465726729),
    (1125899903991809, 289445935094760, 444235339578564, 1125762465038685),
    (1125899903827969, 988397239582577, 173476517092166, 1125762464874865),
    (1125899903795201, 385061221388457, 716569429539388, 1125762464842101),
];

/// Verifies all >=128-bit lattice security parameter invariants and NTT root
/// algebraic identities at runtime.
pub fn verify_omr_v2_security_parameters() -> Result<(), CoreError> {
    if OMR_V2_N < 8192 || !OMR_V2_N.is_power_of_two() {
        return Err(CoreError::InvalidPublicKeyBundle);
    }
    if OMR_V2_LWE_N < 512 || OMR_V2_LWE_M < 1024 || OMR_V2_LWE_Q != 65537 {
        return Err(CoreError::InvalidPublicKeyBundle);
    }
    if OMR_V2_T != 65537 || !(OMR_V2_T - 1).is_multiple_of(2 * OMR_V2_N as u64) {
        return Err(CoreError::InvalidPublicKeyBundle);
    }
    // Variance of CBD_eta is eta / 2; require sigma >= 3.2 => eta / 2 >= 10.24 => eta >= 21.
    if OMR_V2_CBD_ETA < 21 || OMR_V2_SIGMA_MILLIS < 3200 {
        return Err(CoreError::InvalidPublicKeyBundle);
    }

    // Verify exact bit-length of Q <= 218 bits (Homomorphic Encryption Standard 128-bit bound at N=8192).
    let mut q_prod = U512::ONE;
    for l in 0..OMR_V2_Q_LIMBS {
        q_prod = q_prod.mul_u64(OMR_V2_PRIMES[l].0);
    }
    let q_bits = q_prod.bit_len();
    if q_bits > OMR_V2_MAX_LOG2_Q_128BIT {
        return Err(CoreError::InvalidPublicKeyBundle);
    }

    // Verify every prime is < 2^50, distinct, congruent to 1 mod 2*N, and its NTT roots satisfy exact identities.
    let two_n = (2 * OMR_V2_N) as u64;
    for (idx, &(q, psi, psi_inv, n_inv)) in OMR_V2_PRIMES.iter().enumerate() {
        if q >= (1u64 << 50) || q % two_n != 1 {
            return Err(CoreError::InvalidPublicKeyBundle);
        }
        for prev in &OMR_V2_PRIMES[..idx] {
            if prev.0 == q {
                return Err(CoreError::InvalidPublicKeyBundle);
            }
        }
        if mul_mod(psi, psi_inv, q) != 1 {
            return Err(CoreError::InvalidPublicKeyBundle);
        }
        if mul_mod(OMR_V2_N as u64, n_inv, q) != 1 {
            return Err(CoreError::InvalidPublicKeyBundle);
        }
        if pow_mod(psi, OMR_V2_N as u64, q) != q - 1 {
            return Err(CoreError::InvalidPublicKeyBundle);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Exact 512-Bit Unsigned Arithmetic (for 4-Prime Q and 9-Prime M = Q * P CRT)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
struct U512([u64; 8]);

impl U512 {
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

    fn bit_len(&self) -> u32 {
        for i in (0..8).rev() {
            if self.0[i] != 0 {
                return (i as u32) * 64 + (64 - self.0[i].leading_zeros());
            }
        }
        0
    }

    fn add(&self, other: &Self) -> Self {
        let mut out = [0u64; 8];
        let mut carry = 0u128;
        for i in 0..8 {
            let sum = self.0[i] as u128 + other.0[i] as u128 + carry;
            out[i] = sum as u64;
            carry = sum >> 64;
        }
        Self(out)
    }

    fn sub(&self, other: &Self) -> Self {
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
        Self(out)
    }

    fn mul_u64(&self, m: u64) -> Self {
        let mut out = [0u64; 8];
        let mut carry = 0u128;
        let m128 = m as u128;
        for i in 0..8 {
            let prod = self.0[i] as u128 * m128 + carry;
            out[i] = prod as u64;
            carry = prod >> 64;
        }
        Self(out)
    }

    fn rem_u64(&self, m: u64) -> u64 {
        let mut rem = 0u128;
        let m128 = m as u128;
        for i in (0..8).rev() {
            rem = ((rem << 64) | (self.0[i] as u128)) % m128;
        }
        rem as u64
    }

    fn div_rem(&self, divisor: &Self) -> (Self, Self) {
        let mut q = Self::ZERO;
        let mut r = Self::ZERO;
        for bit_idx in (0..512).rev() {
            let mut carry = 0u64;
            for limb in 0..8 {
                let next_carry = r.0[limb] >> 63;
                r.0[limb] = (r.0[limb] << 1) | carry;
                carry = next_carry;
            }
            let word = bit_idx / 64;
            let bit = bit_idx % 64;
            r.0[0] |= (self.0[word] >> bit) & 1;
            if r.cmp_val(divisor) != core::cmp::Ordering::Less {
                r = r.sub(divisor);
                q.0[word] |= 1u64 << bit;
            }
        }
        (q, r)
    }

    fn shr1(&self) -> Self {
        let mut out = [0u64; 8];
        let mut carry = 0u64;
        for i in (0..8).rev() {
            let next_carry = self.0[i] & 1;
            out[i] = (self.0[i] >> 1) | (carry << 63);
            carry = next_carry;
        }
        Self(out)
    }

    fn get_bits(&self, bit_offset: u32, width: u32) -> u64 {
        let mut out = 0u64;
        for i in 0..width {
            let b = bit_offset + i;
            if b < 512 {
                let word = (b / 64) as usize;
                let bit = b % 64;
                if ((self.0[word] >> bit) & 1) != 0 {
                    out |= 1u64 << i;
                }
            }
        }
        out
    }
}

#[inline]
fn add_mod(a: u64, b: u64, q: u64) -> u64 {
    let s = a + b;
    if s >= q { s - q } else { s }
}

#[inline]
fn sub_mod(a: u64, b: u64, q: u64) -> u64 {
    if a >= b { a - b } else { a + q - b }
}

#[inline]
fn mul_mod(a: u64, b: u64, q: u64) -> u64 {
    ((a as u128 * b as u128) % (q as u128)) as u64
}

fn pow_mod(mut base: u64, mut exp: u64, q: u64) -> u64 {
    let mut acc = 1u64;
    base %= q;
    while exp > 0 {
        if (exp & 1) == 1 {
            acc = mul_mod(acc, base, q);
        }
        base = mul_mod(base, base, q);
        exp >>= 1;
    }
    acc
}

fn inv_mod(a: u64, q: u64) -> u64 {
    pow_mod(a, q - 2, q)
}

// ---------------------------------------------------------------------------
// Fast Iterative Negacyclic NTT / INTT for N = 8192
// ---------------------------------------------------------------------------

struct LimbNttTables {
    q: u64,
    n_inv: u64,
    psi_pows: Vec<u64>,
    psi_inv_pows: Vec<u64>,
    stage_roots_fwd: Vec<Vec<u64>>,
    stage_roots_inv: Vec<Vec<u64>>,
}

impl LimbNttTables {
    fn new(limb_idx: usize) -> Self {
        let (q, psi, psi_inv, n_inv) = OMR_V2_PRIMES[limb_idx];
        let mut psi_pows = vec![0u64; OMR_V2_N];
        let mut psi_inv_pows = vec![0u64; OMR_V2_N];
        let mut cur = 1u64;
        let mut cur_inv = 1u64;
        for i in 0..OMR_V2_N {
            psi_pows[i] = cur;
            psi_inv_pows[i] = cur_inv;
            cur = mul_mod(cur, psi, q);
            cur_inv = mul_mod(cur_inv, psi_inv, q);
        }

        let omega = mul_mod(psi, psi, q);
        let omega_inv = mul_mod(psi_inv, psi_inv, q);

        let mut stage_roots_fwd = Vec::new();
        let mut stage_roots_inv = Vec::new();
        let mut len = 2usize;
        while len <= OMR_V2_N {
            let half = len / 2;
            let step = (OMR_V2_N / len) as u64;
            let wlen_fwd = pow_mod(omega, step, q);
            let wlen_inv = pow_mod(omega_inv, step, q);

            let mut fwd = vec![0u64; half];
            let mut inv = vec![0u64; half];
            let mut wf = 1u64;
            let mut wi = 1u64;
            for j in 0..half {
                fwd[j] = wf;
                inv[j] = wi;
                wf = mul_mod(wf, wlen_fwd, q);
                wi = mul_mod(wi, wlen_inv, q);
            }
            stage_roots_fwd.push(fwd);
            stage_roots_inv.push(inv);
            len <<= 1;
        }

        Self {
            q,
            n_inv,
            psi_pows,
            psi_inv_pows,
            stage_roots_fwd,
            stage_roots_inv,
        }
    }

    fn bit_reverse_permute(a: &mut [u64]) {
        let n = a.len();
        let mut j = 0usize;
        for i in 1..n {
            let mut bit = n >> 1;
            while (j & bit) != 0 {
                j ^= bit;
                bit >>= 1;
            }
            j ^= bit;
            if i < j {
                a.swap(i, j);
            }
        }
    }

    /// Negacyclic forward NTT in `Z_q[X] / (X^8192 + 1)`.
    fn forward(&self, a: &mut [u64]) {
        debug_assert_eq!(a.len(), OMR_V2_N);
        let q = self.q;
        for i in 0..OMR_V2_N {
            a[i] = mul_mod(a[i], self.psi_pows[i], q);
        }
        Self::bit_reverse_permute(a);

        let mut len = 2usize;
        for roots in &self.stage_roots_fwd {
            let half = len >> 1;
            let mut start = 0usize;
            while start < OMR_V2_N {
                for j in 0..half {
                    let u = a[start + j];
                    let v = mul_mod(a[start + j + half], roots[j], q);
                    a[start + j] = add_mod(u, v, q);
                    a[start + j + half] = sub_mod(u, v, q);
                }
                start += len;
            }
            len <<= 1;
        }
    }

    /// Negacyclic inverse NTT in `Z_q[X] / (X^8192 + 1)`.
    fn inverse(&self, a: &mut [u64]) {
        debug_assert_eq!(a.len(), OMR_V2_N);
        let q = self.q;
        Self::bit_reverse_permute(a);

        let mut len = 2usize;
        for roots in &self.stage_roots_inv {
            let half = len >> 1;
            let mut start = 0usize;
            while start < OMR_V2_N {
                for j in 0..half {
                    let u = a[start + j];
                    let v = mul_mod(a[start + j + half], roots[j], q);
                    a[start + j] = add_mod(u, v, q);
                    a[start + j + half] = sub_mod(u, v, q);
                }
                start += len;
            }
            len <<= 1;
        }

        for i in 0..OMR_V2_N {
            let scaled = mul_mod(a[i], self.n_inv, q);
            a[i] = mul_mod(scaled, self.psi_inv_pows[i], q);
        }
    }

    /// Negacyclic polynomial multiplication in `Z_q[X] / (X^8192 + 1)`.
    fn poly_mul(&self, a: &[u64], b: &[u64]) -> Vec<u64> {
        let mut fa = a.to_vec();
        let mut fb = b.to_vec();
        self.forward(&mut fa);
        self.forward(&mut fb);
        let q = self.q;
        for i in 0..OMR_V2_N {
            fa[i] = mul_mod(fa[i], fb[i], q);
        }
        self.inverse(&mut fa);
        fa
    }
}

/// Public standalone negacyclic forward NTT for `N = 8192` on `OMR_V2_PRIMES[limb_idx]`.
pub fn omr_v2_ntt_forward(limb_idx: usize, coeffs: &mut [u64]) -> Result<(), CoreError> {
    if limb_idx >= OMR_V2_TOTAL_LIMBS || coeffs.len() != OMR_V2_N {
        return Err(CoreError::MalformedEnvelope);
    }
    let tbl = LimbNttTables::new(limb_idx);
    tbl.forward(coeffs);
    Ok(())
}

/// Public standalone negacyclic inverse NTT for `N = 8192` on `OMR_V2_PRIMES[limb_idx]`.
pub fn omr_v2_ntt_inverse(limb_idx: usize, evals: &mut [u64]) -> Result<(), CoreError> {
    if limb_idx >= OMR_V2_TOTAL_LIMBS || evals.len() != OMR_V2_N {
        return Err(CoreError::MalformedEnvelope);
    }
    let tbl = LimbNttTables::new(limb_idx);
    tbl.inverse(evals);
    Ok(())
}

// ---------------------------------------------------------------------------
// Precomputed 4-Prime Q & 9-Prime M = Q * P CRT + NTT Context
// ---------------------------------------------------------------------------

pub struct BfvV2Context {
    q_big: U512,
    q_half: U512,
    q_hat: [U512; OMR_V2_Q_LIMBS],
    q_hat_inv: [u64; OMR_V2_Q_LIMBS],
    delta_limbs: [u64; OMR_V2_Q_LIMBS],
    rlk_base_pows: [[u64; OMR_V2_Q_LIMBS]; OMR_V2_RLK_DIGITS],
    m_big: U512,
    m_half: U512,
    m_hat: [U512; OMR_V2_TOTAL_LIMBS],
    m_hat_inv: [u64; OMR_V2_TOTAL_LIMBS],
    ntt: Vec<LimbNttTables>,
}

impl BfvV2Context {
    pub fn new() -> Self {
        let mut q_big = U512::ONE;
        for l in 0..OMR_V2_Q_LIMBS {
            q_big = q_big.mul_u64(OMR_V2_PRIMES[l].0);
        }
        let q_half = q_big.shr1();

        let mut q_hat = [U512::ZERO; OMR_V2_Q_LIMBS];
        let mut q_hat_inv = [0u64; OMR_V2_Q_LIMBS];
        for l in 0..OMR_V2_Q_LIMBS {
            let mut prod = U512::ONE;
            for j in 0..OMR_V2_Q_LIMBS {
                if j != l {
                    prod = prod.mul_u64(OMR_V2_PRIMES[j].0);
                }
            }
            let ql = OMR_V2_PRIMES[l].0;
            q_hat[l] = prod;
            q_hat_inv[l] = inv_mod(prod.rem_u64(ql), ql);
        }

        let t_big = U512([OMR_V2_T, 0, 0, 0, 0, 0, 0, 0]);
        let (delta_big, _) = q_big.div_rem(&t_big);
        let mut delta_limbs = [0u64; OMR_V2_Q_LIMBS];
        for l in 0..OMR_V2_Q_LIMBS {
            delta_limbs[l] = delta_big.rem_u64(OMR_V2_PRIMES[l].0);
        }

        let base = 1u64 << OMR_V2_RLK_BASE_BITS;
        let mut rlk_base_pows = [[0u64; OMR_V2_Q_LIMBS]; OMR_V2_RLK_DIGITS];
        for l in 0..OMR_V2_Q_LIMBS {
            let ql = OMR_V2_PRIMES[l].0;
            let mut cur = 1u64;
            for d in 0..OMR_V2_RLK_DIGITS {
                rlk_base_pows[d][l] = cur;
                cur = mul_mod(cur, base, ql);
            }
        }

        let mut m_big = U512::ONE;
        for l in 0..OMR_V2_TOTAL_LIMBS {
            m_big = m_big.mul_u64(OMR_V2_PRIMES[l].0);
        }
        let m_half = m_big.shr1();

        let mut m_hat = [U512::ZERO; OMR_V2_TOTAL_LIMBS];
        let mut m_hat_inv = [0u64; OMR_V2_TOTAL_LIMBS];
        for l in 0..OMR_V2_TOTAL_LIMBS {
            let mut prod = U512::ONE;
            for j in 0..OMR_V2_TOTAL_LIMBS {
                if j != l {
                    prod = prod.mul_u64(OMR_V2_PRIMES[j].0);
                }
            }
            let ql = OMR_V2_PRIMES[l].0;
            m_hat[l] = prod;
            m_hat_inv[l] = inv_mod(prod.rem_u64(ql), ql);
        }

        let mut ntt = Vec::with_capacity(OMR_V2_TOTAL_LIMBS);
        for l in 0..OMR_V2_TOTAL_LIMBS {
            ntt.push(LimbNttTables::new(l));
        }

        Self {
            q_big,
            q_half,
            q_hat,
            q_hat_inv,
            delta_limbs,
            rlk_base_pows,
            m_big,
            m_half,
            m_hat,
            m_hat_inv,
            ntt,
        }
    }

    fn crt_reconstruct_q(&self, residues: &[u64; OMR_V2_Q_LIMBS]) -> U512 {
        let mut acc = U512::ZERO;
        for l in 0..OMR_V2_Q_LIMBS {
            let ql = OMR_V2_PRIMES[l].0;
            let xi = mul_mod(residues[l], self.q_hat_inv[l], ql);
            acc = acc.add(&self.q_hat[l].mul_u64(xi));
        }
        while acc.cmp_val(&self.q_big) != core::cmp::Ordering::Less {
            acc = acc.sub(&self.q_big);
        }
        acc
    }

    fn crt_reconstruct_m(&self, residues: &[u64; OMR_V2_TOTAL_LIMBS]) -> U512 {
        let mut acc = U512::ZERO;
        for l in 0..OMR_V2_TOTAL_LIMBS {
            let ql = OMR_V2_PRIMES[l].0;
            let xi = mul_mod(residues[l], self.m_hat_inv[l], ql);
            acc = acc.add(&self.m_hat[l].mul_u64(xi));
        }
        while acc.cmp_val(&self.m_big) != core::cmp::Ordering::Less {
            acc = acc.sub(&self.m_big);
        }
        acc
    }

    /// Computes exact `round(t * x / Q) mod t` for balanced signed `x in (-Q/2, Q/2]`.
    fn scale_q_to_t(&self, val_mod_q: U512) -> u32 {
        let is_neg = val_mod_q.cmp_val(&self.q_half) == core::cmp::Ordering::Greater;
        let mag = if is_neg {
            self.q_big.sub(&val_mod_q)
        } else {
            val_mod_q
        };
        let num = mag.mul_u64(OMR_V2_T).add(&self.q_half);
        let (quot, _) = num.div_rem(&self.q_big);
        let q_mod_t = quot.rem_u64(OMR_V2_T);
        if is_neg && q_mod_t != 0 {
            (OMR_V2_T - q_mod_t) as u32
        } else {
            q_mod_t as u32
        }
    }

    /// Computes exact `round(t * x / Q) mod Q` for balanced signed `x in (-M/2, M/2]`
    /// and returns its 4-limb RNS representation mod `Q`.
    fn scale_m_to_q(&self, val_mod_m: U512) -> [u64; OMR_V2_Q_LIMBS] {
        let is_neg = val_mod_m.cmp_val(&self.m_half) == core::cmp::Ordering::Greater;
        let mag = if is_neg {
            self.m_big.sub(&val_mod_m)
        } else {
            val_mod_m
        };
        let num = mag.mul_u64(OMR_V2_T).add(&self.q_half);
        let (quot, _) = num.div_rem(&self.q_big);
        let mut out = [0u64; OMR_V2_Q_LIMBS];
        for l in 0..OMR_V2_Q_LIMBS {
            let ql = OMR_V2_PRIMES[l].0;
            let r = quot.rem_u64(ql);
            out[l] = if is_neg && r != 0 { ql - r } else { r };
        }
        out
    }

    /// Lifts a 4-limb RNS polynomial mod `Q` (interpreted as balanced signed coefficients
    /// in `(-Q/2, Q/2]`) into all 9 limbs mod `M = Q * P`.
    fn lift_q_to_m(&self, poly: &RnsPolyV2) -> Vec<Vec<u64>> {
        let mut ext = vec![vec![0u64; OMR_V2_N]; OMR_V2_TOTAL_LIMBS];
        for l in 0..OMR_V2_Q_LIMBS {
            ext[l].copy_from_slice(&poly.limbs[l]);
        }
        for i in 0..OMR_V2_N {
            let mut res = [0u64; OMR_V2_Q_LIMBS];
            for l in 0..OMR_V2_Q_LIMBS {
                res[l] = poly.limbs[l][i];
            }
            let val = self.crt_reconstruct_q(&res);
            let is_neg = val.cmp_val(&self.q_half) == core::cmp::Ordering::Greater;
            let mag = if is_neg { self.q_big.sub(&val) } else { val };
            for l in OMR_V2_Q_LIMBS..OMR_V2_TOTAL_LIMBS {
                let ql = OMR_V2_PRIMES[l].0;
                let r = mag.rem_u64(ql);
                ext[l][i] = if is_neg && r != 0 { ql - r } else { r };
            }
        }
        ext
    }
}

impl Default for BfvV2Context {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Heap-Backed 4-Limb RNS Polynomial in R_Q = Z_Q[X] / (X^8192 + 1)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RnsPolyV2 {
    pub limbs: Vec<Vec<u64>>,
}

impl RnsPolyV2 {
    pub fn zero() -> Self {
        Self {
            limbs: vec![vec![0u64; OMR_V2_N]; OMR_V2_Q_LIMBS],
        }
    }

    pub fn from_signed_small(coeffs: &[i64]) -> Result<Self, CoreError> {
        if coeffs.len() != OMR_V2_N {
            return Err(CoreError::MalformedEnvelope);
        }
        let mut p = Self::zero();
        for l in 0..OMR_V2_Q_LIMBS {
            let ql = OMR_V2_PRIMES[l].0;
            for i in 0..OMR_V2_N {
                let c = coeffs[i];
                p.limbs[l][i] = if c >= 0 {
                    (c as u64) % ql
                } else {
                    let m = c.unsigned_abs() % ql;
                    if m == 0 { 0 } else { ql - m }
                };
            }
        }
        Ok(p)
    }

    pub fn from_plain_u32(coeffs: &[u32]) -> Result<Self, CoreError> {
        if coeffs.len() != OMR_V2_N {
            return Err(CoreError::MalformedEnvelope);
        }
        let mut p = Self::zero();
        for l in 0..OMR_V2_Q_LIMBS {
            let ql = OMR_V2_PRIMES[l].0;
            for i in 0..OMR_V2_N {
                p.limbs[l][i] = (coeffs[i] as u64) % OMR_V2_T % ql;
            }
        }
        Ok(p)
    }

    pub fn add(&self, other: &Self) -> Self {
        let mut out = Self::zero();
        for l in 0..OMR_V2_Q_LIMBS {
            let ql = OMR_V2_PRIMES[l].0;
            for i in 0..OMR_V2_N {
                out.limbs[l][i] = add_mod(self.limbs[l][i], other.limbs[l][i], ql);
            }
        }
        out
    }

    pub fn sub(&self, other: &Self) -> Self {
        let mut out = Self::zero();
        for l in 0..OMR_V2_Q_LIMBS {
            let ql = OMR_V2_PRIMES[l].0;
            for i in 0..OMR_V2_N {
                out.limbs[l][i] = sub_mod(self.limbs[l][i], other.limbs[l][i], ql);
            }
        }
        out
    }

    pub fn mul_mod_q(&self, other: &Self, ctx: &BfvV2Context) -> Self {
        let mut limbs = Vec::with_capacity(OMR_V2_Q_LIMBS);
        for l in 0..OMR_V2_Q_LIMBS {
            limbs.push(ctx.ntt[l].poly_mul(&self.limbs[l], &other.limbs[l]));
        }
        Self { limbs }
    }
}

// ---------------------------------------------------------------------------
// Constant-Time CBD_21 (sigma = 3.24 >= 3.2) & Uniform Samplers
// ---------------------------------------------------------------------------

/// Samples a single constant-time `CBD_21` error value in `[-21, +21]`
/// with exact variance `10.5` (`sigma = sqrt(10.5) ~= 3.24037 >= 3.2`).
#[inline]
fn sample_cbd21_from_bytes(chunk6: &[u8]) -> i64 {
    let mut raw = 0u64;
    for (idx, &b) in chunk6.iter().take(6).enumerate() {
        raw |= (b as u64) << (8 * idx);
    }
    let mask21 = (1u64 << OMR_V2_CBD_ETA) - 1;
    let a = (raw & mask21).count_ones() as i64;
    let b = ((raw >> OMR_V2_CBD_ETA) & mask21).count_ones() as i64;
    a - b
}

fn sample_cbd21_vec<F>(len: usize, rng: &mut F) -> Result<Vec<i64>, CoreError>
where
    F: FnMut(&mut [u8]) -> Result<(), CoreError>,
{
    let mut bytes = vec![0u8; len * 6];
    rng(&mut bytes)?;
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        out.push(sample_cbd21_from_bytes(&bytes[i * 6..i * 6 + 6]));
    }
    bytes.zeroize();
    Ok(out)
}

/// Samples a dense balanced ternary secret vector in `{-1, 0, +1}` with
/// probabilities `(1/4, 1/2, 1/4)` (mean 0, Hamming weight ~= `len / 2`, no sparse weakness).
fn sample_dense_ternary_secret<F>(len: usize, rng: &mut F) -> Result<Vec<i64>, CoreError>
where
    F: FnMut(&mut [u8]) -> Result<(), CoreError>,
{
    let mut bytes = vec![0u8; len];
    rng(&mut bytes)?;
    let mut out = Vec::with_capacity(len);
    for &b in &bytes {
        let b0 = (b & 1) as i64;
        let b1 = ((b >> 1) & 1) as i64;
        out.push(b0 - b1);
    }
    bytes.zeroize();
    Ok(out)
}

/// Unbiased rejection sampler for uniform elements in `Z_65537`.
fn sample_uniform_mod_q_lwe<F>(rng: &mut F) -> Result<u32, CoreError>
where
    F: FnMut(&mut [u8]) -> Result<(), CoreError>,
{
    const LIMIT: u32 = (u32::MAX / (OMR_V2_LWE_Q as u32)) * (OMR_V2_LWE_Q as u32);
    let mut buf = [0u8; 4];
    loop {
        rng(&mut buf)?;
        let v = u32::from_le_bytes(buf);
        if v < LIMIT {
            return Ok(v % (OMR_V2_LWE_Q as u32));
        }
    }
}

/// Unbiased rejection sampler for uniform `RnsPolyV2` in `R_Q`.
fn sample_uniform_rns_poly<F>(rng: &mut F) -> Result<RnsPolyV2, CoreError>
where
    F: FnMut(&mut [u8]) -> Result<(), CoreError>,
{
    let mut p = RnsPolyV2::zero();
    let mut buf = [0u8; 8];
    for l in 0..OMR_V2_Q_LIMBS {
        let ql = OMR_V2_PRIMES[l].0;
        let limit = (u64::MAX / ql) * ql;
        for i in 0..OMR_V2_N {
            loop {
                rng(&mut buf)?;
                let v = u64::from_le_bytes(buf);
                if v < limit {
                    p.limbs[l][i] = v % ql;
                    break;
                }
            }
        }
    }
    Ok(p)
}

// ---------------------------------------------------------------------------
// Deterministic Domain-Separated SHA-256 CTR DRBG for v2 Key Derivation
// ---------------------------------------------------------------------------

struct Sha256CtrDrbgV2 {
    seed: [u8; 32],
    counter: u64,
    buf: [u8; 32],
    pos: usize,
}

impl Drop for Sha256CtrDrbgV2 {
    fn drop(&mut self) {
        self.seed.zeroize();
        self.buf.zeroize();
    }
}

impl Sha256CtrDrbgV2 {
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
                h.update(b"elektrine:omr:v2:drbg|");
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

// ---------------------------------------------------------------------------
// Core OMR v2 Types: BFV Ciphertext, Secret Key, PVW LWE Clue Key & Clue
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BfvV2Ciphertext {
    pub c0: RnsPolyV2,
    pub c1: RnsPolyV2,
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct OmrV2SecretKey {
    /// Dense ternary BFV secret `s in {-1, 0, +1}^8192`.
    pub bfv_s: Vec<i64>,
    /// Dense ternary PVW LWE secret `lwe_s in Z_65537^512` (encoded in `0..65537`).
    pub lwe_s: Vec<u32>,
}

/// PVW LWE public clue key `(A, b)` with `n = 512`, `m = 1024`, `q = 65537`, `sigma >= 3.2`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OmrV2CluePublicKey {
    /// `m = 1024` rows, each of length `n = 512` in `Z_65537`.
    pub a_rows: Vec<Vec<u32>>,
    /// `m = 1024` entries `b_i = <a_i, lwe_s> + e_i mod 65537`.
    pub b_col: Vec<u32>,
}

/// IND-CPA PVW LWE clue of `0` across `OMR_V2_CLUE_COORDS = 4` independent coordinates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OmrV2Clue {
    pub a: Vec<Vec<u32>>,
    pub b: Vec<u32>,
}

/// Server-side BFV v2 relinearization key (`10` base-`2^20` digits for 200-bit `Q`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OmrV2RelinKey {
    pub digits: Vec<BfvV2Ciphertext>,
}

// ---------------------------------------------------------------------------
// BFV v2 Encryption, Decryption, Homomorphic Add / Sub / MulPlain / Mul
// ---------------------------------------------------------------------------

/// Encrypts an 8192-coefficient plaintext polynomial `m in Z_65537[X]/(X^8192 + 1)`.
pub fn bfv_v2_encrypt_poly_with<F>(
    ctx: &BfvV2Context,
    s_poly: &RnsPolyV2,
    plain_coeffs: &[u32],
    rng: &mut F,
) -> Result<BfvV2Ciphertext, CoreError>
where
    F: FnMut(&mut [u8]) -> Result<(), CoreError>,
{
    if plain_coeffs.len() != OMR_V2_N {
        return Err(CoreError::MalformedEnvelope);
    }
    let a = sample_uniform_rns_poly(rng)?;
    let mut e_vec = sample_cbd21_vec(OMR_V2_N, rng)?;
    let e = RnsPolyV2::from_signed_small(&e_vec)?;
    e_vec.zeroize();

    let a_s = a.mul_mod_q(s_poly, ctx);
    let mut c0 = e.sub(&a_s);
    for l in 0..OMR_V2_Q_LIMBS {
        let ql = OMR_V2_PRIMES[l].0;
        let delta = ctx.delta_limbs[l];
        for i in 0..OMR_V2_N {
            let m = (plain_coeffs[i] as u64) % OMR_V2_T;
            let term = mul_mod(delta, m, ql);
            c0.limbs[l][i] = add_mod(c0.limbs[l][i], term, ql);
        }
    }
    Ok(BfvV2Ciphertext { c0, c1: a })
}

/// Encrypts an 8192-coefficient plaintext polynomial using OS CSPRNG.
pub fn bfv_v2_encrypt_poly(
    ctx: &BfvV2Context,
    sk: &OmrV2SecretKey,
    plain_coeffs: &[u32],
) -> Result<BfvV2Ciphertext, CoreError> {
    let s_poly = RnsPolyV2::from_signed_small(&sk.bfv_s)?;
    bfv_v2_encrypt_poly_with(ctx, &s_poly, plain_coeffs, &mut fill_random)
}

/// Encrypts a scalar plaintext `m mod 65537` in constant-term slot 0.
pub fn bfv_v2_encrypt_scalar(
    ctx: &BfvV2Context,
    sk: &OmrV2SecretKey,
    m: u32,
) -> Result<BfvV2Ciphertext, CoreError> {
    let mut coeffs = vec![0u32; OMR_V2_N];
    coeffs[0] = m % (OMR_V2_T as u32);
    bfv_v2_encrypt_poly(ctx, sk, &coeffs)
}

/// Decrypts a BFV v2 ciphertext to its 8192 plaintext coefficients mod `65537`.
pub fn bfv_v2_decrypt_poly(
    ctx: &BfvV2Context,
    sk: &OmrV2SecretKey,
    ct: &BfvV2Ciphertext,
) -> Result<Vec<u32>, CoreError> {
    let s_poly = RnsPolyV2::from_signed_small(&sk.bfv_s)?;
    let phase = ct.c0.add(&ct.c1.mul_mod_q(&s_poly, ctx));
    let mut out = Vec::with_capacity(OMR_V2_N);
    for i in 0..OMR_V2_N {
        let mut res = [0u64; OMR_V2_Q_LIMBS];
        for l in 0..OMR_V2_Q_LIMBS {
            res[l] = phase.limbs[l][i];
        }
        let val = ctx.crt_reconstruct_q(&res);
        out.push(ctx.scale_q_to_t(val));
    }
    Ok(out)
}

/// Decrypts slot 0 of a BFV v2 ciphertext.
pub fn bfv_v2_decrypt_scalar(
    ctx: &BfvV2Context,
    sk: &OmrV2SecretKey,
    ct: &BfvV2Ciphertext,
) -> Result<u32, CoreError> {
    let poly = bfv_v2_decrypt_poly(ctx, sk, ct)?;
    Ok(poly[0])
}

/// Homomorphic ciphertext addition `Enc(m1) + Enc(m2) = Enc(m1 + m2 mod 65537)`.
pub fn bfv_v2_add(a: &BfvV2Ciphertext, b: &BfvV2Ciphertext) -> BfvV2Ciphertext {
    BfvV2Ciphertext {
        c0: a.c0.add(&b.c0),
        c1: a.c1.add(&b.c1),
    }
}

/// Homomorphic ciphertext subtraction `Enc(m1) - Enc(m2) = Enc(m1 - m2 mod 65537)`.
pub fn bfv_v2_sub(a: &BfvV2Ciphertext, b: &BfvV2Ciphertext) -> BfvV2Ciphertext {
    BfvV2Ciphertext {
        c0: a.c0.sub(&b.c0),
        c1: a.c1.sub(&b.c1),
    }
}

/// Homomorphic plaintext addition `Enc(m1) + m2`.
pub fn bfv_v2_add_plain(
    ctx: &BfvV2Context,
    ct: &BfvV2Ciphertext,
    plain_coeffs: &[u32],
) -> Result<BfvV2Ciphertext, CoreError> {
    if plain_coeffs.len() != OMR_V2_N {
        return Err(CoreError::MalformedEnvelope);
    }
    let mut c0 = ct.c0.clone();
    for l in 0..OMR_V2_Q_LIMBS {
        let ql = OMR_V2_PRIMES[l].0;
        let delta = ctx.delta_limbs[l];
        for i in 0..OMR_V2_N {
            let term = mul_mod(delta, (plain_coeffs[i] as u64) % OMR_V2_T, ql);
            c0.limbs[l][i] = add_mod(c0.limbs[l][i], term, ql);
        }
    }
    Ok(BfvV2Ciphertext {
        c0,
        c1: ct.c1.clone(),
    })
}

/// Homomorphic plaintext multiplication `Enc(m1) * m2` in `R_t`.
pub fn bfv_v2_mul_plain(
    ctx: &BfvV2Context,
    ct: &BfvV2Ciphertext,
    plain_coeffs: &[u32],
) -> Result<BfvV2Ciphertext, CoreError> {
    let p = RnsPolyV2::from_plain_u32(plain_coeffs)?;
    Ok(BfvV2Ciphertext {
        c0: ct.c0.mul_mod_q(&p, ctx),
        c1: ct.c1.mul_mod_q(&p, ctx),
    })
}

/// Generates a base-`2^20` relinearization key encrypting `s^2 * 2^(20*d)` under `s`.
pub fn bfv_v2_keygen_rlk_with<F>(
    ctx: &BfvV2Context,
    s_poly: &RnsPolyV2,
    rng: &mut F,
) -> Result<OmrV2RelinKey, CoreError>
where
    F: FnMut(&mut [u8]) -> Result<(), CoreError>,
{
    let s2 = s_poly.mul_mod_q(s_poly, ctx);
    let mut digits = Vec::with_capacity(OMR_V2_RLK_DIGITS);
    for d in 0..OMR_V2_RLK_DIGITS {
        let a = sample_uniform_rns_poly(rng)?;
        let mut e_vec = sample_cbd21_vec(OMR_V2_N, rng)?;
        let e = RnsPolyV2::from_signed_small(&e_vec)?;
        e_vec.zeroize();

        let mut c0 = e.sub(&a.mul_mod_q(s_poly, ctx));
        for l in 0..OMR_V2_Q_LIMBS {
            let ql = OMR_V2_PRIMES[l].0;
            let bd = ctx.rlk_base_pows[d][l];
            for i in 0..OMR_V2_N {
                let term = mul_mod(s2.limbs[l][i], bd, ql);
                c0.limbs[l][i] = add_mod(c0.limbs[l][i], term, ql);
            }
        }
        digits.push(BfvV2Ciphertext { c0, c1: a });
    }
    Ok(OmrV2RelinKey { digits })
}

/// Homomorphic ciphertext-ciphertext multiplication `Enc(m1) * Enc(m2)` with exact
/// 9-prime RNS `round(t * x / Q)` scaling and base-`2^20` relinearization.
pub fn bfv_v2_mul(
    ctx: &BfvV2Context,
    rlk: &OmrV2RelinKey,
    ct1: &BfvV2Ciphertext,
    ct2: &BfvV2Ciphertext,
) -> Result<BfvV2Ciphertext, CoreError> {
    if rlk.digits.len() != OMR_V2_RLK_DIGITS {
        return Err(CoreError::InvalidPublicKeyBundle);
    }

    let c0_ext = ctx.lift_q_to_m(&ct1.c0);
    let c1_ext = ctx.lift_q_to_m(&ct1.c1);
    let d0_ext = ctx.lift_q_to_m(&ct2.c0);
    let d1_ext = ctx.lift_q_to_m(&ct2.c1);

    let mut z0_ext = Vec::with_capacity(OMR_V2_TOTAL_LIMBS);
    let mut z1_ext = Vec::with_capacity(OMR_V2_TOTAL_LIMBS);
    let mut z2_ext = Vec::with_capacity(OMR_V2_TOTAL_LIMBS);

    for l in 0..OMR_V2_TOTAL_LIMBS {
        let ql = OMR_V2_PRIMES[l].0;
        let tbl = &ctx.ntt[l];

        let mut fc0 = c0_ext[l].clone();
        let mut fc1 = c1_ext[l].clone();
        let mut fd0 = d0_ext[l].clone();
        let mut fd1 = d1_ext[l].clone();
        tbl.forward(&mut fc0);
        tbl.forward(&mut fc1);
        tbl.forward(&mut fd0);
        tbl.forward(&mut fd1);

        let mut fz0 = vec![0u64; OMR_V2_N];
        let mut fz1 = vec![0u64; OMR_V2_N];
        let mut fz2 = vec![0u64; OMR_V2_N];
        for i in 0..OMR_V2_N {
            fz0[i] = mul_mod(fc0[i], fd0[i], ql);
            let t1 = mul_mod(fc0[i], fd1[i], ql);
            let t2 = mul_mod(fc1[i], fd0[i], ql);
            fz1[i] = add_mod(t1, t2, ql);
            fz2[i] = mul_mod(fc1[i], fd1[i], ql);
        }
        tbl.inverse(&mut fz0);
        tbl.inverse(&mut fz1);
        tbl.inverse(&mut fz2);
        z0_ext.push(fz0);
        z1_ext.push(fz1);
        z2_ext.push(fz2);
    }

    let mut y0 = RnsPolyV2::zero();
    let mut y1 = RnsPolyV2::zero();
    let mut y2 = RnsPolyV2::zero();

    for i in 0..OMR_V2_N {
        let mut r0 = [0u64; OMR_V2_TOTAL_LIMBS];
        let mut r1 = [0u64; OMR_V2_TOTAL_LIMBS];
        let mut r2 = [0u64; OMR_V2_TOTAL_LIMBS];
        for l in 0..OMR_V2_TOTAL_LIMBS {
            r0[l] = z0_ext[l][i];
            r1[l] = z1_ext[l][i];
            r2[l] = z2_ext[l][i];
        }
        let s0 = ctx.scale_m_to_q(ctx.crt_reconstruct_m(&r0));
        let s1 = ctx.scale_m_to_q(ctx.crt_reconstruct_m(&r1));
        let s2 = ctx.scale_m_to_q(ctx.crt_reconstruct_m(&r2));
        for l in 0..OMR_V2_Q_LIMBS {
            y0.limbs[l][i] = s0[l];
            y1.limbs[l][i] = s1[l];
            y2.limbs[l][i] = s2[l];
        }
    }

    // Base-2^20 digit decomposition of y2 mod Q and relinearization.
    let mut digits = vec![vec![0u64; OMR_V2_N]; OMR_V2_RLK_DIGITS];
    for i in 0..OMR_V2_N {
        let mut res = [0u64; OMR_V2_Q_LIMBS];
        for l in 0..OMR_V2_Q_LIMBS {
            res[l] = y2.limbs[l][i];
        }
        let val = ctx.crt_reconstruct_q(&res);
        for d in 0..OMR_V2_RLK_DIGITS {
            digits[d][i] = val.get_bits((d as u32) * OMR_V2_RLK_BASE_BITS, OMR_V2_RLK_BASE_BITS);
        }
    }

    for d in 0..OMR_V2_RLK_DIGITS {
        let mut u_poly = RnsPolyV2::zero();
        for l in 0..OMR_V2_Q_LIMBS {
            u_poly.limbs[l].copy_from_slice(&digits[d]);
        }
        let term0 = u_poly.mul_mod_q(&rlk.digits[d].c0, ctx);
        let term1 = u_poly.mul_mod_q(&rlk.digits[d].c1, ctx);
        y0 = y0.add(&term0);
        y1 = y1.add(&term1);
    }

    Ok(BfvV2Ciphertext { c0: y0, c1: y1 })
}

// ---------------------------------------------------------------------------
// PVW LWE (n = 512, m = 1024, q = 65537, sigma = 3.24 >= 3.2) Keygen & Clues
// ---------------------------------------------------------------------------

fn generate_pvw_clue_pk_with<F>(
    lwe_s: &[u32],
    rng: &mut F,
) -> Result<OmrV2CluePublicKey, CoreError>
where
    F: FnMut(&mut [u8]) -> Result<(), CoreError>,
{
    if lwe_s.len() != OMR_V2_LWE_N {
        return Err(CoreError::MalformedEnvelope);
    }
    let errors = sample_cbd21_vec(OMR_V2_LWE_M, rng)?;
    let mut a_rows = Vec::with_capacity(OMR_V2_LWE_M);
    let mut b_col = Vec::with_capacity(OMR_V2_LWE_M);

    for i in 0..OMR_V2_LWE_M {
        let mut row = Vec::with_capacity(OMR_V2_LWE_N);
        let mut dot = 0u64;
        for j in 0..OMR_V2_LWE_N {
            let v = sample_uniform_mod_q_lwe(rng)?;
            row.push(v);
            dot = (dot + (v as u64) * (lwe_s[j] as u64)) % OMR_V2_LWE_Q;
        }
        let b_val = ((dot as i64 + errors[i]).rem_euclid(OMR_V2_LWE_Q as i64)) as u32;
        a_rows.push(row);
        b_col.push(b_val);
    }

    Ok(OmrV2CluePublicKey { a_rows, b_col })
}

fn omr_v2_keygen_with<F>(
    ctx: &BfvV2Context,
    mut rng: F,
) -> Result<(OmrV2SecretKey, OmrV2CluePublicKey, OmrV2RelinKey), CoreError>
where
    F: FnMut(&mut [u8]) -> Result<(), CoreError>,
{
    let bfv_s = sample_dense_ternary_secret(OMR_V2_N, &mut rng)?;
    let mut lwe_s_signed = sample_dense_ternary_secret(OMR_V2_LWE_N, &mut rng)?;
    let mut lwe_s = Vec::with_capacity(OMR_V2_LWE_N);
    for &v in &lwe_s_signed {
        lwe_s.push(v.rem_euclid(OMR_V2_LWE_Q as i64) as u32);
    }
    lwe_s_signed.zeroize();

    let clue_pk = generate_pvw_clue_pk_with(&lwe_s, &mut rng)?;
    let s_poly = RnsPolyV2::from_signed_small(&bfv_s)?;
    let rlk = bfv_v2_keygen_rlk_with(ctx, &s_poly, &mut rng)?;

    Ok((OmrV2SecretKey { bfv_s, lwe_s }, clue_pk, rlk))
}

/// Generates 128-bit lattice-secure `(OmrV2SecretKey, OmrV2CluePublicKey, OmrV2RelinKey)`.
pub fn omr_v2_keygen(
    ctx: &BfvV2Context,
) -> Result<(OmrV2SecretKey, OmrV2CluePublicKey, OmrV2RelinKey), CoreError> {
    omr_v2_keygen_with(ctx, fill_random)
}

/// Deterministically derives `(OmrV2SecretKey, OmrV2CluePublicKey, OmrV2RelinKey)` from a 32-byte seed.
pub fn omr_v2_keygen_from_seed(
    ctx: &BfvV2Context,
    seed: &[u8; 32],
) -> Result<(OmrV2SecretKey, OmrV2CluePublicKey, OmrV2RelinKey), CoreError> {
    let mut drbg = Sha256CtrDrbgV2::new(*seed);
    omr_v2_keygen_with(ctx, |buf| drbg.fill(buf))
}

/// Generates an independently randomized PVW LWE `OmrV2CluePublicKey` for an existing secret.
pub fn omr_v2_generate_clue_public_key(
    sk: &OmrV2SecretKey,
) -> Result<OmrV2CluePublicKey, CoreError> {
    generate_pvw_clue_pk_with(&sk.lwe_s, &mut fill_random)
}

/// Sender creates an IND-CPA PVW LWE clue of `0` under recipient's `clue_pk`
/// using uniform random subset vector `r in {0, 1}^1024` and fresh `CBD_21` error.
pub fn omr_v2_generate_clue(clue_pk: &OmrV2CluePublicKey) -> Result<OmrV2Clue, CoreError> {
    if clue_pk.a_rows.len() != OMR_V2_LWE_M || clue_pk.b_col.len() != OMR_V2_LWE_M {
        return Err(CoreError::InvalidPublicKeyBundle);
    }
    for row in &clue_pk.a_rows {
        if row.len() != OMR_V2_LWE_N {
            return Err(CoreError::InvalidPublicKeyBundle);
        }
    }

    let mut a_out = Vec::with_capacity(OMR_V2_CLUE_COORDS);
    let mut b_out = Vec::with_capacity(OMR_V2_CLUE_COORDS);
    let mut r_bits = [0u8; OMR_V2_LWE_M / 8];
    let fresh_errs = sample_cbd21_vec(OMR_V2_CLUE_COORDS, &mut fill_random)?;

    for coord in 0..OMR_V2_CLUE_COORDS {
        fill_random(&mut r_bits)?;
        let mut a_acc = vec![0u64; OMR_V2_LWE_N];
        let mut b_acc = 0u64;
        for row_idx in 0..OMR_V2_LWE_M {
            let bit = ((r_bits[row_idx / 8] >> (row_idx % 8)) & 1) as u64;
            if bit == 1 {
                let row = &clue_pk.a_rows[row_idx];
                for j in 0..OMR_V2_LWE_N {
                    a_acc[j] += row[j] as u64;
                }
                b_acc += clue_pk.b_col[row_idx] as u64;
            }
        }
        let a_coord: Vec<u32> = a_acc
            .into_iter()
            .map(|v| (v % OMR_V2_LWE_Q) as u32)
            .collect();
        let b_coord = (((b_acc % OMR_V2_LWE_Q) as i64 + fresh_errs[coord])
            .rem_euclid(OMR_V2_LWE_Q as i64)) as u32;
        a_out.push(a_coord);
        b_out.push(b_coord);
    }
    r_bits.zeroize();

    Ok(OmrV2Clue { a: a_out, b: b_out })
}

/// Computes centered PVW LWE decryption differences `d_c = (b_c - <a_c, s>) mod 65537`
/// mapped into `[-32768, +32768]`.
pub fn omr_v2_decrypt_clue_diffs(
    sk: &OmrV2SecretKey,
    clue: &OmrV2Clue,
) -> Result<Vec<i64>, CoreError> {
    if sk.lwe_s.len() != OMR_V2_LWE_N
        || clue.a.len() != OMR_V2_CLUE_COORDS
        || clue.b.len() != OMR_V2_CLUE_COORDS
    {
        return Err(CoreError::MalformedEnvelope);
    }
    let half_q = (OMR_V2_LWE_Q / 2) as i64;
    let mut diffs = Vec::with_capacity(OMR_V2_CLUE_COORDS);
    for coord in 0..OMR_V2_CLUE_COORDS {
        if clue.a[coord].len() != OMR_V2_LWE_N {
            return Err(CoreError::MalformedEnvelope);
        }
        let mut dot = 0u64;
        for j in 0..OMR_V2_LWE_N {
            dot = (dot + (clue.a[coord][j] as u64) * (sk.lwe_s[j] as u64)) % OMR_V2_LWE_Q;
        }
        let raw = ((clue.b[coord] as u64) + OMR_V2_LWE_Q - dot) % OMR_V2_LWE_Q;
        let centered = if (raw as i64) > half_q {
            (raw as i64) - (OMR_V2_LWE_Q as i64)
        } else {
            raw as i64
        };
        diffs.push(centered);
    }
    Ok(diffs)
}

/// Returns `true` iff every clue coordinate decrypts within `[-OMR_V2_RANGE_BOUND, +OMR_V2_RANGE_BOUND]`.
pub fn omr_v2_clue_matches_secret(
    sk: &OmrV2SecretKey,
    clue: &OmrV2Clue,
) -> Result<bool, CoreError> {
    let diffs = omr_v2_decrypt_clue_diffs(sk, clue)?;
    Ok(diffs
        .iter()
        .all(|&d| d.unsigned_abs() <= OMR_V2_RANGE_BOUND))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn omr_v2_security_parameters_meet_128bit_invariants() {
        verify_omr_v2_security_parameters().unwrap();
        assert_eq!(OMR_V2_N, 8192);
        assert_eq!(OMR_V2_T, 65537);
        assert_eq!(OMR_V2_LWE_N, 512);
        assert_eq!(OMR_V2_LWE_M, 1024);
        assert_eq!(OMR_V2_LWE_Q, 65537);
        const { assert!(OMR_V2_SIGMA_MILLIS >= 3200) };
        // Verify log2(Q) <= 218 bits.
        let mut q = U512::ONE;
        for l in 0..OMR_V2_Q_LIMBS {
            q = q.mul_u64(OMR_V2_PRIMES[l].0);
        }
        assert!(q.bit_len() <= OMR_V2_MAX_LOG2_Q_128BIT);
    }

    #[test]
    fn omr_v2_ntt_intt_roundtrip_and_negacyclic_mul_exact() {
        let tbl = LimbNttTables::new(0);
        let q = tbl.q;

        // Round-trip NTT -> INTT on non-trivial polynomial.
        let mut poly = vec![0u64; OMR_V2_N];
        for i in 0..OMR_V2_N {
            poly[i] = ((i as u64).wrapping_mul(1_000_003) + 17) % q;
        }
        let orig = poly.clone();
        tbl.forward(&mut poly);
        tbl.inverse(&mut poly);
        assert_eq!(poly, orig);

        // Negacyclic multiplication check: (X^8191) * (X) == -1 (mod X^8192 + 1, q).
        let mut a = vec![0u64; OMR_V2_N];
        let mut b = vec![0u64; OMR_V2_N];
        a[OMR_V2_N - 1] = 1;
        b[1] = 1;
        let prod = tbl.poly_mul(&a, &b);
        assert_eq!(prod[0], q - 1);
        assert!(prod[1..].iter().all(|&x| x == 0));

        // Sparse multiplication against exact schoolbook in Z_q[X]/(X^8192 + 1).
        let mut x = vec![0u64; OMR_V2_N];
        let mut y = vec![0u64; OMR_V2_N];
        x[0] = 42;
        x[7] = 1337;
        x[8190] = 9999;
        y[0] = 3;
        y[5] = 11;
        y[3] = 7;
        let fast = tbl.poly_mul(&x, &y);

        let mut slow = vec![0u64; OMR_V2_N];
        for i in [0usize, 7, 8190] {
            for j in [0usize, 3, 5] {
                let p = mul_mod(x[i], y[j], q);
                if i + j < OMR_V2_N {
                    slow[i + j] = add_mod(slow[i + j], p, q);
                } else {
                    slow[i + j - OMR_V2_N] = sub_mod(slow[i + j - OMR_V2_N], p, q);
                }
            }
        }
        assert_eq!(fast, slow);
    }

    #[test]
    fn omr_v2_pvw_lwe_clue_matches_owner_and_rejects_other_recipient() {
        let ctx = BfvV2Context::new();
        let (sk_alice, pk_alice, _rlk_alice) = omr_v2_keygen_from_seed(&ctx, &[0x11u8; 32]).unwrap();
        let (sk_bob, _pk_bob, _rlk_bob) = omr_v2_keygen_from_seed(&ctx, &[0x22u8; 32]).unwrap();

        // Dense secret check (no sparse-secret weakness).
        let alice_bfv_hw = sk_alice.bfv_s.iter().filter(|&&v| v != 0).count();
        assert!(alice_bfv_hw > 3000 && alice_bfv_hw < 5500);
        let alice_lwe_hw = sk_alice.lwe_s.iter().filter(|&&v| v != 0).count();
        assert!(alice_lwe_hw > 150 && alice_lwe_hw < 400);

        for _ in 0..4 {
            let clue = omr_v2_generate_clue(&pk_alice).unwrap();
            assert!(omr_v2_clue_matches_secret(&sk_alice, &clue).unwrap());
            assert!(!omr_v2_clue_matches_secret(&sk_bob, &clue).unwrap());
        }
    }

    #[test]
    fn omr_v2_bfv_rlwe_encrypt_decrypt_add_mul_plain_and_ct_mul_roundtrip() {
        let ctx = BfvV2Context::new();
        let (sk, _clue_pk, rlk) = omr_v2_keygen_from_seed(&ctx, &[0x33u8; 32]).unwrap();

        // 1. Full 8192-slot polynomial encrypt/decrypt + homomorphic add/sub.
        let mut p1 = vec![0u32; OMR_V2_N];
        let mut p2 = vec![0u32; OMR_V2_N];
        for i in 0..OMR_V2_N {
            p1[i] = ((i as u32) * 17 + 5) % (OMR_V2_T as u32);
            p2[i] = ((i as u32) * 31 + 12345) % (OMR_V2_T as u32);
        }
        let ct1 = bfv_v2_encrypt_poly(&ctx, &sk, &p1).unwrap();
        let ct2 = bfv_v2_encrypt_poly(&ctx, &sk, &p2).unwrap();
        assert_eq!(bfv_v2_decrypt_poly(&ctx, &sk, &ct1).unwrap(), p1);

        let ct_sum = bfv_v2_add(&ct1, &ct2);
        let dec_sum = bfv_v2_decrypt_poly(&ctx, &sk, &ct_sum).unwrap();
        for i in 0..OMR_V2_N {
            assert_eq!(dec_sum[i], (p1[i] + p2[i]) % (OMR_V2_T as u32));
        }

        let ct_diff = bfv_v2_sub(&ct1, &ct2);
        let dec_diff = bfv_v2_decrypt_poly(&ctx, &sk, &ct_diff).unwrap();
        for i in 0..OMR_V2_N {
            let expected = (p1[i] + (OMR_V2_T as u32) - p2[i]) % (OMR_V2_T as u32);
            assert_eq!(dec_diff[i], expected);
        }

        // 2. Plaintext add & multiply.
        let mut scalar_plain = vec![0u32; OMR_V2_N];
        scalar_plain[0] = 9;
        let ct_pmul = bfv_v2_mul_plain(&ctx, &ct1, &scalar_plain).unwrap();
        let dec_pmul = bfv_v2_decrypt_poly(&ctx, &sk, &ct_pmul).unwrap();
        for i in 0..OMR_V2_N {
            assert_eq!(dec_pmul[i], ((p1[i] as u64 * 9) % OMR_V2_T) as u32);
        }

        // 3. Ciphertext-ciphertext homomorphic multiplication + relinearization!
        let ct_a = bfv_v2_encrypt_scalar(&ctx, &sk, 1234).unwrap();
        let ct_b = bfv_v2_encrypt_scalar(&ctx, &sk, 5678).unwrap();
        let ct_prod = bfv_v2_mul(&ctx, &rlk, &ct_a, &ct_b).unwrap();
        let expected_prod = ((1234u64 * 5678u64) % OMR_V2_T) as u32;
        assert_eq!(bfv_v2_decrypt_scalar(&ctx, &sk, &ct_prod).unwrap(), expected_prod);

        // Second multiplicative depth check: (ct_prod + 7) * Enc(3).
        let mut seven = vec![0u32; OMR_V2_N];
        seven[0] = 7;
        let ct_prod_plus7 = bfv_v2_add_plain(&ctx, &ct_prod, &seven).unwrap();
        let ct_c = bfv_v2_encrypt_scalar(&ctx, &sk, 3).unwrap();
        let ct_depth2 = bfv_v2_mul(&ctx, &rlk, &ct_prod_plus7, &ct_c).unwrap();
        let expected_depth2 = (((expected_prod as u64 + 7) * 3) % OMR_V2_T) as u32;
        assert_eq!(
            bfv_v2_decrypt_scalar(&ctx, &sk, &ct_depth2).unwrap(),
            expected_depth2
        );
    }
}
