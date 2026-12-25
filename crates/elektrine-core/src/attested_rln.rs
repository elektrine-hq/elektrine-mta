//! Elektrine Attested RLN (`elektrine-attested-rln-v2`):
//! Post-quantum, zero-knowledge, hardware-attested Rate-Limiting Nullifiers
//! over the Goldilocks field (`p = 2^64 - 2^32 + 1`) with quadratic extension
//! field `F_{p^2} = F_p[w]/(w^2 - 7)` DEEP-ALI + FRI soundness (>= 128-bit).
//!
//! Cryptographic construction (strictly standard primitives, `#![no_std]`):
//! 1. **In-circuit algebraic hash (`Poseidon2-GL12`)**:
//!    - Width `t = 12` (rate 8, capacity 4), 256-bit digests (`Fe4 = [u64; 4]`).
//!    - S-box `x^7` (`gcd(7, p - 1) = 1`), decomposed via auxiliary column
//!      `u = (x + rc)^3` (`x^7 = u^2 * (x + rc)`) so every AIR constraint has
//!      degree `<= 4`.
//!    - 31 rounds (`R_F = 8` full rounds + `R_P = 23` partial rounds).
//!    - External MDS block matrix `M_E` (`M_4` Horizen/Plonky2 block + outer sum)
//!      and invertible diagonal + all-ones internal matrix `M_I`.
//! 2. **Zero-Knowledge `F_{p^2}` DEEP-ALI + FRI STARK (`TRACE_LEN = 512`, `BLOWUP = 8`)**:
//!    - 14 Poseidon2 permutations × 32 rows = 448 active rows:
//!      - `perm 0`: identity commitment `C = H(s, 0, DOMAIN_COMMIT)`
//!      - `perm 1..=11`: 11-level Merkle inclusion proof (`2,048` leaves per
//!        rolling epoch tree) proving `C ∈ merkle_root`
//!      - `perm 12`: per-(domain, epoch, slot) Shamir slope `a1 = H(s, x, DOMAIN_SLOPE)`
//!        and boundary constraint `y[j] = s[j] + a1[j] * m[j] (mod p)`
//!      - `perm 13`: unlinkable nullifier `N = H(a1, 0, DOMAIN_NULL)`
//!    - Rows `448..512` (64 rows > 40 LDE queries + 4 base-field OOD equations)
//!      are filled with CSPRNG Goldilocks field elements for information-theoretic
//!      zero-knowledge.
//!    - All Fiat-Shamir challenges (`alpha`, OOD point `z ∈ F_{p^2} \ F_p`,
//!      DEEP batcher `beta`, FRI folding challenges `fri_alpha`), quotient chunks,
//!      and FRI folding layers operate over `F_{p^2}` (~120+ bit algebraic soundness).
//!    - 9 FRI rounds folding `4096 -> 8`, 40 distinct queries × 3 bits + 12-bit
//!      FRI PoW grinding = 132-bit query soundness, with deduplicated Merkle
//!      multiproofs keeping headers well under `elektrine-edge`'s 192 KiB cap.
//! 3. **Automatic Cryptographic Slashing**:
//!    - Any second distinct request `m2 != m1` under the same `(domain, epoch, slot)`
//!      must emit the identical nullifier `N` and a second Shamir share `y2`.
//!    - Two points `(m1, y1), (m2, y2)` algebraically recover the full 256-bit
//!      secret `s` in 4 field inversions and permanently prove `H(s, 0) == C`.
//!
//! Bit-compatible with:
//! - Elixir: `Elektrine.Security.AttestedRln`
//! - JavaScript: `apps/elektrine/assets/js/attested_rln.js`
//! - Edge Rust verifier: `elektrine_edge::attested_rln`

extern crate alloc;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use data_encoding::BASE64URL_NOPAD;
use ed25519_dalek::{Signature as EdSignature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

pub const RLN_PROTOCOL_VERSION: &str = "elektrine-attested-rln-v2";
pub const GOLDILOCKS_PRIME: u64 = 0xFFFF_FFFF_0000_0001; // 2^64 - 2^32 + 1
pub const FP2_NON_RESIDUE: u64 = 7; // Quadratic non-residue mod p: 7^((p-1)/2) == p - 1
pub const COSET_SHIFT: u64 = 7;
pub const TWO_ADIC_ROOT_32: u64 = 0x1856_29DC_DA58_878C;
pub const INV_2: u64 = 0x7FFF_FFFF_8000_0001;

pub const POSEIDON_WIDTH: usize = 12;
pub const POSEIDON_ROUNDS: usize = 31; // 4 full + 23 partial + 4 full
pub const POSEIDON_HALF_FULL: usize = 4;
pub const POSEIDON_PARTIAL_START: usize = 4;
pub const POSEIDON_PARTIAL_END: usize = 27; // exclusive

pub const MERKLE_DEPTH: usize = 11; // 2,048 leaves per rolling tree
pub const MERKLE_MAX_LEAVES: usize = 1usize << MERKLE_DEPTH;
pub const NUM_PERMS: usize = 14; // commit + 11 merkle + slope + nullifier
pub const ROWS_PER_PERM: usize = 32;
pub const ACTIVE_ROWS: usize = NUM_PERMS * ROWS_PER_PERM; // 448
pub const TRACE_LEN: usize = 1024; // 576 independent ZK blinding rows per trace column (>> 76 + 4)
pub const TRACE_WIDTH: usize = 29; // 12 S + 12 U + 4 SEC + 1 BIT
pub const QUOTIENT_CHUNKS: usize = 3; // 3 F_{p^2} chunks (6 base-field columns)
pub const BLOWUP: usize = 8;
pub const LDE_LEN: usize = TRACE_LEN * BLOWUP; // 8192
pub const COMP_LEN: usize = TRACE_LEN * 4; // 4096 (> 3 * 1024)
pub const FRI_ROUNDS: usize = 10; // 8192 -> 8
pub const NUM_QUERIES: usize = 76; // 76 * 3 + 14 = 242-bit conjectured, 76 * 1.5 + 14 = 128-bit proven Johnson soundness
pub const FRI_POW_BITS: u32 = 14;
pub const NUM_CONSTRAINTS: usize = 102;
pub const NUM_DEEP_TERMS: usize = TRACE_WIDTH * 2 + QUOTIENT_CHUNKS; // 61

pub const DOMAIN_COMMIT: u64 = 0x524C_4E01;
pub const DOMAIN_MERKLE: u64 = 0x524C_4E02;
pub const DOMAIN_SLOPE: u64 = 0x524C_4E03;
pub const DOMAIN_NULLIFIER: u64 = 0x524C_4E04;

pub const DIAG_INTERNAL: [u64; POSEIDON_WIDTH] = [3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41];

const P128: u128 = GOLDILOCKS_PRIME as u128;
const TWO64_MOD_P: u128 = 0xFFFF_FFFF;

pub type Fe4 = [u64; 4];
pub type Fp2 = [u64; 2];

pub const FP2_ZERO: Fp2 = [0, 0];
pub const FP2_ONE: Fp2 = [1, 0];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RlnError {
    InvalidInput(&'static str),
    InvalidWitness(&'static str),
    InvalidProof(&'static str),
    SlashingFailed(&'static str),
    RandomnessFailed,
}

impl core::fmt::Display for RlnError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidInput(m) => write!(f, "invalid input: {m}"),
            Self::InvalidWitness(m) => write!(f, "invalid witness: {m}"),
            Self::InvalidProof(m) => write!(f, "invalid proof: {m}"),
            Self::SlashingFailed(m) => write!(f, "slashing failed: {m}"),
            Self::RandomnessFailed => write!(f, "csprng failed"),
        }
    }
}

// ---------------------------------------------------------------------------
// Goldilocks Field Arithmetic (F_p, p = 2^64 - 2^32 + 1)
// ---------------------------------------------------------------------------

#[inline]
pub const fn gf_add(a: u64, b: u64) -> u64 {
    ((a as u128 + b as u128) % P128) as u64
}

#[inline]
pub const fn gf_sub(a: u64, b: u64) -> u64 {
    if a >= b {
        a - b
    } else {
        a + (GOLDILOCKS_PRIME - b)
    }
}

#[inline]
pub const fn gf_mul(a: u64, b: u64) -> u64 {
    ((a as u128 * b as u128) % P128) as u64
}

pub fn gf_pow(mut base: u64, mut exp: u64) -> u64 {
    let mut acc = 1u64;
    base %= GOLDILOCKS_PRIME;
    while exp > 0 {
        if (exp & 1) == 1 {
            acc = gf_mul(acc, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    acc
}

#[inline]
pub fn gf_inv(a: u64) -> Option<u64> {
    if a == 0 {
        None
    } else {
        Some(gf_pow(a, GOLDILOCKS_PRIME - 2))
    }
}

pub fn gf_root_of_unity(n: usize) -> u64 {
    debug_assert!(n.is_power_of_two() && n >= 1);
    let k = n.trailing_zeros();
    debug_assert!(k <= 32);
    gf_pow(TWO_ADIC_ROOT_32, 1u64 << (32 - k))
}

pub fn digest_to_fe(bytes: &[u8; 32]) -> u64 {
    let w0 = u64::from_le_bytes(bytes[0..8].try_into().expect("8 bytes"));
    let w1 = u64::from_le_bytes(bytes[8..16].try_into().expect("8 bytes"));
    let w2 = u64::from_le_bytes(bytes[16..24].try_into().expect("8 bytes"));
    let w3 = u64::from_le_bytes(bytes[24..32].try_into().expect("8 bytes"));

    let mut acc = (w3 as u128) % P128;
    acc = (acc * TWO64_MOD_P + w2 as u128) % P128;
    acc = (acc * TWO64_MOD_P + w1 as u128) % P128;
    acc = (acc * TWO64_MOD_P + w0 as u128) % P128;
    acc as u64
}

pub fn bytes_to_fe4(label: &[u8], payload: &[u8]) -> Fe4 {
    let mut out = [0u64; 4];
    for (j, slot) in out.iter_mut().enumerate() {
        let mut h = Sha256::new();
        h.update(label);
        h.update([j as u8]);
        h.update(payload);
        let d: [u8; 32] = h.finalize().into();
        *slot = digest_to_fe(&d);
    }
    out
}

pub fn fe4_to_bytes(fe: &Fe4) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&fe[i].to_le_bytes());
    }
    out
}

pub fn bytes_as_fe4(bytes: &[u8]) -> Result<Fe4, RlnError> {
    if bytes.len() != 32 {
        return Err(RlnError::InvalidInput("fe4 must be 32 bytes"));
    }
    let mut out = [0u64; 4];
    for i in 0..4 {
        let v = u64::from_le_bytes(bytes[i * 8..(i + 1) * 8].try_into().expect("8 bytes"));
        if v >= GOLDILOCKS_PRIME {
            return Err(RlnError::InvalidInput("field element out of range"));
        }
        out[i] = v;
    }
    Ok(out)
}

pub fn fe4_to_hex(fe: &Fe4) -> String {
    data_encoding::HEXLOWER.encode(&fe4_to_bytes(fe))
}

pub fn hex_to_fe4(hex: &str) -> Result<Fe4, RlnError> {
    let raw = data_encoding::HEXLOWER_PERMISSIVE
        .decode(hex.trim().as_bytes())
        .map_err(|_| RlnError::InvalidInput("invalid hex"))?;
    bytes_as_fe4(&raw)
}

pub fn fe4_valid(fe: &Fe4) -> bool {
    fe.iter().all(|&v| v < GOLDILOCKS_PRIME)
}

fn batch_inv(values: &[u64]) -> Result<Vec<u64>, RlnError> {
    if values.is_empty() {
        return Ok(Vec::new());
    }
    let mut prefix = Vec::with_capacity(values.len());
    let mut acc = 1u64;
    for &v in values {
        if v == 0 {
            return Err(RlnError::InvalidInput("zero inverse in batch_inv"));
        }
        prefix.push(acc);
        acc = gf_mul(acc, v);
    }
    let mut inv_acc = gf_inv(acc).ok_or(RlnError::InvalidInput("zero inverse"))?;
    let mut out = vec![0u64; values.len()];
    for i in (0..values.len()).rev() {
        out[i] = gf_mul(prefix[i], inv_acc);
        inv_acc = gf_mul(inv_acc, values[i]);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Quadratic Extension Field F_{p^2} = F_p[w]/(w^2 - 7)
// ---------------------------------------------------------------------------

#[inline]
pub const fn fp2_from_base(x: u64) -> Fp2 {
    [x, 0]
}

#[inline]
pub const fn fp2_valid(a: Fp2) -> bool {
    a[0] < GOLDILOCKS_PRIME && a[1] < GOLDILOCKS_PRIME
}

#[inline]
pub const fn fp2_add(a: Fp2, b: Fp2) -> Fp2 {
    [gf_add(a[0], b[0]), gf_add(a[1], b[1])]
}

#[inline]
pub const fn fp2_add_base(a: Fp2, b: u64) -> Fp2 {
    [gf_add(a[0], b), a[1]]
}

#[inline]
pub const fn fp2_sub(a: Fp2, b: Fp2) -> Fp2 {
    [gf_sub(a[0], b[0]), gf_sub(a[1], b[1])]
}

#[inline]
pub const fn fp2_sub_base(a: Fp2, b: u64) -> Fp2 {
    [gf_sub(a[0], b), a[1]]
}

#[inline]
pub const fn fp2_scale(a: Fp2, s: u64) -> Fp2 {
    [gf_mul(a[0], s), gf_mul(a[1], s)]
}

#[inline]
pub const fn fp2_mul(a: Fp2, b: Fp2) -> Fp2 {
    let c0 = gf_add(
        gf_mul(a[0], b[0]),
        gf_mul(FP2_NON_RESIDUE, gf_mul(a[1], b[1])),
    );
    let c1 = gf_add(gf_mul(a[0], b[1]), gf_mul(a[1], b[0]));
    [c0, c1]
}

pub fn fp2_pow(mut base: Fp2, mut exp: u64) -> Fp2 {
    let mut acc = FP2_ONE;
    while exp > 0 {
        if (exp & 1) == 1 {
            acc = fp2_mul(acc, base);
        }
        base = fp2_mul(base, base);
        exp >>= 1;
    }
    acc
}

#[inline]
pub fn fp2_inv(a: Fp2) -> Option<Fp2> {
    let norm = gf_sub(
        gf_mul(a[0], a[0]),
        gf_mul(FP2_NON_RESIDUE, gf_mul(a[1], a[1])),
    );
    let inv_norm = gf_inv(norm)?;
    Some([gf_mul(a[0], inv_norm), gf_mul(gf_sub(0, a[1]), inv_norm)])
}

fn fp2_batch_inv(values: &[Fp2]) -> Result<Vec<Fp2>, RlnError> {
    if values.is_empty() {
        return Ok(Vec::new());
    }
    let mut prefix = Vec::with_capacity(values.len());
    let mut acc = FP2_ONE;
    for &v in values {
        if v == FP2_ZERO {
            return Err(RlnError::InvalidInput("zero inverse in fp2_batch_inv"));
        }
        prefix.push(acc);
        acc = fp2_mul(acc, v);
    }
    let mut inv_acc = fp2_inv(acc).ok_or(RlnError::InvalidInput("zero fp2 inverse"))?;
    let mut out = vec![FP2_ZERO; values.len()];
    for i in (0..values.len()).rev() {
        out[i] = fp2_mul(prefix[i], inv_acc);
        inv_acc = fp2_mul(inv_acc, values[i]);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// NTT / Polynomial Evaluation
// ---------------------------------------------------------------------------

fn ntt(values: &mut [u64], invert: bool) {
    let n = values.len();
    debug_assert!(n.is_power_of_two());

    let mut j = 0usize;
    for i in 1..n {
        let mut bit = n >> 1;
        while (j & bit) != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            values.swap(i, j);
        }
    }

    let mut w_n = gf_root_of_unity(n);
    if invert {
        w_n = gf_inv(w_n).expect("root nonzero");
    }

    let mut len = 2usize;
    while len <= n {
        let wlen = gf_pow(w_n, (n / len) as u64);
        let half = len / 2;
        for start in (0..n).step_by(len) {
            let mut w = 1u64;
            for k in 0..half {
                let u = values[start + k];
                let v = gf_mul(values[start + k + half], w);
                values[start + k] = gf_add(u, v);
                values[start + k + half] = gf_sub(u, v);
                w = gf_mul(w, wlen);
            }
        }
        len <<= 1;
    }

    if invert {
        let inv_n = gf_inv(n as u64).expect("n nonzero");
        for v in values.iter_mut() {
            *v = gf_mul(*v, inv_n);
        }
    }
}

fn interpolate_column(col: &[u64; TRACE_LEN]) -> [u64; TRACE_LEN] {
    let mut coeffs = *col;
    ntt(&mut coeffs, true);
    coeffs
}

fn eval_poly_fp2(coeffs: &[u64], x: Fp2) -> Fp2 {
    let mut acc = FP2_ZERO;
    for &c in coeffs.iter().rev() {
        acc = fp2_add_base(fp2_mul(acc, x), c);
    }
    acc
}

fn evaluate_coset(coeffs: &[u64], out_len: usize, shift: u64) -> Vec<u64> {
    debug_assert!(out_len >= coeffs.len() && out_len.is_power_of_two());
    let mut buf = vec![0u64; out_len];
    let mut s_pow = 1u64;
    for (i, &c) in coeffs.iter().enumerate() {
        buf[i] = gf_mul(c, s_pow);
        s_pow = gf_mul(s_pow, shift);
    }
    ntt(&mut buf, false);
    buf
}

fn interpolate_coset(evals: &[u64], shift: u64) -> Vec<u64> {
    let mut coeffs = evals.to_vec();
    ntt(&mut coeffs, true);
    let inv_shift = gf_inv(shift).expect("shift nonzero");
    let mut inv_pow = 1u64;
    for c in coeffs.iter_mut() {
        *c = gf_mul(*c, inv_pow);
        inv_pow = gf_mul(inv_pow, inv_shift);
    }
    coeffs
}

// ---------------------------------------------------------------------------
// Poseidon2-GL12 Algebraic Hash (t = 12, d = 7, R_F = 8, R_P = 23)
// ---------------------------------------------------------------------------

pub fn poseidon2_round_constants() -> [[u64; POSEIDON_WIDTH]; ROWS_PER_PERM] {
    let mut rc = [[0u64; POSEIDON_WIDTH]; ROWS_PER_PERM];
    for (step, rc_row) in rc.iter_mut().enumerate().take(POSEIDON_ROUNDS) {
        let is_full = !(POSEIDON_PARTIAL_START..POSEIDON_PARTIAL_END).contains(&step);
        if is_full {
            for (i, slot) in rc_row.iter_mut().enumerate().take(POSEIDON_WIDTH) {
                let mut h = Sha256::new();
                h.update(b"elektrine-rln-p2-rc-v1\0");
                h.update([step as u8, i as u8]);
                let d: [u8; 32] = h.finalize().into();
                *slot = digest_to_fe(&d);
            }
        } else {
            let mut h = Sha256::new();
            h.update(b"elektrine-rln-p2-rc-v1\0");
            h.update([step as u8, 0u8]);
            let d: [u8; 32] = h.finalize().into();
            rc_row[0] = digest_to_fe(&d);
        }
    }
    rc
}

/// Applies the Poseidon2 4x4 MDS block matrix `M_4` to 4 field elements.
#[inline]
fn apply_m4(x0: u64, x1: u64, x2: u64, x3: u64) -> [u64; 4] {
    // M_4 = [[5,7,1,3],[4,6,1,1],[1,3,5,7],[1,1,4,6]]
    let y0 = gf_add(
        gf_add(gf_mul(5, x0), gf_mul(7, x1)),
        gf_add(x2, gf_mul(3, x3)),
    );
    let y1 = gf_add(gf_add(gf_mul(4, x0), gf_mul(6, x1)), gf_add(x2, x3));
    let y2 = gf_add(
        gf_add(x0, gf_mul(3, x1)),
        gf_add(gf_mul(5, x2), gf_mul(7, x3)),
    );
    let y3 = gf_add(gf_add(x0, x1), gf_add(gf_mul(4, x2), gf_mul(6, x3)));
    [y0, y1, y2, y3]
}

/// External (full-round) linear layer `M_E`: block `M_4` + chunk-wise outer sum.
pub fn apply_external_mds(state: &[u64; POSEIDON_WIDTH]) -> [u64; POSEIDON_WIDTH] {
    let mut y = [0u64; POSEIDON_WIDTH];
    for blk in 0..3 {
        let base = blk * 4;
        let m = apply_m4(
            state[base],
            state[base + 1],
            state[base + 2],
            state[base + 3],
        );
        y[base..base + 4].copy_from_slice(&m);
    }
    let mut sums = [0u64; 4];
    for k in 0..4 {
        sums[k] = gf_add(gf_add(y[k], y[k + 4]), y[k + 8]);
    }
    let mut out = [0u64; POSEIDON_WIDTH];
    for i in 0..POSEIDON_WIDTH {
        out[i] = gf_add(y[i], sums[i & 3]);
    }
    out
}

/// Internal (partial-round) linear layer `M_I`: `diag[i] * v[i] + sum_k v[k]`.
pub fn apply_internal_mds(state: &[u64; POSEIDON_WIDTH]) -> [u64; POSEIDON_WIDTH] {
    let mut total = 0u64;
    for &v in state.iter() {
        total = gf_add(total, v);
    }
    let mut out = [0u64; POSEIDON_WIDTH];
    for i in 0..POSEIDON_WIDTH {
        out[i] = gf_add(gf_mul(DIAG_INTERNAL[i], state[i]), total);
    }
    out
}

#[inline]
fn sbox_cube(x: u64) -> u64 {
    gf_mul(gf_mul(x, x), x)
}

#[inline]
fn sbox_pow7_from_cube(x: u64, u_cube: u64) -> u64 {
    gf_mul(gf_mul(u_cube, u_cube), x)
}

#[inline]
fn fp2_sbox_cube(x: Fp2) -> Fp2 {
    fp2_mul(fp2_mul(x, x), x)
}

#[inline]
fn fp2_sbox_pow7_from_cube(x: Fp2, u_cube: Fp2) -> Fp2 {
    fp2_mul(fp2_mul(u_cube, u_cube), x)
}

fn fp2_apply_external_mds(state: &[Fp2; POSEIDON_WIDTH]) -> [Fp2; POSEIDON_WIDTH] {
    let c0: [u64; POSEIDON_WIDTH] = core::array::from_fn(|i| state[i][0]);
    let c1: [u64; POSEIDON_WIDTH] = core::array::from_fn(|i| state[i][1]);
    let o0 = apply_external_mds(&c0);
    let o1 = apply_external_mds(&c1);
    core::array::from_fn(|i| [o0[i], o1[i]])
}

fn fp2_apply_internal_mds(state: &[Fp2; POSEIDON_WIDTH]) -> [Fp2; POSEIDON_WIDTH] {
    let c0: [u64; POSEIDON_WIDTH] = core::array::from_fn(|i| state[i][0]);
    let c1: [u64; POSEIDON_WIDTH] = core::array::from_fn(|i| state[i][1]);
    let o0 = apply_internal_mds(&c0);
    let o1 = apply_internal_mds(&c1);
    core::array::from_fn(|i| [o0[i], o1[i]])
}

pub fn poseidon2_permute(state: &mut [u64; POSEIDON_WIDTH]) {
    let rc = poseidon2_round_constants();
    for (step, rc_step) in rc.iter().enumerate().take(POSEIDON_ROUNDS) {
        let is_full = !(POSEIDON_PARTIAL_START..POSEIDON_PARTIAL_END).contains(&step);
        if is_full {
            let mut sboxed = [0u64; POSEIDON_WIDTH];
            for i in 0..POSEIDON_WIDTH {
                let x = gf_add(state[i], rc_step[i]);
                let u = sbox_cube(x);
                sboxed[i] = sbox_pow7_from_cube(x, u);
            }
            *state = apply_external_mds(&sboxed);
        } else {
            let mut sboxed = *state;
            let x0 = gf_add(state[0], rc_step[0]);
            let u0 = sbox_cube(x0);
            sboxed[0] = sbox_pow7_from_cube(x0, u0);
            *state = apply_internal_mds(&sboxed);
        }
    }
}

pub fn poseidon2_compress(left: &Fe4, right: &Fe4, domain: u64) -> Fe4 {
    let mut state = [0u64; POSEIDON_WIDTH];
    state[0..4].copy_from_slice(left);
    state[4..8].copy_from_slice(right);
    state[8] = domain;
    poseidon2_permute(&mut state);
    [state[0], state[1], state[2], state[3]]
}

// ---------------------------------------------------------------------------
// High-Level RLN Primitives: Identity, Scope, Nullifier, Share, Slashing
// ---------------------------------------------------------------------------

pub fn commit_identity(secret: &Fe4) -> Fe4 {
    poseidon2_compress(secret, &[0u64; 4], DOMAIN_COMMIT)
}

pub fn derive_scope(domain: &str, epoch: &str, slot: u32) -> Fe4 {
    let normalized = domain.trim().to_ascii_lowercase();
    let payload = format!("{normalized}\0{}\0{slot}", epoch.trim());
    bytes_to_fe4(b"elektrine-rln-scope-v1\0", payload.as_bytes())
}

pub fn hash_message(message: &[u8]) -> Fe4 {
    bytes_to_fe4(b"elektrine-rln-msg-v1\0", message)
}

pub fn derive_slope(secret: &Fe4, scope_x: &Fe4) -> Fe4 {
    poseidon2_compress(secret, scope_x, DOMAIN_SLOPE)
}

pub fn derive_nullifier(slope_a1: &Fe4) -> Fe4 {
    poseidon2_compress(slope_a1, &[0u64; 4], DOMAIN_NULLIFIER)
}

pub fn compute_share(secret: &Fe4, slope_a1: &Fe4, msg_m: &Fe4) -> Fe4 {
    let mut y = [0u64; 4];
    for j in 0..4 {
        y[j] = gf_add(secret[j], gf_mul(slope_a1[j], msg_m[j]));
    }
    y
}

/// Recovers the 256-bit secret `s` from two distinct Shamir shares `(m1, y1)`
/// and `(m2, y2)` emitted under the same `(domain, epoch, slot)` nullifier.
///
/// Verifies that the recovered secret reproduces `expected_nullifier` (when
/// provided) so forged slash attempts are rejected.
pub fn recover_secret_from_shares(
    scope_x: &Fe4,
    expected_nullifier: &Fe4,
    msg_m1: &Fe4,
    share_y1: &Fe4,
    msg_m2: &Fe4,
    share_y2: &Fe4,
) -> Result<Fe4, RlnError> {
    if !fe4_valid(scope_x)
        || !fe4_valid(expected_nullifier)
        || !fe4_valid(msg_m1)
        || !fe4_valid(share_y1)
        || !fe4_valid(msg_m2)
        || !fe4_valid(share_y2)
    {
        return Err(RlnError::SlashingFailed("field element out of range"));
    }

    let mut secret = [0u64; 4];
    let mut slope = [0u64; 4];
    for j in 0..4 {
        let dm = gf_sub(msg_m2[j], msg_m1[j]);
        let inv_dm = gf_inv(dm).ok_or(RlnError::SlashingFailed(
            "duplicate message lane; shares not distinct",
        ))?;
        let dy = gf_sub(share_y2[j], share_y1[j]);
        slope[j] = gf_mul(dy, inv_dm);
        secret[j] = gf_sub(share_y1[j], gf_mul(slope[j], msg_m1[j]));
    }

    let derived_slope = derive_slope(&secret, scope_x);
    let derived_null = derive_nullifier(&derived_slope);
    if derived_slope != slope || derived_null != *expected_nullifier {
        return Err(RlnError::SlashingFailed(
            "recovered secret does not match scope/nullifier",
        ));
    }

    Ok(secret)
}

/// Verifies a standalone slash proof `(secret -> commitment)`.
pub fn verify_slash_secret(secret: &Fe4, expected_commitment: &Fe4) -> bool {
    if !fe4_valid(secret) || !fe4_valid(expected_commitment) {
        return false;
    }
    let derived = commit_identity(secret);
    let a = fe4_to_bytes(&derived);
    let b = fe4_to_bytes(expected_commitment);
    bool::from(a.ct_eq(&b))
}

// ---------------------------------------------------------------------------
// Fixed-Depth Poseidons2 Merkle Tree (Depth = 11, up to 2,048 leaves)
// ---------------------------------------------------------------------------

pub fn merkle_zero_hashes() -> [Fe4; MERKLE_DEPTH + 1] {
    let mut zeros = [[0u64; 4]; MERKLE_DEPTH + 1];
    for lvl in 0..MERKLE_DEPTH {
        zeros[lvl + 1] = poseidon2_compress(&zeros[lvl], &zeros[lvl], DOMAIN_MERKLE);
    }
    zeros
}

pub fn merkle_root_and_path(
    leaves: &[Fe4],
    leaf_index: usize,
) -> Result<(Fe4, Vec<Fe4>, Vec<bool>), RlnError> {
    if leaves.is_empty() || leaves.len() > MERKLE_MAX_LEAVES {
        return Err(RlnError::InvalidInput("leaf count out of bounds"));
    }
    if leaf_index >= leaves.len() {
        return Err(RlnError::InvalidInput("leaf_index out of bounds"));
    }
    for leaf in leaves {
        if !fe4_valid(leaf) {
            return Err(RlnError::InvalidInput("leaf out of range"));
        }
    }

    let zeros = merkle_zero_hashes();
    let mut level: Vec<Fe4> = leaves.to_vec();
    let mut siblings = Vec::with_capacity(MERKLE_DEPTH);
    let mut path_bits = Vec::with_capacity(MERKLE_DEPTH);
    let mut idx = leaf_index;

    for zero in zeros.iter().take(MERKLE_DEPTH) {
        let is_right = (idx & 1) == 1;
        let sib_idx = idx ^ 1;
        let sib = level.get(sib_idx).copied().unwrap_or(*zero);
        siblings.push(sib);
        path_bits.push(is_right);

        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in 0..next_len {
            let l = level[pair * 2];
            let r = level.get(pair * 2 + 1).copied().unwrap_or(*zero);
            next_level.push(poseidon2_compress(&l, &r, DOMAIN_MERKLE));
        }
        level = next_level;
        idx >>= 1;
    }

    Ok((level[0], siblings, path_bits))
}

pub fn verify_merkle_path(
    leaf: &Fe4,
    siblings: &[Fe4],
    path_bits: &[bool],
    expected_root: &Fe4,
) -> bool {
    if siblings.len() != MERKLE_DEPTH || path_bits.len() != MERKLE_DEPTH {
        return false;
    }
    let mut cur = *leaf;
    for lvl in 0..MERKLE_DEPTH {
        cur = if path_bits[lvl] {
            poseidon2_compress(&siblings[lvl], &cur, DOMAIN_MERKLE)
        } else {
            poseidon2_compress(&cur, &siblings[lvl], DOMAIN_MERKLE)
        };
    }
    cur == *expected_root
}

// ---------------------------------------------------------------------------
// Preprocessed Selector & Round-Constant Polynomials
// ---------------------------------------------------------------------------

struct PreprocessedAir {
    sel_full: [u64; TRACE_LEN],
    sel_partial: [u64; TRACE_LEN],
    sel_merkle_load: [u64; TRACE_LEN],
    sel_sec_const: [u64; TRACE_LEN],
    rc: [[u64; TRACE_LEN]; POSEIDON_WIDTH],
}

impl PreprocessedAir {
    fn build() -> Self {
        let rc_table = poseidon2_round_constants();
        let mut sel_full = [0u64; TRACE_LEN];
        let mut sel_partial = [0u64; TRACE_LEN];
        let mut sel_merkle_load = [0u64; TRACE_LEN];
        let mut sel_sec_const = [0u64; TRACE_LEN];
        let mut rc = [[0u64; TRACE_LEN]; POSEIDON_WIDTH];

        for row in 0..ACTIVE_ROWS {
            let step = row & 31;
            let perm = row >> 5;

            if row < ACTIVE_ROWS - 1 {
                sel_sec_const[row] = 1;
            }

            if step < POSEIDON_ROUNDS {
                let is_full = !(POSEIDON_PARTIAL_START..POSEIDON_PARTIAL_END).contains(&step);
                if is_full {
                    sel_full[row] = 1;
                    for i in 0..POSEIDON_WIDTH {
                        rc[i][row] = rc_table[step][i];
                    }
                } else {
                    sel_partial[row] = 1;
                    rc[0][row] = rc_table[step][0];
                }
            } else if step == 31 && perm < MERKLE_DEPTH {
                // Transitions from perm 0..10 output (rows 31, 63, ..., 351) into Merkle perm 1..11
                sel_merkle_load[row] = 1;
            }
        }

        Self {
            sel_full: interpolate_column(&sel_full),
            sel_partial: interpolate_column(&sel_partial),
            sel_merkle_load: interpolate_column(&sel_merkle_load),
            sel_sec_const: interpolate_column(&sel_sec_const),
            rc: core::array::from_fn(|i| interpolate_column(&rc[i])),
        }
    }

    fn eval_at_fp2(&self, x: Fp2) -> PreprocessedPointFp2 {
        PreprocessedPointFp2 {
            sel_full: eval_poly_fp2(&self.sel_full, x),
            sel_partial: eval_poly_fp2(&self.sel_partial, x),
            sel_merkle_load: eval_poly_fp2(&self.sel_merkle_load, x),
            sel_sec_const: eval_poly_fp2(&self.sel_sec_const, x),
            rc: core::array::from_fn(|i| eval_poly_fp2(&self.rc[i], x)),
        }
    }
}

struct PreprocessedPoint {
    sel_full: u64,
    sel_partial: u64,
    sel_merkle_load: u64,
    sel_sec_const: u64,
    rc: [u64; POSEIDON_WIDTH],
}

struct PreprocessedPointFp2 {
    sel_full: Fp2,
    sel_partial: Fp2,
    sel_merkle_load: Fp2,
    sel_sec_const: Fp2,
    rc: [Fp2; POSEIDON_WIDTH],
}

// ---------------------------------------------------------------------------
// SHA-256 Merkle Trees (Deduplicated Batch Multiproofs)
// ---------------------------------------------------------------------------

struct StarkMerkleTree {
    nodes: Vec<[u8; 32]>, // 1-indexed binary heap; leaves at [n..2n)
    leaf_count: usize,
}

impl StarkMerkleTree {
    fn from_leaves(leaves: Vec<[u8; 32]>) -> Self {
        let n = leaves.len();
        debug_assert!(n.is_power_of_two() && n >= 1);
        let mut nodes = vec![[0u8; 32]; 2 * n];
        nodes[n..2 * n].copy_from_slice(&leaves);
        for i in (1..n).rev() {
            nodes[i] = hash_stark_node(&nodes[2 * i], &nodes[2 * i + 1]);
        }
        Self {
            nodes,
            leaf_count: n,
        }
    }

    fn root(&self) -> [u8; 32] {
        self.nodes[1]
    }

    /// Generates a canonical deduplicated Merkle multiproof for a strictly
    /// ascending, unique slice of leaf indices.
    fn open_batch(&self, sorted_indices: &[usize]) -> Vec<[u8; 32]> {
        debug_assert!(!sorted_indices.is_empty());
        let depth = self.leaf_count.trailing_zeros() as usize;
        let mut cur_nodes: Vec<usize> = sorted_indices
            .iter()
            .map(|&idx| self.leaf_count + idx)
            .collect();
        let mut siblings = Vec::new();
        for _ in 0..depth {
            let mut next_nodes = Vec::with_capacity(cur_nodes.len());
            let mut i = 0;
            while i < cur_nodes.len() {
                let node = cur_nodes[i];
                if i + 1 < cur_nodes.len() && cur_nodes[i + 1] == (node ^ 1) {
                    next_nodes.push(node >> 1);
                    i += 2;
                } else {
                    siblings.push(self.nodes[node ^ 1]);
                    next_nodes.push(node >> 1);
                    i += 1;
                }
            }
            cur_nodes = next_nodes;
        }
        siblings
    }
}

fn hash_stark_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"rln-stark-node\0");
    h.update(left);
    h.update(right);
    h.finalize().into()
}

fn hash_u64_slice_leaf(prefix: &[u8], values: &[u64]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(prefix);
    for &v in values {
        h.update(v.to_le_bytes());
    }
    h.finalize().into()
}

fn verify_stark_merkle_batch(
    root: &[u8; 32],
    leaf_count: usize,
    sorted_leaves: &[(usize, [u8; 32])],
    siblings: &[[u8; 32]],
) -> bool {
    if sorted_leaves.is_empty() || !leaf_count.is_power_of_two() {
        return false;
    }
    let depth = leaf_count.trailing_zeros() as usize;
    let mut cur: Vec<(usize, [u8; 32])> = sorted_leaves
        .iter()
        .map(|&(idx, hash)| (leaf_count + idx, hash))
        .collect();
    let mut sib_cursor = 0usize;
    for _ in 0..depth {
        let mut next = Vec::with_capacity(cur.len());
        let mut i = 0;
        while i < cur.len() {
            let (node, h) = cur[i];
            if i + 1 < cur.len() && cur[i + 1].0 == (node ^ 1) {
                let parent = hash_stark_node(&h, &cur[i + 1].1);
                next.push((node >> 1, parent));
                i += 2;
            } else {
                let Some(sib_h) = siblings.get(sib_cursor) else {
                    return false;
                };
                sib_cursor += 1;
                let parent = if (node & 1) == 0 {
                    hash_stark_node(&h, sib_h)
                } else {
                    hash_stark_node(sib_h, &h)
                };
                next.push((node >> 1, parent));
                i += 1;
            }
        }
        cur = next;
    }
    sib_cursor == siblings.len()
        && cur.len() == 1
        && cur[0].0 == 1
        && bool::from(cur[0].1.ct_eq(root))
}

fn encode_hashes_b64url(hashes: &[[u8; 32]]) -> String {
    let mut buf = Vec::with_capacity(hashes.len() * 32);
    for h in hashes {
        buf.extend_from_slice(h);
    }
    BASE64URL_NOPAD.encode(&buf)
}

fn decode_hashes_b64url(b64: &str) -> Result<Vec<[u8; 32]>, RlnError> {
    let raw = BASE64URL_NOPAD
        .decode(b64.trim().as_bytes())
        .map_err(|_| RlnError::InvalidProof("invalid base64url hash batch"))?;
    if !raw.len().is_multiple_of(32) {
        return Err(RlnError::InvalidProof(
            "hash batch length not multiple of 32",
        ));
    }
    let count = raw.len() / 32;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let mut h = [0u8; 32];
        h.copy_from_slice(&raw[i * 32..(i + 1) * 32]);
        out.push(h);
    }
    Ok(out)
}

fn encode_u64s_b64url(vals: &[u64]) -> String {
    let mut buf = Vec::with_capacity(vals.len() * 8);
    for &v in vals {
        buf.extend_from_slice(&v.to_le_bytes());
    }
    BASE64URL_NOPAD.encode(&buf)
}

fn decode_u64s_b64url(b64: &str, expected_count: usize) -> Result<Vec<u64>, RlnError> {
    let raw = BASE64URL_NOPAD
        .decode(b64.trim().as_bytes())
        .map_err(|_| RlnError::InvalidProof("invalid base64url fe array"))?;
    if raw.len() != expected_count * 8 {
        return Err(RlnError::InvalidProof("unexpected fe array byte length"));
    }
    let mut out = Vec::with_capacity(expected_count);
    for i in 0..expected_count {
        let v = u64::from_le_bytes(raw[i * 8..(i + 1) * 8].try_into().expect("8 bytes"));
        if v >= GOLDILOCKS_PRIME {
            return Err(RlnError::InvalidProof("packed field element out of range"));
        }
        out.push(v);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Deterministic Fiat-Shamir Transcript (F_{p^2} challenges + 12-bit FRI PoW)
// ---------------------------------------------------------------------------

struct Transcript {
    state: [u8; 32],
}

impl Transcript {
    fn new(pub_in: &RlnPublicInputs) -> Self {
        let mut h = Sha256::new();
        h.update(b"elektrine-attested-rln-stark-v2\0");
        h.update(fe4_to_bytes(&pub_in.merkle_root));
        h.update(fe4_to_bytes(&pub_in.scope_x));
        h.update(fe4_to_bytes(&pub_in.msg_m));
        h.update(fe4_to_bytes(&pub_in.share_y));
        h.update(fe4_to_bytes(&pub_in.nullifier));
        Self {
            state: h.finalize().into(),
        }
    }

    fn absorb(&mut self, label: &[u8], data: &[u8]) {
        let mut h = Sha256::new();
        h.update(b"absorb\0");
        h.update(self.state);
        h.update(label);
        h.update((data.len() as u64).to_le_bytes());
        h.update(data);
        self.state = h.finalize().into();
    }

    fn absorb_fe(&mut self, label: &[u8], fe: u64) {
        self.absorb(label, &fe.to_le_bytes());
    }

    fn absorb_fp2(&mut self, label: &[u8], val: Fp2) {
        let mut buf = [0u8; 16];
        buf[0..8].copy_from_slice(&val[0].to_le_bytes());
        buf[8..16].copy_from_slice(&val[1].to_le_bytes());
        self.absorb(label, &buf);
    }

    fn squeeze_fe(&mut self, label: &[u8]) -> u64 {
        let mut h = Sha256::new();
        h.update(b"challenge\0");
        h.update(self.state);
        h.update(label);
        let d: [u8; 32] = h.finalize().into();
        self.state = d;
        digest_to_fe(&d)
    }

    fn squeeze_fp2(&mut self, label: &[u8]) -> Fp2 {
        let mut l0 = Vec::with_capacity(label.len() + 2);
        l0.extend_from_slice(label);
        l0.extend_from_slice(b":0");
        let c0 = self.squeeze_fe(&l0);
        let mut l1 = Vec::with_capacity(label.len() + 2);
        l1.extend_from_slice(label);
        l1.extend_from_slice(b":1");
        let c1 = self.squeeze_fe(&l1);
        [c0, c1]
    }

    /// Samples an out-of-domain point `z ∈ F_{p^2} \ F_p` (`z.c1 != 0`).
    /// Because all roots of `X^TRACE_LEN - 1` and `(X/g)^LDE_LEN - 1` lie in `F_p`,
    /// `z.c1 != 0` guarantees `z` and `z * w` are strictly disjoint from both `H` and `LDE`.
    fn squeeze_ood_point_fp2(&mut self) -> Fp2 {
        let mut counter = 0u32;
        loop {
            let mut label = Vec::with_capacity(12);
            label.extend_from_slice(b"ood:");
            label.extend_from_slice(&counter.to_le_bytes());
            let z = self.squeeze_fp2(&label);
            if z[1] != 0 {
                return z;
            }
            counter = counter.wrapping_add(1);
        }
    }

    fn pow_check(state: &[u8; 32], nonce: u64) -> bool {
        let mut h = Sha256::new();
        h.update(b"rln-fri-pow\0");
        h.update(state);
        h.update(nonce.to_le_bytes());
        let d: [u8; 32] = h.finalize().into();
        let top = u32::from_be_bytes([d[0], d[1], d[2], d[3]]);
        top.leading_zeros() >= FRI_POW_BITS
    }

    fn grind_pow(&mut self) -> u64 {
        let mut nonce = 0u64;
        while !Self::pow_check(&self.state, nonce) {
            nonce = nonce.wrapping_add(1);
        }
        self.absorb_fe(b"pow_nonce", nonce);
        nonce
    }

    fn verify_pow(&mut self, nonce: u64) -> bool {
        if !Self::pow_check(&self.state, nonce) {
            return false;
        }
        self.absorb_fe(b"pow_nonce", nonce);
        true
    }

    /// Squeezes `NUM_QUERIES` distinct query positions in `[0, LDE_LEN)`.
    fn squeeze_query_indices(&mut self) -> Vec<usize> {
        let mut out = Vec::with_capacity(NUM_QUERIES);
        let mut counter = 0u32;
        while out.len() < NUM_QUERIES {
            let mut h = Sha256::new();
            h.update(b"query\0");
            h.update(self.state);
            h.update(counter.to_le_bytes());
            let d: [u8; 32] = h.finalize().into();
            self.state = d;
            let raw = u32::from_le_bytes([d[0], d[1], d[2], d[3]]) as usize;
            let idx = raw & (LDE_LEN - 1);
            if !out.contains(&idx) {
                out.push(idx);
            }
            counter = counter.wrapping_add(1);
        }
        out
    }
}

// ---------------------------------------------------------------------------
// AIR Constraint Evaluator (shared identically by Prover and Verifier!)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RlnPublicInputs {
    #[serde(with = "serde_fe4")]
    pub merkle_root: Fe4,
    #[serde(with = "serde_fe4")]
    pub scope_x: Fe4,
    #[serde(with = "serde_fe4")]
    pub msg_m: Fe4,
    #[serde(with = "serde_fe4")]
    pub share_y: Fe4,
    #[serde(with = "serde_fe4")]
    pub nullifier: Fe4,
}

#[allow(clippy::too_many_arguments)]
fn evaluate_composition_point_base(
    x: u64,
    cur: &[u64; TRACE_WIDTH],
    next: &[u64; TRACE_WIDTH],
    prep: &PreprocessedPoint,
    pub_in: &RlnPublicInputs,
    alpha: Fp2,
    row_points: &[u64; 5], // [w^0, w^383, w^384, w^415, w^447]
) -> Result<Fp2, RlnError> {
    let zh = gf_sub(gf_pow(x, TRACE_LEN as u64), 1);
    let inv_zh = gf_inv(zh).ok_or(RlnError::InvalidProof("x in trace domain"))?;

    let mut inv_bounds = [0u64; 5];
    for i in 0..5 {
        inv_bounds[i] =
            gf_inv(gf_sub(x, row_points[i])).ok_or(RlnError::InvalidProof("x on boundary row"))?;
    }

    let mut trans_acc = FP2_ZERO;
    let mut alpha_pow = FP2_ONE;
    let mut push_trans = |val: u64| {
        trans_acc = fp2_add(trans_acc, fp2_scale(alpha_pow, val));
        alpha_pow = fp2_mul(alpha_pow, alpha);
    };

    // 1. Full round S-box helper + state transition (24 constraints)
    let mut full_sbox = [0u64; POSEIDON_WIDTH];
    for i in 0..POSEIDON_WIDTH {
        let s_rc = gf_add(cur[i], prep.rc[i]);
        let cube = sbox_cube(s_rc);
        let u_i = cur[12 + i];
        push_trans(gf_mul(prep.sel_full, gf_sub(u_i, cube)));
        full_sbox[i] = sbox_pow7_from_cube(s_rc, u_i);
    }
    let full_expected = apply_external_mds(&full_sbox);
    for i in 0..POSEIDON_WIDTH {
        push_trans(gf_mul(prep.sel_full, gf_sub(next[i], full_expected[i])));
    }

    // 2. Partial round S-box helper + state transition (13 constraints)
    let s0_rc = gf_add(cur[0], prep.rc[0]);
    let cube0 = sbox_cube(s0_rc);
    let u0 = cur[12];
    push_trans(gf_mul(prep.sel_partial, gf_sub(u0, cube0)));
    let mut part_sbox = [0u64; POSEIDON_WIDTH];
    part_sbox[0] = sbox_pow7_from_cube(s0_rc, u0);
    part_sbox[1..POSEIDON_WIDTH].copy_from_slice(&cur[1..POSEIDON_WIDTH]);
    let part_expected = apply_internal_mds(&part_sbox);
    for i in 0..POSEIDON_WIDTH {
        push_trans(gf_mul(prep.sel_partial, gf_sub(next[i], part_expected[i])));
    }

    // 3. Merkle level transitions (13 constraints)
    let bit = cur[28];
    let one_minus_bit = gf_sub(1, bit);
    push_trans(gf_mul(prep.sel_merkle_load, gf_mul(bit, one_minus_bit)));
    for j in 0..4 {
        push_trans(gf_mul(
            prep.sel_merkle_load,
            gf_mul(one_minus_bit, gf_sub(next[j], cur[j])),
        ));
    }
    for j in 0..4 {
        push_trans(gf_mul(
            prep.sel_merkle_load,
            gf_mul(bit, gf_sub(next[4 + j], cur[j])),
        ));
    }
    push_trans(gf_mul(prep.sel_merkle_load, gf_sub(next[8], DOMAIN_MERKLE)));
    push_trans(gf_mul(prep.sel_merkle_load, next[9]));
    push_trans(gf_mul(prep.sel_merkle_load, next[10]));
    push_trans(gf_mul(prep.sel_merkle_load, next[11]));

    // 4. Secret constancy across all active rows (4 constraints)
    for j in 0..4 {
        push_trans(gf_mul(
            prep.sel_sec_const,
            gf_sub(next[24 + j], cur[24 + j]),
        ));
    }

    let mut total = fp2_scale(trans_acc, inv_zh);

    // 5. Single-point boundary constraints (48 constraints)
    let mut push_bound = |bound_idx: usize, val: u64| {
        let term = fp2_scale(alpha_pow, gf_mul(val, inv_bounds[bound_idx]));
        total = fp2_add(total, term);
        alpha_pow = fp2_mul(alpha_pow, alpha);
    };

    // row = 0 (idx 0): identity commitment input S = [SEC, 0, DOMAIN_COMMIT, 0, 0, 0]
    for j in 0..4 {
        push_bound(0, gf_sub(cur[j], cur[24 + j]));
    }
    for j in 0..4 {
        push_bound(0, cur[4 + j]);
    }
    push_bound(0, gf_sub(cur[8], DOMAIN_COMMIT));
    push_bound(0, cur[9]);
    push_bound(0, cur[10]);
    push_bound(0, cur[11]);

    // row = 383 (idx 1): Merkle root output
    for (j, &c_val) in cur.iter().enumerate().take(4) {
        push_bound(1, gf_sub(c_val, pub_in.merkle_root[j]));
    }

    // row = 384 (idx 2): slope input S = [SEC, scope_x, DOMAIN_SLOPE, 0, 0, 0]
    for j in 0..4 {
        push_bound(2, gf_sub(cur[j], cur[24 + j]));
    }
    for j in 0..4 {
        push_bound(2, gf_sub(cur[4 + j], pub_in.scope_x[j]));
    }
    push_bound(2, gf_sub(cur[8], DOMAIN_SLOPE));
    push_bound(2, cur[9]);
    push_bound(2, cur[10]);
    push_bound(2, cur[11]);

    // row = 415 (idx 3): Shamir share equation SEC[j] + S[j] * m[j] == y[j]
    //                    AND nullifier input load next_S = [cur_S[0..4], 0, DOMAIN_NULLIFIER, 0, 0, 0]
    for j in 0..4 {
        let lhs = gf_add(cur[24 + j], gf_mul(cur[j], pub_in.msg_m[j]));
        push_bound(3, gf_sub(lhs, pub_in.share_y[j]));
    }
    for j in 0..4 {
        push_bound(3, gf_sub(next[j], cur[j]));
    }
    for j in 0..4 {
        push_bound(3, next[4 + j]);
    }
    push_bound(3, gf_sub(next[8], DOMAIN_NULLIFIER));
    push_bound(3, next[9]);
    push_bound(3, next[10]);
    push_bound(3, next[11]);

    // row = 447 (idx 4): public nullifier output
    for (j, &c_val) in cur.iter().enumerate().take(4) {
        push_bound(4, gf_sub(c_val, pub_in.nullifier[j]));
    }

    Ok(total)
}

#[allow(clippy::too_many_arguments)]
fn evaluate_composition_point_fp2(
    x: Fp2,
    cur: &[Fp2; TRACE_WIDTH],
    next: &[Fp2; TRACE_WIDTH],
    prep: &PreprocessedPointFp2,
    pub_in: &RlnPublicInputs,
    alpha: Fp2,
    row_points: &[u64; 5],
) -> Result<Fp2, RlnError> {
    let zh = fp2_sub_base(fp2_pow(x, TRACE_LEN as u64), 1);
    let inv_zh = fp2_inv(zh).ok_or(RlnError::InvalidProof("x in trace domain"))?;

    let mut inv_bounds = [FP2_ZERO; 5];
    for i in 0..5 {
        inv_bounds[i] = fp2_inv(fp2_sub_base(x, row_points[i]))
            .ok_or(RlnError::InvalidProof("x on boundary row"))?;
    }

    let mut trans_acc = FP2_ZERO;
    let mut alpha_pow = FP2_ONE;
    let mut push_trans = |val: Fp2| {
        trans_acc = fp2_add(trans_acc, fp2_mul(alpha_pow, val));
        alpha_pow = fp2_mul(alpha_pow, alpha);
    };

    // 1. Full round S-box helper + state transition (24 constraints)
    let mut full_sbox = [FP2_ZERO; POSEIDON_WIDTH];
    for i in 0..POSEIDON_WIDTH {
        let s_rc = fp2_add(cur[i], prep.rc[i]);
        let cube = fp2_sbox_cube(s_rc);
        let u_i = cur[12 + i];
        push_trans(fp2_mul(prep.sel_full, fp2_sub(u_i, cube)));
        full_sbox[i] = fp2_sbox_pow7_from_cube(s_rc, u_i);
    }
    let full_expected = fp2_apply_external_mds(&full_sbox);
    for i in 0..POSEIDON_WIDTH {
        push_trans(fp2_mul(prep.sel_full, fp2_sub(next[i], full_expected[i])));
    }

    // 2. Partial round S-box helper + state transition (13 constraints)
    let s0_rc = fp2_add(cur[0], prep.rc[0]);
    let cube0 = fp2_sbox_cube(s0_rc);
    let u0 = cur[12];
    push_trans(fp2_mul(prep.sel_partial, fp2_sub(u0, cube0)));
    let mut part_sbox = [FP2_ZERO; POSEIDON_WIDTH];
    part_sbox[0] = fp2_sbox_pow7_from_cube(s0_rc, u0);
    part_sbox[1..POSEIDON_WIDTH].copy_from_slice(&cur[1..POSEIDON_WIDTH]);
    let part_expected = fp2_apply_internal_mds(&part_sbox);
    for i in 0..POSEIDON_WIDTH {
        push_trans(fp2_mul(
            prep.sel_partial,
            fp2_sub(next[i], part_expected[i]),
        ));
    }

    // 3. Merkle level transitions (13 constraints)
    let bit = cur[28];
    let one_minus_bit = fp2_sub(FP2_ONE, bit);
    push_trans(fp2_mul(prep.sel_merkle_load, fp2_mul(bit, one_minus_bit)));
    for j in 0..4 {
        push_trans(fp2_mul(
            prep.sel_merkle_load,
            fp2_mul(one_minus_bit, fp2_sub(next[j], cur[j])),
        ));
    }
    for j in 0..4 {
        push_trans(fp2_mul(
            prep.sel_merkle_load,
            fp2_mul(bit, fp2_sub(next[4 + j], cur[j])),
        ));
    }
    push_trans(fp2_mul(
        prep.sel_merkle_load,
        fp2_sub_base(next[8], DOMAIN_MERKLE),
    ));
    push_trans(fp2_mul(prep.sel_merkle_load, next[9]));
    push_trans(fp2_mul(prep.sel_merkle_load, next[10]));
    push_trans(fp2_mul(prep.sel_merkle_load, next[11]));

    // 4. Secret constancy across all active rows (4 constraints)
    for j in 0..4 {
        push_trans(fp2_mul(
            prep.sel_sec_const,
            fp2_sub(next[24 + j], cur[24 + j]),
        ));
    }

    let mut total = fp2_mul(trans_acc, inv_zh);

    // 5. Single-point boundary constraints (48 constraints)
    let mut push_bound = |bound_idx: usize, val: Fp2| {
        let term = fp2_mul(fp2_mul(alpha_pow, val), inv_bounds[bound_idx]);
        total = fp2_add(total, term);
        alpha_pow = fp2_mul(alpha_pow, alpha);
    };

    // row = 0 (idx 0)
    for j in 0..4 {
        push_bound(0, fp2_sub(cur[j], cur[24 + j]));
    }
    for j in 0..4 {
        push_bound(0, cur[4 + j]);
    }
    push_bound(0, fp2_sub_base(cur[8], DOMAIN_COMMIT));
    push_bound(0, cur[9]);
    push_bound(0, cur[10]);
    push_bound(0, cur[11]);

    // row = 383 (idx 1)
    for (j, &c_val) in cur.iter().enumerate().take(4) {
        push_bound(1, fp2_sub_base(c_val, pub_in.merkle_root[j]));
    }

    // row = 384 (idx 2)
    for j in 0..4 {
        push_bound(2, fp2_sub(cur[j], cur[24 + j]));
    }
    for j in 0..4 {
        push_bound(2, fp2_sub_base(cur[4 + j], pub_in.scope_x[j]));
    }
    push_bound(2, fp2_sub_base(cur[8], DOMAIN_SLOPE));
    push_bound(2, cur[9]);
    push_bound(2, cur[10]);
    push_bound(2, cur[11]);

    // row = 415 (idx 3)
    for j in 0..4 {
        let lhs = fp2_add(cur[24 + j], fp2_scale(cur[j], pub_in.msg_m[j]));
        push_bound(3, fp2_sub_base(lhs, pub_in.share_y[j]));
    }
    for j in 0..4 {
        push_bound(3, fp2_sub(next[j], cur[j]));
    }
    for j in 0..4 {
        push_bound(3, next[4 + j]);
    }
    push_bound(3, fp2_sub_base(next[8], DOMAIN_NULLIFIER));
    push_bound(3, next[9]);
    push_bound(3, next[10]);
    push_bound(3, next[11]);

    // row = 447 (idx 4)
    for (j, &c_val) in cur.iter().enumerate().take(4) {
        push_bound(4, fp2_sub_base(c_val, pub_in.nullifier[j]));
    }

    Ok(total)
}

fn boundary_row_points() -> [u64; 5] {
    let w = gf_root_of_unity(TRACE_LEN);
    [
        1,
        gf_pow(w, 383),
        gf_pow(w, 384),
        gf_pow(w, 415),
        gf_pow(w, 447),
    ]
}

// ---------------------------------------------------------------------------
// 64-bit JSON-Safe Decimal String Serde Helpers (preserves all 64 bits in JS)
// ---------------------------------------------------------------------------

mod serde_fe {
    use super::String;
    use alloc::string::ToString;
    use serde::{Deserialize, Deserializer, Serializer, de};

    pub fn serialize<S: Serializer>(v: &u64, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&v.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum StrOrU64 {
            Str(String),
            Num(u64),
        }
        match StrOrU64::deserialize(d)? {
            StrOrU64::Str(s) => s.trim().parse::<u64>().map_err(de::Error::custom),
            StrOrU64::Num(n) => Ok(n),
        }
    }
}

mod serde_fp2 {
    use super::{Fp2, String, Vec};
    use alloc::string::ToString;
    use serde::{Deserialize, Deserializer, Serializer, de, ser::SerializeSeq};

    pub fn serialize<S: Serializer>(val: &Fp2, s: S) -> Result<S::Ok, S::Error> {
        let mut seq = s.serialize_seq(Some(2))?;
        seq.serialize_element(&val[0].to_string())?;
        seq.serialize_element(&val[1].to_string())?;
        seq.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Fp2, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum StrOrU64 {
            Str(String),
            Num(u64),
        }
        let items = Vec::<StrOrU64>::deserialize(d)?;
        if items.len() != 2 {
            return Err(de::Error::custom("expected 2 field elements for Fp2"));
        }
        let c0 = match &items[0] {
            StrOrU64::Str(s) => s.trim().parse::<u64>().map_err(de::Error::custom)?,
            StrOrU64::Num(n) => *n,
        };
        let c1 = match &items[1] {
            StrOrU64::Str(s) => s.trim().parse::<u64>().map_err(de::Error::custom)?,
            StrOrU64::Num(n) => *n,
        };
        Ok([c0, c1])
    }
}

mod serde_fp2_vec {
    use super::{Fp2, String, Vec};
    use alloc::string::ToString;
    use serde::{Deserialize, Deserializer, Serializer, de, ser::SerializeSeq};

    pub fn serialize<S: Serializer>(vals: &[Fp2], s: S) -> Result<S::Ok, S::Error> {
        let mut seq = s.serialize_seq(Some(vals.len()))?;
        for v in vals {
            seq.serialize_element(&[v[0].to_string(), v[1].to_string()])?;
        }
        seq.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Fp2>, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum StrOrU64 {
            Str(String),
            Num(u64),
        }
        let outer = Vec::<Vec<StrOrU64>>::deserialize(d)?;
        outer
            .into_iter()
            .map(|pair| {
                if pair.len() != 2 {
                    return Err(de::Error::custom("expected 2 field elements for Fp2"));
                }
                let c0 = match &pair[0] {
                    StrOrU64::Str(s) => s.trim().parse::<u64>().map_err(de::Error::custom)?,
                    StrOrU64::Num(n) => *n,
                };
                let c1 = match &pair[1] {
                    StrOrU64::Str(s) => s.trim().parse::<u64>().map_err(de::Error::custom)?,
                    StrOrU64::Num(n) => *n,
                };
                Ok([c0, c1])
            })
            .collect()
    }
}

mod serde_fe4 {
    use super::{Fe4, String, Vec};
    use alloc::string::ToString;
    use serde::{Deserialize, Deserializer, Serializer, de, ser::SerializeSeq};

    pub fn serialize<S: Serializer>(vals: &Fe4, s: S) -> Result<S::Ok, S::Error> {
        let mut seq = s.serialize_seq(Some(4))?;
        for v in vals {
            seq.serialize_element(&v.to_string())?;
        }
        seq.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Fe4, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum StrOrU64 {
            Str(String),
            Num(u64),
        }
        let items = Vec::<StrOrU64>::deserialize(d)?;
        if items.len() != 4 {
            return Err(de::Error::custom("expected 4 field elements"));
        }
        let mut out = [0u64; 4];
        for (slot, item) in out.iter_mut().zip(items) {
            *slot = match item {
                StrOrU64::Str(s) => s.trim().parse::<u64>().map_err(de::Error::custom)?,
                StrOrU64::Num(n) => n,
            };
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// STARK Proof Wire Types (v2: F_{p^2} DEEP-ALI + FRI + Deduplicated Multiproofs)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FriLayerBatchOpening {
    /// Little-endian packed `[v0.c0, v0.c1, v1.c0, v1.c1]` for each unique
    /// sorted `pair_idx` queried in this FRI round, base64url-encoded.
    pub pairs_b64: String,
    /// Deduplicated SHA-256 Merkle multiproof sibling hashes for those pairs.
    pub proof: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestedRlnProof {
    pub version: String,
    pub public_inputs: RlnPublicInputs,
    pub trace_root: String,
    pub quotient_root: String,
    #[serde(with = "serde_fp2_vec")]
    pub ood_trace_cur: Vec<Fp2>,
    #[serde(with = "serde_fp2_vec")]
    pub ood_trace_next: Vec<Fp2>,
    #[serde(with = "serde_fp2_vec")]
    pub ood_quotient: Vec<Fp2>,
    pub fri_roots: Vec<String>,
    #[serde(with = "serde_fp2")]
    pub fri_final: Fp2,
    #[serde(with = "serde_fe")]
    pub pow_nonce: u64,
    /// Little-endian packed `NUM_QUERIES * TRACE_WIDTH` base-field elements
    /// ordered by sorted unique query positions, base64url-encoded.
    pub trace_values_b64: String,
    /// Deduplicated SHA-256 Merkle multiproof for `trace_tree`.
    pub trace_proof: String,
    /// Little-endian packed `NUM_QUERIES * (QUOTIENT_CHUNKS * 2)` base-field
    /// elements ordered by sorted unique query positions, base64url-encoded.
    pub quotient_values_b64: String,
    /// Deduplicated SHA-256 Merkle multiproof for `quotient_tree`.
    pub quotient_proof: String,
    pub fri_openings: Vec<FriLayerBatchOpening>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RlnWitness {
    pub secret: Fe4,
    pub merkle_siblings: Vec<Fe4>,
    pub merkle_path_bits: Vec<bool>,
}

impl Drop for RlnWitness {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

// ---------------------------------------------------------------------------
// Prover
// ---------------------------------------------------------------------------

fn random_goldilocks_fe() -> Result<u64, RlnError> {
    let mut buf = [0u8; 8];
    loop {
        getrandom::fill(&mut buf).map_err(|_| RlnError::RandomnessFailed)?;
        let v = u64::from_le_bytes(buf);
        if v < GOLDILOCKS_PRIME {
            return Ok(v);
        }
    }
}

fn fill_permutation(
    trace: &mut [[u64; TRACE_LEN]; TRACE_WIDTH],
    perm_idx: usize,
    mut state: [u64; POSEIDON_WIDTH],
    rc: &[[u64; POSEIDON_WIDTH]; ROWS_PER_PERM],
) -> Fe4 {
    let base_row = perm_idx * ROWS_PER_PERM;
    for (step, rc_step) in rc.iter().enumerate().take(POSEIDON_ROUNDS) {
        let row = base_row + step;
        for i in 0..POSEIDON_WIDTH {
            trace[i][row] = state[i];
        }
        let is_full = !(POSEIDON_PARTIAL_START..POSEIDON_PARTIAL_END).contains(&step);
        if is_full {
            let mut sboxed = [0u64; POSEIDON_WIDTH];
            for i in 0..POSEIDON_WIDTH {
                let x = gf_add(state[i], rc_step[i]);
                let u = sbox_cube(x);
                trace[12 + i][row] = u;
                sboxed[i] = sbox_pow7_from_cube(x, u);
            }
            state = apply_external_mds(&sboxed);
        } else {
            let mut sboxed = state;
            let x0 = gf_add(state[0], rc_step[0]);
            let u0 = sbox_cube(x0);
            trace[12][row] = u0;
            sboxed[0] = sbox_pow7_from_cube(x0, u0);
            state = apply_internal_mds(&sboxed);
        }
    }
    let out_row = base_row + POSEIDON_ROUNDS;
    for i in 0..POSEIDON_WIDTH {
        trace[i][out_row] = state[i];
    }
    [state[0], state[1], state[2], state[3]]
}

/// Generates a zero-knowledge Goldilocks DEEP-ALI + FRI STARK proof for
/// Attested RLN membership, nullifier binding, and Shamir share evaluation.
pub fn prove_rln(
    witness: &RlnWitness,
    merkle_root: &Fe4,
    scope_x: &Fe4,
    msg_m: &Fe4,
) -> Result<AttestedRlnProof, RlnError> {
    if !fe4_valid(&witness.secret)
        || !fe4_valid(merkle_root)
        || !fe4_valid(scope_x)
        || !fe4_valid(msg_m)
    {
        return Err(RlnError::InvalidInput("field element out of range"));
    }
    if witness.merkle_siblings.len() != MERKLE_DEPTH
        || witness.merkle_path_bits.len() != MERKLE_DEPTH
    {
        return Err(RlnError::InvalidWitness("merkle path must have depth 11"));
    }
    for sib in &witness.merkle_siblings {
        if !fe4_valid(sib) {
            return Err(RlnError::InvalidWitness("sibling out of range"));
        }
    }

    let rc = poseidon2_round_constants();
    let mut trace = [[0u64; TRACE_LEN]; TRACE_WIDTH];

    // Hold secret constant across all active rows 0..448
    for j in 0..4 {
        trace[24 + j][..ACTIVE_ROWS].fill(witness.secret[j]);
    }

    // perm 0: C = H(secret, 0, DOMAIN_COMMIT)
    let mut init0 = [0u64; POSEIDON_WIDTH];
    init0[0..4].copy_from_slice(&witness.secret);
    init0[8] = DOMAIN_COMMIT;
    let mut cur_hash = fill_permutation(&mut trace, 0, init0, &rc);

    // perm 1..=11: Merkle inclusion proof
    for lvl in 0..MERKLE_DEPTH {
        let is_right = witness.merkle_path_bits[lvl];
        let load_row = (lvl + 1) * ROWS_PER_PERM - 1;
        trace[28][load_row] = if is_right { 1 } else { 0 };

        let mut init_m = [0u64; POSEIDON_WIDTH];
        if is_right {
            init_m[0..4].copy_from_slice(&witness.merkle_siblings[lvl]);
            init_m[4..8].copy_from_slice(&cur_hash);
        } else {
            init_m[0..4].copy_from_slice(&cur_hash);
            init_m[4..8].copy_from_slice(&witness.merkle_siblings[lvl]);
        }
        init_m[8] = DOMAIN_MERKLE;
        cur_hash = fill_permutation(&mut trace, lvl + 1, init_m, &rc);
    }

    if cur_hash != *merkle_root {
        return Err(RlnError::InvalidWitness(
            "merkle path does not match merkle_root",
        ));
    }

    // perm 12: a1 = H(secret, scope_x, DOMAIN_SLOPE)
    let mut init_slope = [0u64; POSEIDON_WIDTH];
    init_slope[0..4].copy_from_slice(&witness.secret);
    init_slope[4..8].copy_from_slice(scope_x);
    init_slope[8] = DOMAIN_SLOPE;
    let slope_a1 = fill_permutation(&mut trace, 12, init_slope, &rc);

    let share_y = compute_share(&witness.secret, &slope_a1, msg_m);

    // perm 13: N = H(a1, 0, DOMAIN_NULLIFIER)
    let mut init_null = [0u64; POSEIDON_WIDTH];
    init_null[0..4].copy_from_slice(&slope_a1);
    init_null[8] = DOMAIN_NULLIFIER;
    let nullifier = fill_permutation(&mut trace, 13, init_null, &rc);

    // Blind unconstrained auxiliary cells in active rows (U[1..12] on partial rounds,
    // U[0..12] on output step 31, and BIT on non-merkle-load rows) with fresh independent
    // CSPRNG elements so no zero-pattern leaks through OOD or LDE evaluations.
    for row in 0..ACTIVE_ROWS {
        let step = row & 31;
        let perm = row >> 5;
        if step < POSEIDON_ROUNDS {
            let is_partial = (POSEIDON_PARTIAL_START..POSEIDON_PARTIAL_END).contains(&step);
            if is_partial {
                for col in trace.iter_mut().take(24).skip(13) {
                    col[row] = random_goldilocks_fe()?;
                }
            }
        } else {
            for col in trace.iter_mut().take(24).skip(12) {
                col[row] = random_goldilocks_fe()?;
            }
        }
        let is_merkle_load = step == 31 && perm < MERKLE_DEPTH;
        if !is_merkle_load {
            trace[28][row] = random_goldilocks_fe()?;
        }
    }

    // Fill rows 448..1024 (576 rows >> NUM_QUERIES + 4) with fresh independent CSPRNG
    // Goldilocks elements per trace column for information-theoretic zero-knowledge.
    for col in trace.iter_mut() {
        for cell in col.iter_mut().skip(ACTIVE_ROWS) {
            *cell = random_goldilocks_fe()?;
        }
    }

    let public_inputs = RlnPublicInputs {
        merkle_root: *merkle_root,
        scope_x: *scope_x,
        msg_m: *msg_m,
        share_y,
        nullifier,
    };

    // Interpolate all 29 trace columns & evaluate on LDE coset (size 4096)
    let trace_coeffs: [[u64; TRACE_LEN]; TRACE_WIDTH] =
        core::array::from_fn(|i| interpolate_column(&trace[i]));
    let trace_lde: [Vec<u64>; TRACE_WIDTH] =
        core::array::from_fn(|i| evaluate_coset(&trace_coeffs[i], LDE_LEN, COSET_SHIFT));

    let trace_leaves: Vec<[u8; 32]> = (0..LDE_LEN)
        .map(|pos| {
            let row_vals: [u64; TRACE_WIDTH] = core::array::from_fn(|c| trace_lde[c][pos]);
            hash_u64_slice_leaf(b"rln-trace-leaf\0", &row_vals)
        })
        .collect();
    let trace_tree = StarkMerkleTree::from_leaves(trace_leaves);
    let trace_root = trace_tree.root();

    let mut transcript = Transcript::new(&public_inputs);
    transcript.absorb(b"trace_root", &trace_root);
    let alpha = transcript.squeeze_fp2(b"alpha");

    // Evaluate composition quotient Q(X) ∈ F_{p^2}[X] on coset g * H_{2048}
    let prep = PreprocessedAir::build();
    let prep_sel_full = evaluate_coset(&prep.sel_full, COMP_LEN, COSET_SHIFT);
    let prep_sel_partial = evaluate_coset(&prep.sel_partial, COMP_LEN, COSET_SHIFT);
    let prep_sel_merkle = evaluate_coset(&prep.sel_merkle_load, COMP_LEN, COSET_SHIFT);
    let prep_sel_sec = evaluate_coset(&prep.sel_sec_const, COMP_LEN, COSET_SHIFT);
    let prep_rc: [Vec<u64>; POSEIDON_WIDTH] =
        core::array::from_fn(|i| evaluate_coset(&prep.rc[i], COMP_LEN, COSET_SHIFT));

    let w_comp = gf_root_of_unity(COMP_LEN);
    let row_pts = boundary_row_points();
    let mut comp_c0 = vec![0u64; COMP_LEN];
    let mut comp_c1 = vec![0u64; COMP_LEN];
    let mut x = COSET_SHIFT;
    for pos in 0..COMP_LEN {
        let lde_cur = pos * 2;
        let lde_next = (lde_cur + BLOWUP) & (LDE_LEN - 1);
        let cur_vals: [u64; TRACE_WIDTH] = core::array::from_fn(|c| trace_lde[c][lde_cur]);
        let next_vals: [u64; TRACE_WIDTH] = core::array::from_fn(|c| trace_lde[c][lde_next]);
        let prep_pt = PreprocessedPoint {
            sel_full: prep_sel_full[pos],
            sel_partial: prep_sel_partial[pos],
            sel_merkle_load: prep_sel_merkle[pos],
            sel_sec_const: prep_sel_sec[pos],
            rc: core::array::from_fn(|i| prep_rc[i][pos]),
        };
        let val = evaluate_composition_point_base(
            x,
            &cur_vals,
            &next_vals,
            &prep_pt,
            &public_inputs,
            alpha,
            &row_pts,
        )?;
        comp_c0[pos] = val[0];
        comp_c1[pos] = val[1];
        x = gf_mul(x, w_comp);
    }

    let q_coeffs_c0 = interpolate_coset(&comp_c0, COSET_SHIFT);
    let q_coeffs_c1 = interpolate_coset(&comp_c1, COSET_SHIFT);
    // Prover degree self-check: deg(Q) must be strictly < 3 * TRACE_LEN in both limbs
    if q_coeffs_c0[QUOTIENT_CHUNKS * TRACE_LEN..]
        .iter()
        .any(|&c| c != 0)
        || q_coeffs_c1[QUOTIENT_CHUNKS * TRACE_LEN..]
            .iter()
            .any(|&c| c != 0)
    {
        return Err(RlnError::InvalidWitness(
            "composition quotient exceeded degree bound",
        ));
    }

    let q_c0_chunks: [[u64; TRACE_LEN]; QUOTIENT_CHUNKS] = core::array::from_fn(|c| {
        let mut arr = [0u64; TRACE_LEN];
        arr.copy_from_slice(&q_coeffs_c0[c * TRACE_LEN..(c + 1) * TRACE_LEN]);
        arr
    });
    let q_c1_chunks: [[u64; TRACE_LEN]; QUOTIENT_CHUNKS] = core::array::from_fn(|c| {
        let mut arr = [0u64; TRACE_LEN];
        arr.copy_from_slice(&q_coeffs_c1[c * TRACE_LEN..(c + 1) * TRACE_LEN]);
        arr
    });
    let q_lde_c0: [Vec<u64>; QUOTIENT_CHUNKS] =
        core::array::from_fn(|c| evaluate_coset(&q_c0_chunks[c], LDE_LEN, COSET_SHIFT));
    let q_lde_c1: [Vec<u64>; QUOTIENT_CHUNKS] =
        core::array::from_fn(|c| evaluate_coset(&q_c1_chunks[c], LDE_LEN, COSET_SHIFT));

    let q_leaves: Vec<[u8; 32]> = (0..LDE_LEN)
        .map(|pos| {
            let vals: [u64; QUOTIENT_CHUNKS * 2] = [
                q_lde_c0[0][pos],
                q_lde_c1[0][pos],
                q_lde_c0[1][pos],
                q_lde_c1[1][pos],
                q_lde_c0[2][pos],
                q_lde_c1[2][pos],
            ];
            hash_u64_slice_leaf(b"rln-quotient-leaf\0", &vals)
        })
        .collect();
    let q_tree = StarkMerkleTree::from_leaves(q_leaves);
    let quotient_root = q_tree.root();

    transcript.absorb(b"quotient_root", &quotient_root);
    let z = transcript.squeeze_ood_point_fp2();
    let w_trace = gf_root_of_unity(TRACE_LEN);
    let z_next = fp2_scale(z, w_trace);

    let ood_trace_cur: [Fp2; TRACE_WIDTH] =
        core::array::from_fn(|c| eval_poly_fp2(&trace_coeffs[c], z));
    let ood_trace_next: [Fp2; TRACE_WIDTH] =
        core::array::from_fn(|c| eval_poly_fp2(&trace_coeffs[c], z_next));
    let ood_quotient: [Fp2; QUOTIENT_CHUNKS] = core::array::from_fn(|c| {
        let e0 = eval_poly_fp2(&q_c0_chunks[c], z);
        let e1 = eval_poly_fp2(&q_c1_chunks[c], z);
        fp2_add(e0, fp2_mul([0, 1], e1))
    });

    let mut ood_bytes = Vec::with_capacity(NUM_DEEP_TERMS * 16);
    for &v in &ood_trace_cur {
        ood_bytes.extend_from_slice(&v[0].to_le_bytes());
        ood_bytes.extend_from_slice(&v[1].to_le_bytes());
    }
    for &v in &ood_trace_next {
        ood_bytes.extend_from_slice(&v[0].to_le_bytes());
        ood_bytes.extend_from_slice(&v[1].to_le_bytes());
    }
    for &v in &ood_quotient {
        ood_bytes.extend_from_slice(&v[0].to_le_bytes());
        ood_bytes.extend_from_slice(&v[1].to_le_bytes());
    }
    transcript.absorb(b"ood_evals", &ood_bytes);
    let beta = transcript.squeeze_fp2(b"beta");

    // Precompute beta powers in F_{p^2}
    let mut beta_pows = [FP2_ZERO; NUM_DEEP_TERMS];
    let mut bp = FP2_ONE;
    for slot in beta_pows.iter_mut() {
        *slot = bp;
        bp = fp2_mul(bp, beta);
    }

    // Build DEEP polynomial evaluations on LDE_LEN = 4096 in F_{p^2}
    let w_lde = gf_root_of_unity(LDE_LEN);
    let mut denom_z = Vec::with_capacity(LDE_LEN);
    let mut denom_z_next = Vec::with_capacity(LDE_LEN);
    let mut cur_x = COSET_SHIFT;
    for _ in 0..LDE_LEN {
        denom_z.push(fp2_sub(fp2_from_base(cur_x), z));
        denom_z_next.push(fp2_sub(fp2_from_base(cur_x), z_next));
        cur_x = gf_mul(cur_x, w_lde);
    }
    let inv_z = fp2_batch_inv(&denom_z)?;
    let inv_z_next = fp2_batch_inv(&denom_z_next)?;

    let mut fri_layer = vec![FP2_ZERO; LDE_LEN];
    for pos in 0..LDE_LEN {
        let mut num_z = FP2_ZERO;
        let mut num_z_next = FP2_ZERO;
        for c in 0..TRACE_WIDTH {
            let tv = fp2_from_base(trace_lde[c][pos]);
            num_z = fp2_add(num_z, fp2_mul(beta_pows[c], fp2_sub(tv, ood_trace_cur[c])));
            num_z_next = fp2_add(
                num_z_next,
                fp2_mul(beta_pows[TRACE_WIDTH + c], fp2_sub(tv, ood_trace_next[c])),
            );
        }
        for c in 0..QUOTIENT_CHUNKS {
            let qv: Fp2 = [q_lde_c0[c][pos], q_lde_c1[c][pos]];
            num_z = fp2_add(
                num_z,
                fp2_mul(beta_pows[TRACE_WIDTH * 2 + c], fp2_sub(qv, ood_quotient[c])),
            );
        }
        fri_layer[pos] = fp2_add(
            fp2_mul(num_z, inv_z[pos]),
            fp2_mul(num_z_next, inv_z_next[pos]),
        );
    }

    // FRI commit phase over F_{p^2} (9 rounds: 4096 -> 8)
    let mut fri_layers_evals: Vec<Vec<Fp2>> = Vec::with_capacity(FRI_ROUNDS);
    let mut fri_trees: Vec<StarkMerkleTree> = Vec::with_capacity(FRI_ROUNDS);
    let mut fri_roots: Vec<[u8; 32]> = Vec::with_capacity(FRI_ROUNDS);

    let mut domain_offset = COSET_SHIFT;
    for r in 0..FRI_ROUNDS {
        let len = fri_layer.len();
        let half = len / 2;
        let pair_leaves: Vec<[u8; 32]> = (0..half)
            .map(|i| {
                let v0 = fri_layer[i];
                let v1 = fri_layer[i + half];
                hash_u64_slice_leaf(b"rln-fri-pair\0", &[v0[0], v0[1], v1[0], v1[1]])
            })
            .collect();
        let tree = StarkMerkleTree::from_leaves(pair_leaves);
        let root = tree.root();
        transcript.absorb(format!("fri_root:{r}").as_bytes(), &root);
        let fri_alpha = transcript.squeeze_fp2(format!("fri_alpha:{r}").as_bytes());

        let w_r = gf_root_of_unity(len);
        let mut rx = Vec::with_capacity(half);
        let mut x_i = domain_offset;
        for _ in 0..half {
            rx.push(x_i);
            x_i = gf_mul(x_i, w_r);
        }
        let inv_rx = batch_inv(&rx)?;

        let mut next_layer = vec![FP2_ZERO; half];
        for i in 0..half {
            let v0 = fri_layer[i];
            let v1 = fri_layer[i + half];
            let f_even = fp2_scale(fp2_add(v0, v1), INV_2);
            let f_odd = fp2_scale(fp2_sub(v0, v1), gf_mul(INV_2, inv_rx[i]));
            next_layer[i] = fp2_add(f_even, fp2_mul(fri_alpha, f_odd));
        }

        fri_layers_evals.push(fri_layer);
        fri_trees.push(tree);
        fri_roots.push(root);
        fri_layer = next_layer;
        domain_offset = gf_mul(domain_offset, domain_offset);
    }

    let fri_final = fri_layer[0];
    if fri_layer.iter().any(|&v| v != fri_final) {
        return Err(RlnError::InvalidWitness(
            "FRI final polynomial is not constant",
        ));
    }
    transcript.absorb_fp2(b"fri_final", fri_final);

    let pow_nonce = transcript.grind_pow();
    let mut sorted_positions = transcript.squeeze_query_indices();
    sorted_positions.sort_unstable();

    let mut trace_packed = Vec::with_capacity(NUM_QUERIES * TRACE_WIDTH);
    let mut quotient_packed = Vec::with_capacity(NUM_QUERIES * QUOTIENT_CHUNKS * 2);
    for &pos in &sorted_positions {
        for col in trace_lde.iter().take(TRACE_WIDTH) {
            trace_packed.push(col[pos]);
        }
        for c in 0..QUOTIENT_CHUNKS {
            quotient_packed.push(q_lde_c0[c][pos]);
            quotient_packed.push(q_lde_c1[c][pos]);
        }
    }
    let trace_proof = encode_hashes_b64url(&trace_tree.open_batch(&sorted_positions));
    let quotient_proof = encode_hashes_b64url(&q_tree.open_batch(&sorted_positions));

    let mut fri_openings = Vec::with_capacity(FRI_ROUNDS);
    let mut active_indices = sorted_positions;
    for r in 0..FRI_ROUNDS {
        let half = fri_layers_evals[r].len() / 2;
        let mut pair_indices: Vec<usize> = active_indices.iter().map(|&idx| idx % half).collect();
        pair_indices.sort_unstable();
        pair_indices.dedup();

        let mut pairs_packed = Vec::with_capacity(pair_indices.len() * 4);
        for &pidx in &pair_indices {
            let v0 = fri_layers_evals[r][pidx];
            let v1 = fri_layers_evals[r][pidx + half];
            pairs_packed.push(v0[0]);
            pairs_packed.push(v0[1]);
            pairs_packed.push(v1[0]);
            pairs_packed.push(v1[1]);
        }
        let proof = encode_hashes_b64url(&fri_trees[r].open_batch(&pair_indices));
        fri_openings.push(FriLayerBatchOpening {
            pairs_b64: encode_u64s_b64url(&pairs_packed),
            proof,
        });
        active_indices = pair_indices;
    }

    Ok(AttestedRlnProof {
        version: RLN_PROTOCOL_VERSION.to_string(),
        public_inputs,
        trace_root: BASE64URL_NOPAD.encode(&trace_root),
        quotient_root: BASE64URL_NOPAD.encode(&quotient_root),
        ood_trace_cur: ood_trace_cur.to_vec(),
        ood_trace_next: ood_trace_next.to_vec(),
        ood_quotient: ood_quotient.to_vec(),
        fri_roots: fri_roots
            .iter()
            .map(|r| BASE64URL_NOPAD.encode(r))
            .collect(),
        fri_final,
        pow_nonce,
        trace_values_b64: encode_u64s_b64url(&trace_packed),
        trace_proof,
        quotient_values_b64: encode_u64s_b64url(&quotient_packed),
        quotient_proof,
        fri_openings,
    })
}

// ---------------------------------------------------------------------------
// Offline Verifier (~2 ms in Rust/WASM, zero external calls)
// ---------------------------------------------------------------------------

fn decode_hash32(b64: &str) -> Result<[u8; 32], RlnError> {
    let raw = BASE64URL_NOPAD
        .decode(b64.trim().as_bytes())
        .map_err(|_| RlnError::InvalidProof("invalid base64url hash"))?;
    raw.try_into()
        .map_err(|_| RlnError::InvalidProof("hash must be 32 bytes"))
}

/// Verifies an `AttestedRlnProof` completely offline in O(log N) time with
/// >= 128-bit `F_{p^2}` DEEP-ALI + FRI soundness (40 queries + 12-bit PoW).
pub fn verify_rln(proof: &AttestedRlnProof) -> Result<(), RlnError> {
    if proof.version != RLN_PROTOCOL_VERSION {
        return Err(RlnError::InvalidProof("unsupported protocol version"));
    }
    let pub_in = &proof.public_inputs;
    if !fe4_valid(&pub_in.merkle_root)
        || !fe4_valid(&pub_in.scope_x)
        || !fe4_valid(&pub_in.msg_m)
        || !fe4_valid(&pub_in.share_y)
        || !fe4_valid(&pub_in.nullifier)
        || !fp2_valid(proof.fri_final)
    {
        return Err(RlnError::InvalidProof("public input out of range"));
    }
    if proof.ood_trace_cur.len() != TRACE_WIDTH
        || proof.ood_trace_next.len() != TRACE_WIDTH
        || proof.ood_quotient.len() != QUOTIENT_CHUNKS
        || proof.fri_roots.len() != FRI_ROUNDS
        || proof.fri_openings.len() != FRI_ROUNDS
    {
        return Err(RlnError::InvalidProof("malformed proof dimensions"));
    }
    if proof.ood_trace_cur.iter().any(|&v| !fp2_valid(v))
        || proof.ood_trace_next.iter().any(|&v| !fp2_valid(v))
        || proof.ood_quotient.iter().any(|&v| !fp2_valid(v))
    {
        return Err(RlnError::InvalidProof("OOD value out of range"));
    }

    let trace_root = decode_hash32(&proof.trace_root)?;
    let quotient_root = decode_hash32(&proof.quotient_root)?;
    let mut fri_roots = [[0u8; 32]; FRI_ROUNDS];
    for (r, encoded) in proof.fri_roots.iter().enumerate() {
        fri_roots[r] = decode_hash32(encoded)?;
    }

    let mut transcript = Transcript::new(pub_in);
    transcript.absorb(b"trace_root", &trace_root);
    let alpha = transcript.squeeze_fp2(b"alpha");
    transcript.absorb(b"quotient_root", &quotient_root);
    let z = transcript.squeeze_ood_point_fp2();
    let w_trace = gf_root_of_unity(TRACE_LEN);
    let z_next = fp2_scale(z, w_trace);

    // Verify DEEP-ALI out-of-domain AIR constraint identity at z ∈ F_{p^2} \ F_p
    let ood_cur: [Fp2; TRACE_WIDTH] = proof
        .ood_trace_cur
        .as_slice()
        .try_into()
        .expect("checked length");
    let ood_next: [Fp2; TRACE_WIDTH] = proof
        .ood_trace_next
        .as_slice()
        .try_into()
        .expect("checked length");
    let ood_q: [Fp2; QUOTIENT_CHUNKS] = proof
        .ood_quotient
        .as_slice()
        .try_into()
        .expect("checked length");

    let prep = PreprocessedAir::build();
    let prep_z = prep.eval_at_fp2(z);
    let row_pts = boundary_row_points();
    let expected_comp_z =
        evaluate_composition_point_fp2(z, &ood_cur, &ood_next, &prep_z, pub_in, alpha, &row_pts)?;

    let z_n = fp2_pow(z, TRACE_LEN as u64);
    let z_2n = fp2_mul(z_n, z_n);
    let claimed_comp_z = fp2_add(
        fp2_add(ood_q[0], fp2_mul(z_n, ood_q[1])),
        fp2_mul(z_2n, ood_q[2]),
    );
    if expected_comp_z != claimed_comp_z {
        return Err(RlnError::InvalidProof("OOD composition mismatch"));
    }

    let mut ood_bytes = Vec::with_capacity(NUM_DEEP_TERMS * 16);
    for &v in &ood_cur {
        ood_bytes.extend_from_slice(&v[0].to_le_bytes());
        ood_bytes.extend_from_slice(&v[1].to_le_bytes());
    }
    for &v in &ood_next {
        ood_bytes.extend_from_slice(&v[0].to_le_bytes());
        ood_bytes.extend_from_slice(&v[1].to_le_bytes());
    }
    for &v in &ood_q {
        ood_bytes.extend_from_slice(&v[0].to_le_bytes());
        ood_bytes.extend_from_slice(&v[1].to_le_bytes());
    }
    transcript.absorb(b"ood_evals", &ood_bytes);
    let beta = transcript.squeeze_fp2(b"beta");

    let mut beta_pows = [FP2_ZERO; NUM_DEEP_TERMS];
    let mut bp = FP2_ONE;
    for slot in beta_pows.iter_mut() {
        *slot = bp;
        bp = fp2_mul(bp, beta);
    }

    let mut fri_alphas = [FP2_ZERO; FRI_ROUNDS];
    for (r, root) in fri_roots.iter().enumerate() {
        transcript.absorb(format!("fri_root:{r}").as_bytes(), root);
        fri_alphas[r] = transcript.squeeze_fp2(format!("fri_alpha:{r}").as_bytes());
    }
    transcript.absorb_fp2(b"fri_final", proof.fri_final);

    if !transcript.verify_pow(proof.pow_nonce) {
        return Err(RlnError::InvalidProof("invalid FRI PoW nonce"));
    }
    let mut sorted_positions = transcript.squeeze_query_indices();
    sorted_positions.sort_unstable();

    // Verify deduplicated trace and quotient Merkle multiproofs
    let trace_packed = decode_u64s_b64url(&proof.trace_values_b64, NUM_QUERIES * TRACE_WIDTH)?;
    let trace_siblings = decode_hashes_b64url(&proof.trace_proof)?;
    let trace_leaves: Vec<(usize, [u8; 32])> = sorted_positions
        .iter()
        .enumerate()
        .map(|(i, &pos)| {
            let row = &trace_packed[i * TRACE_WIDTH..(i + 1) * TRACE_WIDTH];
            (pos, hash_u64_slice_leaf(b"rln-trace-leaf\0", row))
        })
        .collect();
    if !verify_stark_merkle_batch(&trace_root, LDE_LEN, &trace_leaves, &trace_siblings) {
        return Err(RlnError::InvalidProof("invalid trace merkle path"));
    }

    let q_width = QUOTIENT_CHUNKS * 2;
    let quotient_packed = decode_u64s_b64url(&proof.quotient_values_b64, NUM_QUERIES * q_width)?;
    let quotient_siblings = decode_hashes_b64url(&proof.quotient_proof)?;
    let quotient_leaves: Vec<(usize, [u8; 32])> = sorted_positions
        .iter()
        .enumerate()
        .map(|(i, &pos)| {
            let row = &quotient_packed[i * q_width..(i + 1) * q_width];
            (pos, hash_u64_slice_leaf(b"rln-quotient-leaf\0", row))
        })
        .collect();
    if !verify_stark_merkle_batch(
        &quotient_root,
        LDE_LEN,
        &quotient_leaves,
        &quotient_siblings,
    ) {
        return Err(RlnError::InvalidProof("invalid quotient merkle path"));
    }

    // Compute initial DEEP polynomial evaluations in F_{p^2} at all 40 sorted query points
    let w_lde = gf_root_of_unity(LDE_LEN);
    let mut active_map: Vec<(usize, Fp2)> = Vec::with_capacity(NUM_QUERIES);
    for (i, &pos) in sorted_positions.iter().enumerate() {
        let t_row = &trace_packed[i * TRACE_WIDTH..(i + 1) * TRACE_WIDTH];
        let q_row = &quotient_packed[i * q_width..(i + 1) * q_width];
        let x = gf_mul(COSET_SHIFT, gf_pow(w_lde, pos as u64));
        let inv_x_z = fp2_inv(fp2_sub(fp2_from_base(x), z))
            .ok_or(RlnError::InvalidProof("query point collided with z"))?;
        let inv_x_zn = fp2_inv(fp2_sub(fp2_from_base(x), z_next))
            .ok_or(RlnError::InvalidProof("query point collided with z*w"))?;

        let mut num_z = FP2_ZERO;
        let mut num_zn = FP2_ZERO;
        for c in 0..TRACE_WIDTH {
            let tv = fp2_from_base(t_row[c]);
            num_z = fp2_add(num_z, fp2_mul(beta_pows[c], fp2_sub(tv, ood_cur[c])));
            num_zn = fp2_add(
                num_zn,
                fp2_mul(beta_pows[TRACE_WIDTH + c], fp2_sub(tv, ood_next[c])),
            );
        }
        for c in 0..QUOTIENT_CHUNKS {
            let qv: Fp2 = [q_row[c * 2], q_row[c * 2 + 1]];
            num_z = fp2_add(
                num_z,
                fp2_mul(beta_pows[TRACE_WIDTH * 2 + c], fp2_sub(qv, ood_q[c])),
            );
        }
        let deep_val = fp2_add(fp2_mul(num_z, inv_x_z), fp2_mul(num_zn, inv_x_zn));
        active_map.push((pos, deep_val));
    }

    // Verify all 9 FRI folding rounds over F_{p^2} down to fri_final
    let mut domain_offset = COSET_SHIFT;
    let mut layer_len = LDE_LEN;
    for r in 0..FRI_ROUNDS {
        let half = layer_len / 2;
        let mut pair_indices: Vec<usize> = active_map.iter().map(|&(idx, _)| idx % half).collect();
        pair_indices.sort_unstable();
        pair_indices.dedup();

        let opening = &proof.fri_openings[r];
        let pairs_packed = decode_u64s_b64url(&opening.pairs_b64, pair_indices.len() * 4)?;
        let fri_siblings = decode_hashes_b64url(&opening.proof)?;

        let fri_leaves: Vec<(usize, [u8; 32])> = pair_indices
            .iter()
            .enumerate()
            .map(|(k, &pidx)| {
                let slice = &pairs_packed[k * 4..(k + 1) * 4];
                (pidx, hash_u64_slice_leaf(b"rln-fri-pair\0", slice))
            })
            .collect();
        if !verify_stark_merkle_batch(&fri_roots[r], half, &fri_leaves, &fri_siblings) {
            return Err(RlnError::InvalidProof("invalid FRI merkle path"));
        }

        // Check consistency for every active index against opened (v0, v1)
        for &(idx, exp_val) in &active_map {
            let pair_idx = idx % half;
            let k = pair_indices
                .binary_search(&pair_idx)
                .map_err(|_| RlnError::InvalidProof("missing FRI pair opening"))?;
            let actual_val: Fp2 = if idx >= half {
                [pairs_packed[k * 4 + 2], pairs_packed[k * 4 + 3]]
            } else {
                [pairs_packed[k * 4], pairs_packed[k * 4 + 1]]
            };
            if actual_val != exp_val {
                return Err(RlnError::InvalidProof("FRI consistency mismatch"));
            }
        }

        // Fold each unique opened pair into the next FRI round
        let w_r = gf_root_of_unity(layer_len);
        let mut next_active = Vec::with_capacity(pair_indices.len());
        for (k, &pidx) in pair_indices.iter().enumerate() {
            let v0: Fp2 = [pairs_packed[k * 4], pairs_packed[k * 4 + 1]];
            let v1: Fp2 = [pairs_packed[k * 4 + 2], pairs_packed[k * 4 + 3]];
            let x_i = gf_mul(domain_offset, gf_pow(w_r, pidx as u64));
            let inv_xi = gf_inv(x_i).ok_or(RlnError::InvalidProof("zero domain point"))?;
            let f_even = fp2_scale(fp2_add(v0, v1), INV_2);
            let f_odd = fp2_scale(fp2_sub(v0, v1), gf_mul(INV_2, inv_xi));
            let folded = fp2_add(f_even, fp2_mul(fri_alphas[r], f_odd));
            next_active.push((pidx, folded));
        }

        active_map = next_active;
        domain_offset = gf_mul(domain_offset, domain_offset);
        layer_len = half;
    }

    for &(_, final_val) in &active_map {
        if final_val != proof.fri_final {
            return Err(RlnError::InvalidProof("FRI final constant mismatch"));
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Signed Root Bundle (Monarch / kt-witness Offline Trust Anchor)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RlnRootSignature {
    pub key_id: String,
    pub signer: String,
    pub signature_b64url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RlnRootBundle {
    pub version: String,
    pub tier: String,
    pub tree_id: String,
    pub epoch: String,
    pub leaf_count: u32,
    pub merkle_root_hex: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub signatures: Vec<RlnRootSignature>,
}

/// Canonical newline-delimited Ed25519 signing payload for an `RlnRootBundle`.
/// Matches Elixir `Elektrine.Security.AttestedRln.canonical_root_bundle_payload/1`
/// and JavaScript `canonicalRootBundlePayload()` bit-for-bit.
pub fn canonical_root_bundle_payload(bundle: &RlnRootBundle) -> String {
    format!(
        "elektrine-rln-root-v1\ntier={}\ntree_id={}\nepoch={}\nleaf_count={}\nmerkle_root={}\nissued_at={}\nexpires_at={}\n",
        bundle.tier.trim(),
        bundle.tree_id.trim(),
        bundle.epoch.trim(),
        bundle.leaf_count,
        bundle.merkle_root_hex.trim().to_ascii_lowercase(),
        bundle.issued_at,
        bundle.expires_at,
    )
}

/// Verifies that an `RlnRootBundle` carries at least `min_valid_signatures`
/// distinct valid Ed25519 signatures from `trusted_pubkeys` (`(key_id, pubkey_bytes)`),
/// is not expired at `now_unix`, and matches `expected_root`.
pub fn verify_root_bundle(
    bundle: &RlnRootBundle,
    expected_root: &Fe4,
    trusted_pubkeys: &[(&str, [u8; 32])],
    min_valid_signatures: usize,
    now_unix: u64,
) -> Result<usize, RlnError> {
    if bundle.version != RLN_PROTOCOL_VERSION {
        return Err(RlnError::InvalidProof("unsupported bundle version"));
    }
    if min_valid_signatures == 0 {
        return Err(RlnError::InvalidInput("min_valid_signatures must be >= 1"));
    }
    if now_unix > bundle.expires_at {
        return Err(RlnError::InvalidProof("root bundle expired"));
    }
    let bundle_root = hex_to_fe4(&bundle.merkle_root_hex)?;
    if bundle_root != *expected_root {
        return Err(RlnError::InvalidProof("bundle root mismatch"));
    }

    let payload = canonical_root_bundle_payload(bundle);
    let mut verified_keys: Vec<&str> = Vec::new();

    for sig_entry in &bundle.signatures {
        let Some((trusted_id, pk_bytes)) = trusted_pubkeys
            .iter()
            .find(|(kid, _)| *kid == sig_entry.key_id.as_str())
        else {
            continue;
        };
        if verified_keys.contains(trusted_id) {
            continue;
        }
        let Ok(sig_raw) = BASE64URL_NOPAD.decode(sig_entry.signature_b64url.trim().as_bytes())
        else {
            continue;
        };
        let Ok(sig_arr): Result<[u8; 64], _> = sig_raw.try_into() else {
            continue;
        };
        let Ok(vk) = VerifyingKey::from_bytes(pk_bytes) else {
            continue;
        };
        let sig = EdSignature::from_bytes(&sig_arr);
        if vk.verify_strict(payload.as_bytes(), &sig).is_ok() {
            verified_keys.push(*trusted_id);
        }
    }

    if verified_keys.len() < min_valid_signatures {
        return Err(RlnError::InvalidProof(
            "insufficient valid witness/issuer root signatures",
        ));
    }

    Ok(verified_keys.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_secret(seed: u8) -> Fe4 {
        bytes_to_fe4(b"test-secret\0", &[seed])
    }

    #[test]
    fn poseidon2_is_deterministic_and_domain_separated() {
        let a = sample_secret(1);
        let b = sample_secret(2);
        let h1 = poseidon2_compress(&a, &b, DOMAIN_COMMIT);
        let h2 = poseidon2_compress(&a, &b, DOMAIN_COMMIT);
        let h3 = poseidon2_compress(&a, &b, DOMAIN_MERKLE);
        assert_eq!(h1, h2);
        assert_ne!(h1, h3);
        assert!(fe4_valid(&h1));
    }

    #[test]
    fn fp2_quadratic_extension_invariants() {
        // Verify 7 is a quadratic non-residue mod Goldilocks prime p
        assert_eq!(
            gf_pow(FP2_NON_RESIDUE, (GOLDILOCKS_PRIME - 1) / 2),
            GOLDILOCKS_PRIME - 1
        );
        let a: Fp2 = [123456789012345, 987654321098765];
        let b: Fp2 = [555555555555555, 777777777777777];
        let inv_a = fp2_inv(a).expect("nonzero Fp2 element is invertible");
        assert_eq!(fp2_mul(a, inv_a), FP2_ONE);
        assert_eq!(fp2_inv(FP2_ZERO), None);
        // (a * b) * a^-1 == b
        assert_eq!(fp2_mul(fp2_mul(a, b), inv_a), b);
        // w^2 == 7
        assert_eq!(fp2_mul([0, 1], [0, 1]), [FP2_NON_RESIDUE, 0]);
    }

    #[test]
    fn end_to_end_zk_stark_prove_verify_and_tamper_rejection() {
        let s0 = sample_secret(10);
        let s1 = sample_secret(11);
        let s2 = sample_secret(12);
        let leaves = vec![
            commit_identity(&s0),
            commit_identity(&s1),
            commit_identity(&s2),
        ];
        let (root, siblings, bits) = merkle_root_and_path(&leaves, 1).expect("merkle path");
        assert!(verify_merkle_path(&leaves[1], &siblings, &bits, &root));

        let scope = derive_scope("acme.com", "2026-12-07T23", 0);
        let msg = hash_message(b"POST /comments hello world");
        let witness = RlnWitness {
            secret: s1,
            merkle_siblings: siblings,
            merkle_path_bits: bits,
        };

        let proof = prove_rln(&witness, &root, &scope, &msg).expect("prove_rln");
        assert_eq!(proof.version, RLN_PROTOCOL_VERSION);
        verify_rln(&proof).expect("verify_rln");

        // Verify compact batch multiproof + FRI round count stay within compact budget
        assert_eq!(proof.fri_roots.len(), FRI_ROUNDS);
        assert_eq!(proof.fri_openings.len(), FRI_ROUNDS);
        assert!(
            proof.trace_values_b64.len() < 40_000,
            "v2 AttestedRln trace values exceeded compact budget: {}",
            proof.trace_values_b64.len()
        );
        assert!(
            proof.trace_proof.len() < 40_000,
            "v2 AttestedRln trace Merkle batch exceeded compact budget: {}",
            proof.trace_proof.len()
        );

        // Tamper nullifier -> must fail
        let mut bad_null = proof.clone();
        bad_null.public_inputs.nullifier[0] = gf_add(bad_null.public_inputs.nullifier[0], 1);
        assert!(verify_rln(&bad_null).is_err());

        // Tamper share -> must fail
        let mut bad_share = proof.clone();
        bad_share.public_inputs.share_y[2] = gf_add(bad_share.public_inputs.share_y[2], 1);
        assert!(verify_rln(&bad_share).is_err());

        // Tamper merkle root -> must fail
        let mut bad_root = proof.clone();
        bad_root.public_inputs.merkle_root[0] = gf_add(bad_root.public_inputs.merkle_root[0], 1);
        assert!(verify_rln(&bad_root).is_err());

        // Tamper OOD evaluation (both real and imaginary limbs) -> must fail
        let mut bad_ood0 = proof.clone();
        bad_ood0.ood_trace_cur[0][0] = gf_add(bad_ood0.ood_trace_cur[0][0], 1);
        assert!(verify_rln(&bad_ood0).is_err());

        let mut bad_ood1 = proof.clone();
        bad_ood1.ood_trace_cur[0][1] = gf_add(bad_ood1.ood_trace_cur[0][1], 1);
        assert!(verify_rln(&bad_ood1).is_err());

        // Tamper FRI final constant -> must fail
        let mut bad_final = proof.clone();
        bad_final.fri_final[1] = gf_add(bad_final.fri_final[1], 1);
        assert!(verify_rln(&bad_final).is_err());

        // Tamper FRI PoW nonce -> must fail
        let mut bad_pow = proof.clone();
        bad_pow.pow_nonce = bad_pow.pow_nonce.wrapping_add(1);
        assert!(verify_rln(&bad_pow).is_err());

        // Tamper FRI batch Merkle proof -> must fail
        let mut bad_fri = proof.clone();
        let mut raw_p = BASE64URL_NOPAD
            .decode(bad_fri.fri_openings[0].proof.as_bytes())
            .unwrap();
        raw_p[0] ^= 0x01;
        bad_fri.fri_openings[0].proof = BASE64URL_NOPAD.encode(&raw_p);
        assert!(verify_rln(&bad_fri).is_err());
    }

    #[test]
    fn double_spend_in_same_epoch_recovers_exact_secret_and_slashes() {
        let secret = sample_secret(42);
        let commitment = commit_identity(&secret);
        let leaves = vec![commit_identity(&sample_secret(1)), commitment];
        let (root, siblings, bits) = merkle_root_and_path(&leaves, 1).expect("merkle");
        let scope = derive_scope("example.org", "2026-12-07T23", 0);

        let w1 = RlnWitness {
            secret,
            merkle_siblings: siblings.clone(),
            merkle_path_bits: bits.clone(),
        };
        let w2 = RlnWitness {
            secret,
            merkle_siblings: siblings,
            merkle_path_bits: bits,
        };

        let m1 = hash_message(b"spam message #1");
        let m2 = hash_message(b"spam message #2");
        let p1 = prove_rln(&w1, &root, &scope, &m1).expect("proof 1");
        let p2 = prove_rln(&w2, &root, &scope, &m2).expect("proof 2");

        verify_rln(&p1).expect("verify 1");
        verify_rln(&p2).expect("verify 2");

        // Same scope -> identical nullifier, different trace roots (ZK blinding!)
        assert_eq!(p1.public_inputs.nullifier, p2.public_inputs.nullifier);
        assert_ne!(p1.trace_root, p2.trace_root);

        // Two requests in the same epoch algebraically extract the exact 256-bit secret!
        let recovered = recover_secret_from_shares(
            &scope,
            &p1.public_inputs.nullifier,
            &m1,
            &p1.public_inputs.share_y,
            &m2,
            &p2.public_inputs.share_y,
        )
        .expect("recover secret");

        assert_eq!(recovered, secret);
        assert!(verify_slash_secret(&recovered, &commitment));
    }

    #[test]
    fn different_sites_or_epochs_produce_unlinkable_nullifiers() {
        let secret = sample_secret(99);
        let s_a = derive_scope("site-a.com", "2026-12-07T23", 0);
        let s_b = derive_scope("site-b.com", "2026-12-07T23", 0);
        let s_next = derive_scope("site-a.com", "2026-12-08T00", 0);

        let n_a = derive_nullifier(&derive_slope(&secret, &s_a));
        let n_b = derive_nullifier(&derive_slope(&secret, &s_b));
        let n_next = derive_nullifier(&derive_slope(&secret, &s_next));

        assert_ne!(n_a, n_b);
        assert_ne!(n_a, n_next);
        assert_ne!(n_b, n_next);
    }

    #[test]
    fn matches_elixir_and_js_cross_language_canonical_vector() {
        let s = bytes_to_fe4(b"cross-lang-v1\0", b"alice");
        let c = commit_identity(&s);
        let (root, siblings, bits) = merkle_root_and_path(&[c], 0).expect("merkle");
        let scope = derive_scope("cross-lang.example", "2026-12-07T23", 0);
        let msg = hash_message(b"hello across rust elixir js");
        let proof = prove_rln(
            &RlnWitness {
                secret: s,
                merkle_siblings: siblings,
                merkle_path_bits: bits,
            },
            &root,
            &scope,
            &msg,
        )
        .expect("prove");
        verify_rln(&proof).expect("verify");

        assert_eq!(
            fe4_to_hex(&proof.public_inputs.merkle_root),
            "4327988eca3e53b3cc581124dafd9faebca5e88cebe30bb923af5f2a1d7f6ec9"
        );
        assert_eq!(
            fe4_to_hex(&proof.public_inputs.nullifier),
            "d03ffc2b9fc03be76142c15efce27df05f0a96568f721dfcaec2727126370134"
        );
    }

    #[test]
    fn stark_parameters_guarantee_128bit_soundness_and_non_overdetermined_zk_blinding() {
        // Conjectured soundness: NUM_QUERIES * log2(BLOWUP) + FRI_POW_BITS >= 128
        let conjectured_bits =
            NUM_QUERIES * (BLOWUP.trailing_zeros() as usize) + (FRI_POW_BITS as usize);
        assert!(conjectured_bits >= 128);
        // Proven Johnson-bound soundness: NUM_QUERIES * (log2(BLOWUP)/2) + FRI_POW_BITS >= 128
        let proven_bits_x2 =
            NUM_QUERIES * (BLOWUP.trailing_zeros() as usize) + 2 * (FRI_POW_BITS as usize);
        assert!(proven_bits_x2 >= 256);
        // Information-theoretic ZK blinding budget per column strictly exceeds revealed evaluations
        // (NUM_QUERIES LDE openings + 4 base-field OOD equations) with large margin.
        let blinding_rows = TRACE_LEN - ACTIVE_ROWS;
        assert!(blinding_rows > 4 * (NUM_QUERIES + 4));
    }
}
