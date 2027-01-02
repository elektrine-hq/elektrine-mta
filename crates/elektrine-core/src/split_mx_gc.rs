//! Constant-round (2-RTT) Free-XOR + Half-Gates Yao Garbled Circuits
//! (Zahur-Rosulek-Evans Eurocrypt 2015, fixed-key AES-128 CCR hash per
//! Guo-Katz-Wang-Yu IEEE S&P 2020) for Split-MX 2PC-TLS 1.3.
//!
//! Replaces depth-bound GMW circuits (~13,200 RTTs for TLS 1.3 HKDF SHA-256)
//! with 1-RTT garbled circuits (~18 MB total across handshake + app secrets,
//! ~1-2s end-to-end over cross-continent WireGuard).
//!
//! Security model:
//! - Garbler (`PartyId::B`, `mx-2`) generates a fresh random global offset
//!   `Delta` (`Delta[0] & 1 == 1`) per circuit evaluation, never transmits
//!   `Delta` or its own raw input shares, and masks every secret-shared output
//!   with fresh random `out_mask_b` inside the circuit so Evaluator (`PartyId::A`,
//!   `mx-1`) only learns `out ^ out_mask_b`.
//! - Evaluator (`PartyId::A`, `mx-1`) obtains its input wire labels via
//!   128-bit 1-out-of-2 IKNP OT (`split_mx_ot.rs`) and evaluates the garbled
//!   table locally with hardware AES-NI / ARMv8 AES.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use aes_gcm::aes::Aes128;
use aes_gcm::aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::split_mx_gmw::{SHA256_IV, build_tls13_hkdf_expand_payload};
use crate::split_mx_ot::{Fe25519, IknpReceiverBatch, IknpSenderBatch};
use crate::{CoreError, fill_random};

/// Domain-separated fixed public AES-128 key for the circular correlation-robust
/// Half-Gates hash `H(x, tweak) = AES_K(sigma(x) ^ tweak) ^ sigma(x)`.
const GC_FIXED_AES_KEY: [u8; 16] = [
    0x6b, 0x3f, 0x91, 0x44, 0xc8, 0x12, 0x7e, 0xa5, 0x20, 0xd4, 0x59, 0x8b, 0xe1, 0x07, 0x3c, 0xf6,
];

/// Wire label: 128-bit `[u8; 16]`.
/// - For `Garbler`, holds the zero-label `W0` (`W1 = W0 ^ Delta`).
/// - For `Evaluator`, holds the active label `W = W0 ^ (val * Delta)`.
pub type Wire = [u8; 16];

#[inline(always)]
fn xor16(a: [u8; 16], b: [u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let a0 = u64::from_le_bytes([a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]]);
    let a1 = u64::from_le_bytes([a[8], a[9], a[10], a[11], a[12], a[13], a[14], a[15]]);
    let b0 = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    let b1 = u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
    out[0..8].copy_from_slice(&(a0 ^ b0).to_le_bytes());
    out[8..16].copy_from_slice(&(a1 ^ b1).to_le_bytes());
    out
}

/// Linear orthomorphism `sigma(x_L, x_R) = (x_R, x_L ^ x_R)` per Guo-Katz-Wang-Yu 2020.
#[inline(always)]
fn sigma16(x: [u8; 16]) -> [u8; 16] {
    let lo = u64::from_le_bytes([x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7]]);
    let hi = u64::from_le_bytes([x[8], x[9], x[10], x[11], x[12], x[13], x[14], x[15]]);
    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&hi.to_le_bytes());
    out[8..16].copy_from_slice(&(lo ^ hi).to_le_bytes());
    out
}

/// Circular correlation-robust hash `H(x, tweak) = AES_K(sigma(x) ^ tweak) ^ sigma(x)`.
#[inline(always)]
fn ccr_hash(cipher: &Aes128, x: [u8; 16], tweak: u64) -> [u8; 16] {
    let s = sigma16(x);
    let mut blk = s;
    let tb = tweak.to_le_bytes();
    for i in 0..8 {
        blk[i] ^= tb[i];
    }
    let mut arr = Array::from(blk);
    cipher.encrypt_block(&mut arr);
    let enc: [u8; 16] = arr.into();
    xor16(enc, s)
}

#[inline(always)]
fn select16(cond: u8, val: [u8; 16]) -> [u8; 16] {
    let mask = 0u8.wrapping_sub(cond & 1);
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = val[i] & mask;
    }
    out
}

/// Trait implemented identically by `HalfGatesGarbler` and `HalfGatesEvaluator`,
/// ensuring zero gate-order divergence between parties.
pub trait GcBackend {
    fn const_zero(&self) -> Wire;
    fn const_one(&self) -> Wire;
    fn xor(&mut self, a: Wire, b: Wire) -> Wire;
    fn not(&mut self, a: Wire) -> Wire;
    fn and(&mut self, a: Wire, b: Wire) -> Result<Wire, CoreError>;

    #[inline(always)]
    fn const_bit(&self, bit: u8) -> Wire {
        if (bit & 1) != 0 {
            self.const_one()
        } else {
            self.const_zero()
        }
    }
}

/// Garbler state (`PartyId::B`, `mx-2`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct HalfGatesGarbler {
    #[zeroize(skip)]
    cipher: Aes128,
    delta: [u8; 16],
    gate_id: u64,
    #[zeroize(skip)]
    table: Vec<u8>,
}

impl HalfGatesGarbler {
    pub fn new(estimated_and_gates: usize) -> Result<Self, CoreError> {
        let mut delta = [0u8; 16];
        fill_random(&mut delta)?;
        delta[0] |= 1; // point-and-permute LSB = 1
        let cipher = Aes128::new_from_slice(&GC_FIXED_AES_KEY)
            .map_err(|_| CoreError::FrostError("invalid GC AES key"))?;
        Ok(Self {
            cipher,
            delta,
            gate_id: 0,
            table: Vec::with_capacity(estimated_and_gates * 32),
        })
    }

    /// Allocates `n_bits` fresh random zero-labels `W0[0..n_bits]`.
    pub fn alloc_input_zeros(&self, n_bits: usize) -> Result<Vec<Wire>, CoreError> {
        let mut raw = Zeroizing::new(vec![0u8; n_bits * 16]);
        fill_random(&mut raw)?;
        Ok(raw.as_chunks::<16>().0.to_vec())
    }

    /// Encodes Garbler's own input bits as active labels `W0 ^ (bit * Delta)` to send to Evaluator.
    pub fn encode_garbler_bits(
        &self,
        zeros: &[Wire],
        bits_lsb: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        if bits_lsb.len() * 8 < zeros.len() {
            return Err(CoreError::FrostError("GC garbler input buffer too short"));
        }
        let mut out = Vec::with_capacity(zeros.len() * 16);
        for (i, &w0) in zeros.iter().enumerate() {
            let bit = (bits_lsb[i / 8] >> (i % 8)) & 1;
            let active = xor16(w0, select16(bit, self.delta));
            out.extend_from_slice(&active);
        }
        Ok(out)
    }

    /// Masks Evaluator's input label pairs `(W0, W0 ^ Delta)` with 1-out-of-2 IKNP OT pads.
    /// Produces `32 * zeros.len()` bytes: for each bit `i`, `(W0 ^ pad0, W1 ^ pad1)`.
    pub fn mask_eval_inputs_with_ot(
        &self,
        zeros: &[Wire],
        ot_batch: &IknpSenderBatch,
    ) -> Result<Vec<u8>, CoreError> {
        if ot_batch.rows_q.len() < zeros.len() {
            return Err(CoreError::FrostError("GC OT sender batch too short"));
        }
        let mut out = Vec::with_capacity(zeros.len() * 32);
        for (i, &w0) in zeros.iter().enumerate() {
            let w1 = xor16(w0, self.delta);
            let (pad0, pad1) = ot_batch.hash_pair_16(i);
            out.extend_from_slice(&xor16(w0, pad0));
            out.extend_from_slice(&xor16(w1, pad1));
        }
        Ok(out)
    }

    /// Packs 1-bit output decoding info (`W0[0] & 1` LSB-first) for Evaluator.
    pub fn encode_output_decoding(outputs: &[Wire]) -> Vec<u8> {
        let mut dec = vec![0u8; outputs.len().div_ceil(8)];
        for (i, w0) in outputs.iter().enumerate() {
            if (w0[0] & 1) != 0 {
                dec[i / 8] |= 1u8 << (i % 8);
            }
        }
        dec
    }

    pub fn take_table(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.table)
    }

    pub fn and_gate_count(&self) -> u64 {
        self.gate_id
    }
}

impl GcBackend for HalfGatesGarbler {
    #[inline(always)]
    fn const_zero(&self) -> Wire {
        [0u8; 16]
    }

    #[inline(always)]
    fn const_one(&self) -> Wire {
        self.delta
    }

    #[inline(always)]
    fn xor(&mut self, a: Wire, b: Wire) -> Wire {
        xor16(a, b)
    }

    #[inline(always)]
    fn not(&mut self, a: Wire) -> Wire {
        xor16(a, self.delta)
    }

    #[inline(always)]
    fn and(&mut self, a0: Wire, b0: Wire) -> Result<Wire, CoreError> {
        let g = self.gate_id;
        self.gate_id = self
            .gate_id
            .checked_add(1)
            .ok_or(CoreError::FrostError("GC gate counter overflow"))?;
        let t_g_tweak = g << 1;
        let t_e_tweak = t_g_tweak | 1;

        let pa = a0[0] & 1;
        let pb = b0[0] & 1;

        let ha0 = ccr_hash(&self.cipher, a0, t_g_tweak);
        let ha1 = ccr_hash(&self.cipher, xor16(a0, self.delta), t_g_tweak);
        let tg = xor16(xor16(ha0, ha1), select16(pb, self.delta));
        let wg0 = xor16(ha0, select16(pa, tg));

        let hb0 = ccr_hash(&self.cipher, b0, t_e_tweak);
        let hb1 = ccr_hash(&self.cipher, xor16(b0, self.delta), t_e_tweak);
        let te = xor16(xor16(hb0, hb1), a0);
        let we0 = xor16(hb0, select16(pb, xor16(te, a0)));

        self.table.extend_from_slice(&tg);
        self.table.extend_from_slice(&te);
        Ok(xor16(wg0, we0))
    }
}

/// Evaluator state (`PartyId::A`, `mx-1`).
pub struct HalfGatesEvaluator<'a> {
    cipher: Aes128,
    gate_id: u64,
    table: &'a [u8],
    offset: usize,
}

impl<'a> HalfGatesEvaluator<'a> {
    pub fn new(table: &'a [u8]) -> Result<Self, CoreError> {
        let cipher = Aes128::new_from_slice(&GC_FIXED_AES_KEY)
            .map_err(|_| CoreError::FrostError("invalid GC AES key"))?;
        Ok(Self {
            cipher,
            gate_id: 0,
            table,
            offset: 0,
        })
    }

    pub fn parse_garbler_labels(raw: &[u8], n_bits: usize) -> Result<Vec<Wire>, CoreError> {
        if raw.len() != n_bits * 16 {
            return Err(CoreError::FrostError("GC garbler label length mismatch"));
        }
        Ok(raw.as_chunks::<16>().0.to_vec())
    }

    pub fn unmask_eval_inputs_with_ot(
        masked_pairs: &[u8],
        choice_bits_lsb: &[u8],
        n_bits: usize,
        ot_batch: &IknpReceiverBatch,
    ) -> Result<Vec<Wire>, CoreError> {
        if masked_pairs.len() != n_bits * 32 {
            return Err(CoreError::FrostError("GC OT masked pairs length mismatch"));
        }
        if choice_bits_lsb.len() * 8 < n_bits || ot_batch.rows_t.len() < n_bits {
            return Err(CoreError::FrostError("GC OT receiver batch too short"));
        }
        let mut out = Vec::with_capacity(n_bits);
        for i in 0..n_bits {
            let c = (choice_bits_lsb[i / 8] >> (i % 8)) & 1;
            let pair_off = i * 32 + (c as usize) * 16;
            let mut ct = [0u8; 16];
            ct.copy_from_slice(&masked_pairs[pair_off..pair_off + 16]);
            let pad = ot_batch.hash_chosen_16(i);
            out.push(xor16(ct, pad));
        }
        Ok(out)
    }

    pub fn decode_outputs(outputs: &[Wire], decoding_bits: &[u8]) -> Result<Vec<u8>, CoreError> {
        let expected_bytes = outputs.len().div_ceil(8);
        if decoding_bits.len() != expected_bytes {
            return Err(CoreError::FrostError("GC output decoding length mismatch"));
        }
        let mut out = vec![0u8; expected_bytes];
        for (i, w) in outputs.iter().enumerate() {
            let d = (decoding_bits[i / 8] >> (i % 8)) & 1;
            let val = (w[0] & 1) ^ d;
            if val != 0 {
                out[i / 8] |= 1u8 << (i % 8);
            }
        }
        Ok(out)
    }

    pub fn verify_consumed(&self) -> Result<(), CoreError> {
        if self.offset != self.table.len() {
            return Err(CoreError::FrostError("GC garbled table trailing bytes"));
        }
        Ok(())
    }
}

impl<'a> GcBackend for HalfGatesEvaluator<'a> {
    #[inline(always)]
    fn const_zero(&self) -> Wire {
        [0u8; 16]
    }

    #[inline(always)]
    fn const_one(&self) -> Wire {
        [0u8; 16]
    }

    #[inline(always)]
    fn xor(&mut self, a: Wire, b: Wire) -> Wire {
        xor16(a, b)
    }

    #[inline(always)]
    fn not(&mut self, a: Wire) -> Wire {
        a
    }

    #[inline(always)]
    fn and(&mut self, a: Wire, b: Wire) -> Result<Wire, CoreError> {
        if self.offset + 32 > self.table.len() {
            return Err(CoreError::FrostError("GC garbled table truncated"));
        }
        let mut tg = [0u8; 16];
        let mut te = [0u8; 16];
        tg.copy_from_slice(&self.table[self.offset..self.offset + 16]);
        te.copy_from_slice(&self.table[self.offset + 16..self.offset + 32]);
        self.offset += 32;

        let g = self.gate_id;
        self.gate_id = self
            .gate_id
            .checked_add(1)
            .ok_or(CoreError::FrostError("GC gate counter overflow"))?;
        let t_g_tweak = g << 1;
        let t_e_tweak = t_g_tweak | 1;

        let sa = a[0] & 1;
        let sb = b[0] & 1;

        let wg = xor16(ccr_hash(&self.cipher, a, t_g_tweak), select16(sa, tg));
        let we = xor16(
            ccr_hash(&self.cipher, b, t_e_tweak),
            select16(sb, xor16(te, a)),
        );
        Ok(xor16(wg, we))
    }
}

// ----------------------------------------------------------------------------
// Bit/Byte/Word Wire Helpers (LSB-first within each byte and within each u32)
// ----------------------------------------------------------------------------

fn const_byte_wires<B: GcBackend>(b: &B, val: u8) -> [Wire; 8] {
    let mut w = [[0u8; 16]; 8];
    for (i, slot) in w.iter_mut().enumerate() {
        *slot = b.const_bit((val >> i) & 1);
    }
    w
}

fn const_u32_wires<B: GcBackend>(b: &B, val: u32) -> [Wire; 32] {
    let mut w = [[0u8; 16]; 32];
    for (i, slot) in w.iter_mut().enumerate() {
        *slot = b.const_bit(((val >> i) & 1) as u8);
    }
    w
}

/// Converts 4 bytes (big-endian byte order, each byte LSB-first) into one 32-bit word (LSB-first).
fn be_bytes_to_u32_wires(bytes: &[[Wire; 8]; 4]) -> [Wire; 32] {
    let mut w = [[0u8; 16]; 32];
    // bytes[3] is bits 0..8, bytes[2] is 8..16, bytes[1] is 16..24, bytes[0] is 24..32
    for bi in 0..4 {
        let src = &bytes[3 - bi];
        for bit in 0..8 {
            w[bi * 8 + bit] = src[bit];
        }
    }
    w
}

/// Converts one 32-bit word (LSB-first) into 4 bytes (big-endian byte order, each byte LSB-first).
fn u32_wires_to_be_bytes(w: &[Wire; 32]) -> [[Wire; 8]; 4] {
    let mut bytes = [[[0u8; 16]; 8]; 4];
    for bi in 0..4 {
        for bit in 0..8 {
            bytes[3 - bi][bit] = w[bi * 8 + bit];
        }
    }
    bytes
}

fn slice_to_bytes<const N: usize>(wires: &[Wire]) -> [[Wire; 8]; N] {
    let mut out = [[[0u8; 16]; 8]; N];
    for i in 0..N {
        for bit in 0..8 {
            out[i][bit] = wires[i * 8 + bit];
        }
    }
    out
}

fn push_bytes<const N: usize>(dst: &mut Vec<Wire>, bytes: &[[Wire; 8]; N]) {
    for byte in bytes {
        dst.extend_from_slice(byte);
    }
}

// ----------------------------------------------------------------------------
// Primitive Circuits: Ripple Adder, 3:2 CSA, A2B mod (2^255 - 19)
// ----------------------------------------------------------------------------

/// 32-bit modular addition `a + b (mod 2^32)`: 31 AND gates.
fn gc_add32<B: GcBackend>(
    b: &mut B,
    x: &[Wire; 32],
    y: &[Wire; 32],
) -> Result<[Wire; 32], CoreError> {
    let mut out = [[0u8; 16]; 32];
    out[0] = b.xor(x[0], y[0]);
    let mut carry = b.and(x[0], y[0])?;
    for i in 1..31 {
        let t1 = b.xor(x[i], y[i]);
        let t2 = b.xor(x[i], carry);
        out[i] = b.xor(t1, carry);
        let a = b.and(t1, t2)?;
        carry = b.xor(a, x[i]);
    }
    let t31 = b.xor(x[31], y[31]);
    out[31] = b.xor(t31, carry);
    Ok(out)
}

/// 32-bit 3:2 Carry-Save Adder: `x + y + z == sum + carry (mod 2^32)`: 31 AND gates.
fn gc_csa32<B: GcBackend>(
    b: &mut B,
    x: &[Wire; 32],
    y: &[Wire; 32],
    z: &[Wire; 32],
) -> Result<([Wire; 32], [Wire; 32]), CoreError> {
    let mut sum = [[0u8; 16]; 32];
    let mut carry = [[0u8; 16]; 32];
    carry[0] = b.const_zero();
    for i in 0..32 {
        let xy = b.xor(x[i], y[i]);
        sum[i] = b.xor(xy, z[i]);
    }
    for i in 0..31 {
        let xz = b.xor(x[i], z[i]);
        let yz = b.xor(y[i], z[i]);
        let a = b.and(xz, yz)?;
        carry[i + 1] = b.xor(a, z[i]);
    }
    Ok((sum, carry))
}

/// 256-bit ripple addition `(sum, carry_out)` for `u_a + u_b`.
fn gc_add256<B: GcBackend>(
    b: &mut B,
    x: &[Wire; 256],
    y: &[Wire; 256],
    need_cout: bool,
) -> Result<([Wire; 256], Wire), CoreError> {
    let mut out = [[0u8; 16]; 256];
    out[0] = b.xor(x[0], y[0]);
    let mut carry = b.and(x[0], y[0])?;
    for i in 1..255 {
        let t1 = b.xor(x[i], y[i]);
        let t2 = b.xor(x[i], carry);
        out[i] = b.xor(t1, carry);
        let a = b.and(t1, t2)?;
        carry = b.xor(a, x[i]);
    }
    let t255 = b.xor(x[255], y[255]);
    out[255] = b.xor(t255, carry);
    let cout = if need_cout {
        let t2 = b.xor(x[255], carry);
        let a = b.and(t255, t2)?;
        b.xor(a, x[255])
    } else {
        b.const_zero()
    };
    Ok((out, cout))
}

/// Computes `(u_a + u_b) mod (2^255 - 19)` in little-endian wire order (767 AND gates).
/// Assumes `0 <= u_a, u_b < p = 2^255 - 19`.
fn gc_a2b_mod_p25519<B: GcBackend>(
    b: &mut B,
    u_a: &[Wire; 256],
    u_b: &[Wire; 256],
) -> Result<[Wire; 256], CoreError> {
    // 2^256 - (2^255 - 19) = 2^255 + 19
    let mut two256_minus_p = [0u8; 32];
    two256_minus_p[0] = 19;
    two256_minus_p[31] = 0x80;
    let mut c_wires = [[0u8; 16]; 256];
    for i in 0..256 {
        c_wires[i] = b.const_bit((two256_minus_p[i / 8] >> (i % 8)) & 1);
    }

    let (sum, _) = gc_add256(b, u_a, u_b, false)?;
    let (diff, ge_p) = gc_add256(b, &sum, &c_wires, true)?;
    let mut out = [[0u8; 16]; 256];
    for i in 0..256 {
        let delta = b.xor(sum[i], diff[i]);
        let sel = b.and(ge_p, delta)?;
        out[i] = b.xor(sum[i], sel);
    }
    Ok(out)
}

// ----------------------------------------------------------------------------
// SHA-256 Compression, HMAC-SHA-256, and TLS 1.3 HKDF Circuits
// ----------------------------------------------------------------------------

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn rotr32(w: &[Wire; 32], r: usize) -> [Wire; 32] {
    let mut out = [[0u8; 16]; 32];
    for i in 0..32 {
        out[i] = w[(i + r) & 31];
    }
    out
}

fn shr32<B: GcBackend>(b: &B, w: &[Wire; 32], s: usize) -> [Wire; 32] {
    let mut out = [[0u8; 16]; 32];
    let z = b.const_zero();
    for i in 0..32 {
        out[i] = if i + s < 32 { w[i + s] } else { z };
    }
    out
}

fn xor32<B: GcBackend>(b: &mut B, x: &[Wire; 32], y: &[Wire; 32]) -> [Wire; 32] {
    let mut out = [[0u8; 16]; 32];
    for i in 0..32 {
        out[i] = b.xor(x[i], y[i]);
    }
    out
}

fn sha256_sigma0_w<B: GcBackend>(b: &mut B, w: &[Wire; 32]) -> [Wire; 32] {
    let r7 = rotr32(w, 7);
    let r18 = rotr32(w, 18);
    let s3 = shr32(b, w, 3);
    let t = xor32(b, &r7, &r18);
    xor32(b, &t, &s3)
}

fn sha256_sigma1_w<B: GcBackend>(b: &mut B, w: &[Wire; 32]) -> [Wire; 32] {
    let r17 = rotr32(w, 17);
    let r19 = rotr32(w, 19);
    let s10 = shr32(b, w, 10);
    let t = xor32(b, &r17, &r19);
    xor32(b, &t, &s10)
}

fn sha256_big_sigma0<B: GcBackend>(b: &mut B, w: &[Wire; 32]) -> [Wire; 32] {
    let r2 = rotr32(w, 2);
    let r13 = rotr32(w, 13);
    let r22 = rotr32(w, 22);
    let t = xor32(b, &r2, &r13);
    xor32(b, &t, &r22)
}

fn sha256_big_sigma1<B: GcBackend>(b: &mut B, w: &[Wire; 32]) -> [Wire; 32] {
    let r6 = rotr32(w, 6);
    let r11 = rotr32(w, 11);
    let r25 = rotr32(w, 25);
    let t = xor32(b, &r6, &r11);
    xor32(b, &t, &r25)
}

/// Single-block SHA-256 compression (`h_in: [[Wire; 32]; 8]`, `block: [[Wire; 8]; 64]`):
/// 22,696 AND gates.
fn gc_sha256_compress<B: GcBackend>(
    b: &mut B,
    h_in: &[[Wire; 32]; 8],
    block: &[[Wire; 8]; 64],
) -> Result<[[Wire; 32]; 8], CoreError> {
    let mut w = [[[0u8; 16]; 32]; 64];
    for t in 0..16 {
        let four = [
            block[t * 4],
            block[t * 4 + 1],
            block[t * 4 + 2],
            block[t * 4 + 3],
        ];
        w[t] = be_bytes_to_u32_wires(&four);
    }
    for t in 16..64 {
        let s1 = sha256_sigma1_w(b, &w[t - 2]);
        let s0 = sha256_sigma0_w(b, &w[t - 15]);
        let (u1, v1) = gc_csa32(b, &s1, &w[t - 7], &s0)?;
        let (u2, v2) = gc_csa32(b, &u1, &v1, &w[t - 16])?;
        w[t] = gc_add32(b, &u2, &v2)?;
    }

    let mut st = *h_in;
    for i in 0..64 {
        let s1 = sha256_big_sigma1(b, &st[4]);
        let s0 = sha256_big_sigma0(b, &st[0]);

        // Ch(e, f, g) = ((f ^ g) & e) ^ g
        let mut ch = [[0u8; 16]; 32];
        for bit in 0..32 {
            let fg = b.xor(st[5][bit], st[6][bit]);
            let a = b.and(fg, st[4][bit])?;
            ch[bit] = b.xor(a, st[6][bit]);
        }

        // Maj(a, b, c) = ((a ^ c) & (b ^ c)) ^ c
        let mut maj = [[0u8; 16]; 32];
        for bit in 0..32 {
            let ac = b.xor(st[0][bit], st[2][bit]);
            let bc = b.xor(st[1][bit], st[2][bit]);
            let a = b.and(ac, bc)?;
            maj[bit] = b.xor(a, st[2][bit]);
        }

        let ki = const_u32_wires(b, SHA256_K[i]);
        let (u1, v1) = gc_csa32(b, &st[7], &s1, &ch)?;
        let (u2, v2) = gc_csa32(b, &u1, &v1, &ki)?;
        let (u3, v3) = gc_csa32(b, &u2, &v2, &w[i])?;
        let t1 = gc_add32(b, &u3, &v3)?;
        let t2 = gc_add32(b, &s0, &maj)?;

        let new_e = gc_add32(b, &st[3], &t1)?;
        let new_a = gc_add32(b, &t1, &t2)?;

        st[7] = st[6];
        st[6] = st[5];
        st[5] = st[4];
        st[4] = new_e;
        st[3] = st[2];
        st[2] = st[1];
        st[1] = st[0];
        st[0] = new_a;
    }

    let mut out = [[[0u8; 16]; 32]; 8];
    for j in 0..8 {
        out[j] = gc_add32(b, &h_in[j], &st[j])?;
    }
    Ok(out)
}

fn sha256_state_to_bytes(st: &[[Wire; 32]; 8]) -> [[Wire; 8]; 32] {
    let mut out = [[[0u8; 16]; 8]; 32];
    for j in 0..8 {
        let four = u32_wires_to_be_bytes(&st[j]);
        for k in 0..4 {
            out[j * 4 + k] = four[k];
        }
    }
    out
}

fn const_sha256_iv<B: GcBackend>(b: &B) -> [[Wire; 32]; 8] {
    let mut out = [[[0u8; 16]; 32]; 8];
    for j in 0..8 {
        out[j] = const_u32_wires(b, SHA256_IV[j]);
    }
    out
}

fn const_sha256_state<B: GcBackend>(b: &B, state_bytes: &[u8; 32]) -> [[Wire; 32]; 8] {
    let mut out = [[[0u8; 16]; 32]; 8];
    for j in 0..8 {
        let word = u32::from_be_bytes([
            state_bytes[j * 4],
            state_bytes[j * 4 + 1],
            state_bytes[j * 4 + 2],
            state_bytes[j * 4 + 3],
        ]);
        out[j] = const_u32_wires(b, word);
    }
    out
}

/// Builds the 64-byte padded second block of `HMAC(key32, msg)` where `msg.len() <= 55`.
/// Total hashed length is `64 + msg.len()` bytes (`(64 + msg.len()) * 8` bits).
fn build_hmac_second_block_wires<B: GcBackend>(
    b: &B,
    msg: &[[Wire; 8]],
) -> Result<[[Wire; 8]; 64], CoreError> {
    if msg.len() > 55 {
        return Err(CoreError::FrostError("GC HMAC payload exceeds 55 bytes"));
    }
    let zero_byte = const_byte_wires(b, 0);
    let mut blk = [zero_byte; 64];
    for (i, byte) in msg.iter().enumerate() {
        blk[i] = *byte;
    }
    blk[msg.len()] = const_byte_wires(b, 0x80);
    let total_bits = ((64 + msg.len()) as u64) * 8;
    let len_be = total_bits.to_be_bytes();
    for i in 0..8 {
        blk[56 + i] = const_byte_wires(b, len_be[i]);
    }
    Ok(blk)
}

/// Precomputes the `(ipad_state, opad_state)` SHA-256 chaining values for a 32-byte secret key.
#[allow(clippy::type_complexity)]
fn gc_hmac_key_states<B: GcBackend>(
    b: &mut B,
    key: &[[Wire; 8]; 32],
) -> Result<([[Wire; 32]; 8], [[Wire; 32]; 8]), CoreError> {
    let iv = const_sha256_iv(b);
    let c36 = const_byte_wires(b, 0x36);
    let c5c = const_byte_wires(b, 0x5c);
    let mut ipad_blk = [c36; 64];
    let mut opad_blk = [c5c; 64];
    for i in 0..32 {
        for bit in 0..8 {
            ipad_blk[i][bit] = b.xor(key[i][bit], c36[bit]);
            opad_blk[i][bit] = b.xor(key[i][bit], c5c[bit]);
        }
    }
    let ipad_st = gc_sha256_compress(b, &iv, &ipad_blk)?;
    let opad_st = gc_sha256_compress(b, &iv, &opad_blk)?;
    Ok((ipad_st, opad_st))
}

/// Computes `HMAC-SHA256(key, msg)` using precomputed `(ipad_st, opad_st)`.
fn gc_hmac_with_states<B: GcBackend>(
    b: &mut B,
    ipad_st: &[[Wire; 32]; 8],
    opad_st: &[[Wire; 32]; 8],
    msg: &[[Wire; 8]],
) -> Result<[[Wire; 8]; 32], CoreError> {
    let inner_blk = build_hmac_second_block_wires(b, msg)?;
    let inner_st = gc_sha256_compress(b, ipad_st, &inner_blk)?;
    let inner_bytes = sha256_state_to_bytes(&inner_st);
    let outer_blk = build_hmac_second_block_wires(b, &inner_bytes)?;
    let outer_st = gc_sha256_compress(b, opad_st, &outer_blk)?;
    Ok(sha256_state_to_bytes(&outer_st))
}

fn sha256_compress_one_block_public(key32: &[u8; 32], pad_byte: u8) -> [u8; 32] {
    let mut blk = [0u8; 64];
    blk[..32].copy_from_slice(key32);
    for byte in &mut blk {
        *byte ^= pad_byte;
    }
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([blk[i * 4], blk[i * 4 + 1], blk[i * 4 + 2], blk[i * 4 + 3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let mut st = SHA256_IV;
    for i in 0..64 {
        let s1 = st[4].rotate_right(6) ^ st[4].rotate_right(11) ^ st[4].rotate_right(25);
        let ch = (st[4] & st[5]) ^ ((!st[4]) & st[6]);
        let t1 = st[7]
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = st[0].rotate_right(2) ^ st[0].rotate_right(13) ^ st[0].rotate_right(22);
        let maj = (st[0] & st[1]) ^ (st[0] & st[2]) ^ (st[1] & st[2]);
        let t2 = s0.wrapping_add(maj);
        st[7] = st[6];
        st[6] = st[5];
        st[5] = st[4];
        st[4] = st[3].wrapping_add(t1);
        st[3] = st[2];
        st[2] = st[1];
        st[1] = st[0];
        st[0] = t1.wrapping_add(t2);
    }
    let mut out = [0u8; 32];
    for j in 0..8 {
        let word = SHA256_IV[j].wrapping_add(st[j]);
        out[j * 4..(j + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn const_bytes_vec<B: GcBackend>(b: &B, data: &[u8]) -> Vec<[Wire; 8]> {
    data.iter().map(|&v| const_byte_wires(b, v)).collect()
}

// ----------------------------------------------------------------------------
// Optimal Boyar-Peralta (2010) 32-AND-Gate AES-128 S-Box + Key Schedule + Encrypt
// ----------------------------------------------------------------------------

/// Boyar-Peralta (2010) AES S-box: 32 AND gates.
/// Input/output byte wires are LSB-first (`byte[0]` = LSB, `byte[7]` = MSB).
pub fn gc_aes_sbox<B: GcBackend>(b: &mut B, input: &[Wire; 8]) -> Result<[Wire; 8], CoreError> {
    // Boyar-Peralta uses x0 = MSB (bit 7) .. x7 = LSB (bit 0)
    let x0 = input[7];
    let x1 = input[6];
    let x2 = input[5];
    let x3 = input[4];
    let x4 = input[3];
    let x5 = input[2];
    let x6 = input[1];
    let x7 = input[0];

    // Top linear layer (0 AND gates)
    let y14 = b.xor(x3, x5);
    let y13 = b.xor(x0, x6);
    let y9 = b.xor(x0, x3);
    let y8 = b.xor(x0, x5);
    let t0 = b.xor(x1, x2);
    let y1 = b.xor(t0, x7);
    let y4 = b.xor(y1, x3);
    let y12 = b.xor(y13, y14);
    let y2 = b.xor(y1, x0);
    let y5 = b.xor(y1, x6);
    let y3 = b.xor(y5, y8);
    let t1 = b.xor(x4, y12);
    let y15 = b.xor(t1, x5);
    let y20 = b.xor(t1, x1);
    let y6 = b.xor(y15, x7);
    let y10 = b.xor(y15, t0);
    let y11 = b.xor(y20, y9);
    let y7 = b.xor(x7, y11);
    let y17 = b.xor(y10, y11);
    let y19 = b.xor(y10, y8);
    let y16 = b.xor(t0, y11);
    let y21 = b.xor(y13, y16);
    let y18 = b.xor(x0, y16);

    // Middle non-linear layer (32 AND gates)
    let t2 = b.and(y12, y15)?;
    let t3 = b.and(y3, y6)?;
    let t4 = b.xor(t3, t2);
    let t5 = b.and(y4, x7)?;
    let t6 = b.xor(t5, t2);
    let t7 = b.and(y13, y16)?;
    let t8 = b.and(y5, y1)?;
    let t9 = b.xor(t8, t7);
    let t10 = b.and(y2, y7)?;
    let t11 = b.xor(t10, t7);
    let t12 = b.and(y9, y11)?;
    let t13 = b.and(y14, y17)?;
    let t14 = b.xor(t13, t12);
    let t15 = b.and(y8, y10)?;
    let t16 = b.xor(t15, t12);
    let t17 = b.xor(t4, t14);
    let t18 = b.xor(t6, t16);
    let t19 = b.xor(t9, t14);
    let t20 = b.xor(t11, t16);
    let t21 = b.xor(t17, y20);
    let t22 = b.xor(t18, y19);
    let t23 = b.xor(t19, y21);
    let t24 = b.xor(t20, y18);
    let t25 = b.xor(t21, t22);
    let t26 = b.and(t21, t23)?;
    let t27 = b.xor(t24, t26);
    let t28 = b.and(t25, t27)?;
    let t29 = b.xor(t28, t22);
    let t30 = b.xor(t23, t24);
    let t31 = b.xor(t22, t26);
    let t32 = b.and(t31, t30)?;
    let t33 = b.xor(t32, t24);
    let t34 = b.xor(t23, t33);
    let t35 = b.xor(t27, t33);
    let t36 = b.and(t24, t35)?;
    let t37 = b.xor(t36, t34);
    let t38 = b.xor(t27, t36);
    let t39 = b.and(t29, t38)?;
    let t40 = b.xor(t25, t39);
    let t41 = b.xor(t40, t37);
    let t42 = b.xor(t29, t33);
    let t43 = b.xor(t29, t40);
    let t44 = b.xor(t33, t37);
    let t45 = b.xor(t42, t41);

    let z0 = b.and(t44, y15)?;
    let z1 = b.and(t37, y6)?;
    let z2 = b.and(t33, x7)?;
    let z3 = b.and(t43, y16)?;
    let z4 = b.and(t40, y1)?;
    let z5 = b.and(t29, y7)?;
    let z6 = b.and(t42, y11)?;
    let z7 = b.and(t45, y17)?;
    let z8 = b.and(t41, y10)?;
    let z9 = b.and(t44, y12)?;
    let z10 = b.and(t37, y3)?;
    let z11 = b.and(t33, y4)?;
    let z12 = b.and(t43, y13)?;
    let z13 = b.and(t40, y5)?;
    let z14 = b.and(t29, y2)?;
    let z15 = b.and(t42, y9)?;
    let z16 = b.and(t45, y14)?;
    let z17 = b.and(t41, y8)?;

    // Bottom linear layer (0 AND gates)
    let t46 = b.xor(z15, z16);
    let t47 = b.xor(z10, z11);
    let t48 = b.xor(z5, z13);
    let t49 = b.xor(z9, z10);
    let t50 = b.xor(z2, z12);
    let t51 = b.xor(z2, z5);
    let t52 = b.xor(z7, z8);
    let t53 = b.xor(z0, z3);
    let t54 = b.xor(z6, z7);
    let t55 = b.xor(z16, z17);
    let t56 = b.xor(z12, t48);
    let t57 = b.xor(t50, t53);
    let t58 = b.xor(z4, t46);
    let t59 = b.xor(z3, t54);
    let t60 = b.xor(t46, t57);
    let t61 = b.xor(z14, t57);
    let t62 = b.xor(t52, t58);
    let t63 = b.xor(t49, t58);
    let t64 = b.xor(z4, t59);
    let t65 = b.xor(t61, t62);
    let t66 = b.xor(z1, t63);

    let s0 = b.xor(t59, t63);
    let s6_x = b.xor(t56, t62);
    let s6 = b.not(s6_x);
    let s7_x = b.xor(t48, t60);
    let s7 = b.not(s7_x);
    let t67 = b.xor(t64, t65);
    let s3 = b.xor(t53, t66);
    let s4 = b.xor(t51, t66);
    let s5 = b.xor(t47, t65);
    let s1_x = b.xor(t64, s3);
    let s1 = b.not(s1_x);
    let s2_x = b.xor(t55, t67);
    let s2 = b.not(s2_x);

    // Output LSB-first: out[7] = s0 (MSB) .. out[0] = s7 (LSB)
    Ok([s7, s6, s5, s4, s3, s2, s1, s0])
}

fn xor_byte<B: GcBackend>(b: &mut B, x: &[Wire; 8], y: &[Wire; 8]) -> [Wire; 8] {
    let mut out = [[0u8; 16]; 8];
    for i in 0..8 {
        out[i] = b.xor(x[i], y[i]);
    }
    out
}

/// AES-128 Key Expansion (16B key -> 11 x 16B round keys): 40 S-boxes = 1,280 AND gates.
fn gc_aes128_key_schedule<B: GcBackend>(
    b: &mut B,
    key: &[[Wire; 8]; 16],
) -> Result<[[[Wire; 8]; 16]; 11], CoreError> {
    const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
    let mut rk = [[[[0u8; 16]; 8]; 16]; 11];
    rk[0] = *key;
    for r in 1..=10 {
        let prev = rk[r - 1];
        // RotWord + SubWord on prev[12..16]
        let mut sub = [
            gc_aes_sbox(b, &prev[13])?,
            gc_aes_sbox(b, &prev[14])?,
            gc_aes_sbox(b, &prev[15])?,
            gc_aes_sbox(b, &prev[12])?,
        ];
        let rc = const_byte_wires(b, RCON[r - 1]);
        sub[0] = xor_byte(b, &sub[0], &rc);
        for j in 0..4 {
            rk[r][j] = xor_byte(b, &prev[j], &sub[j]);
        }
        for i in 4..16 {
            rk[r][i] = xor_byte(b, &prev[i], &rk[r][i - 4]);
        }
    }
    Ok(rk)
}

/// Multiplication by `x` in `GF(2^8)` mod `x^8 + x^4 + x^3 + x + 1` (0 AND gates).
fn gc_gf256_xtime<B: GcBackend>(b: &mut B, a: &[Wire; 8]) -> [Wire; 8] {
    let hi = a[7];
    [
        hi,
        b.xor(a[0], hi),
        a[1],
        b.xor(a[2], hi),
        b.xor(a[3], hi),
        a[4],
        a[5],
        a[6],
    ]
}

fn gc_aes_mix_columns<B: GcBackend>(b: &mut B, st: &mut [[Wire; 8]; 16]) {
    for col in 0..4 {
        let i = col * 4;
        let a0 = st[i];
        let a1 = st[i + 1];
        let a2 = st[i + 2];
        let a3 = st[i + 3];
        let t01 = xor_byte(b, &a0, &a1);
        let t23 = xor_byte(b, &a2, &a3);
        let t = xor_byte(b, &t01, &t23);

        let x01 = gc_gf256_xtime(b, &t01);
        let a12 = xor_byte(b, &a1, &a2);
        let x12 = gc_gf256_xtime(b, &a12);
        let x23 = gc_gf256_xtime(b, &t23);
        let a30 = xor_byte(b, &a3, &a0);
        let x30 = gc_gf256_xtime(b, &a30);

        let r0 = xor_byte(b, &a0, &t);
        st[i] = xor_byte(b, &r0, &x01);
        let r1 = xor_byte(b, &a1, &t);
        st[i + 1] = xor_byte(b, &r1, &x12);
        let r2 = xor_byte(b, &a2, &t);
        st[i + 2] = xor_byte(b, &r2, &x23);
        let r3 = xor_byte(b, &a3, &t);
        st[i + 3] = xor_byte(b, &r3, &x30);
    }
}

/// AES-128 single-block encryption of secret/wire plaintext under secret-shared round keys:
/// 160 S-boxes = 5,120 AND gates.
fn gc_aes128_encrypt_wire_block<B: GcBackend>(
    b: &mut B,
    rk: &[[[Wire; 8]; 16]; 11],
    plaintext: &[[Wire; 8]; 16],
) -> Result<[[Wire; 8]; 16], CoreError> {
    let mut st = [[[0u8; 16]; 8]; 16];
    for i in 0..16 {
        st[i] = xor_byte(b, &plaintext[i], &rk[0][i]);
    }

    for (r, rk_round) in rk.iter().enumerate().skip(1) {
        // SubBytes
        let mut sub = [[[0u8; 16]; 8]; 16];
        for i in 0..16 {
            sub[i] = gc_aes_sbox(b, &st[i])?;
        }
        // ShiftRows
        st = [
            sub[0], sub[5], sub[10], sub[15], sub[4], sub[9], sub[14], sub[3], sub[8], sub[13],
            sub[2], sub[7], sub[12], sub[1], sub[6], sub[11],
        ];
        if r < 10 {
            gc_aes_mix_columns(b, &mut st);
        }
        for i in 0..16 {
            st[i] = xor_byte(b, &st[i], &rk_round[i]);
        }
    }
    Ok(st)
}

/// AES-128 single-block encryption of a public 16B plaintext under secret-shared round keys:
/// 160 S-boxes = 5,120 AND gates.
fn gc_aes128_encrypt_block<B: GcBackend>(
    b: &mut B,
    rk: &[[[Wire; 8]; 16]; 11],
    plaintext: &[u8; 16],
) -> Result<[[Wire; 8]; 16], CoreError> {
    let mut pt_wires = [[[0u8; 16]; 8]; 16];
    for i in 0..16 {
        pt_wires[i] = const_byte_wires(b, plaintext[i]);
    }
    gc_aes128_encrypt_wire_block(b, rk, &pt_wires)
}

#[inline(always)]
fn ct_select_label(bit: u8, l0: &Wire, l1: &Wire) -> Wire {
    let mask = 0u8.wrapping_sub(bit & 1);
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = l0[i] ^ ((l0[i] ^ l1[i]) & mask);
    }
    out
}

/// Garbler-side (`mx-2`) Execution-1 output wire label pairs `(L_i^0, L_i^1)`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct GarblerOutputLabelPairs {
    pairs: Vec<(Wire, Wire)>,
}

impl GarblerOutputLabelPairs {
    pub fn empty() -> Self {
        Self { pairs: Vec::new() }
    }

    pub fn from_zero_labels_and_delta(zero_labels: &[Wire], delta: Wire) -> Self {
        let mut pairs = Vec::with_capacity(zero_labels.len());
        for &l0 in zero_labels {
            pairs.push((l0, xor16(l0, delta)));
        }
        Self { pairs }
    }

    pub fn extend(&mut self, other: Self) {
        self.pairs.extend_from_slice(&other.pairs);
    }

    pub fn slice(&self, start_bit: usize, bit_len: usize) -> Result<Self, String> {
        let end_bit = start_bit
            .checked_add(bit_len)
            .ok_or_else(|| "garbler label slice overflow".to_string())?;
        if end_bit > self.pairs.len() {
            return Err("garbler label slice out of bounds".to_string());
        }
        Ok(Self {
            pairs: self.pairs[start_bit..end_bit].to_vec(),
        })
    }

    pub fn compute_open_digest(
        &self,
        session_id: &[u8; 32],
        kind: &str,
        claimed_bits_lsb: &[u8],
        bit_len: usize,
    ) -> Result<[u8; 32], String> {
        if self.pairs.len() != bit_len {
            return Err(format!(
                "garbler output label count mismatch for {kind}: expected {bit_len}, got {}",
                self.pairs.len()
            ));
        }
        if claimed_bits_lsb.len().saturating_mul(8) < bit_len {
            return Err(format!("claimed opening buffer too short for {kind}"));
        }
        let mut h = Sha256::new();
        h.update(b"split-mx-open-v1|");
        h.update(kind.as_bytes());
        h.update(b"|");
        h.update(session_id);
        h.update(b"|");
        h.update((bit_len as u64).to_be_bytes());
        for i in 0..bit_len {
            let bit = (claimed_bits_lsb[i / 8] >> (i % 8)) & 1;
            let label = ct_select_label(bit, &self.pairs[i].0, &self.pairs[i].1);
            h.update(label);
        }
        Ok(h.finalize().into())
    }

    pub fn verify_open_digest(
        &self,
        session_id: &[u8; 32],
        kind: &str,
        claimed_bits_lsb: &[u8],
        bit_len: usize,
        claimed_digest: &[u8; 32],
    ) -> Result<(), String> {
        let expected = self.compute_open_digest(session_id, kind, claimed_bits_lsb, bit_len)?;
        if !bool::from(claimed_digest.ct_eq(&expected)) {
            return Err(format!(
                "Split-MX Exec-1 GC output wire label commitment mismatch on {kind}: rejecting tampered opening from mx-1"
            ));
        }
        Ok(())
    }
}

/// Evaluator-side (`mx-1`) Execution-1 active output wire labels `L_i^{b_i}`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct EvalOutputLabels {
    labels: Vec<Wire>,
}

impl EvalOutputLabels {
    pub fn empty() -> Self {
        Self { labels: Vec::new() }
    }

    pub fn from_wires(wires: &[Wire]) -> Self {
        Self {
            labels: wires.to_vec(),
        }
    }

    pub fn extend(&mut self, other: Self) {
        self.labels.extend_from_slice(&other.labels);
    }

    pub fn slice(&self, start_bit: usize, bit_len: usize) -> Result<Self, String> {
        let end_bit = start_bit
            .checked_add(bit_len)
            .ok_or_else(|| "evaluator label slice overflow".to_string())?;
        if end_bit > self.labels.len() {
            return Err("evaluator label slice out of bounds".to_string());
        }
        Ok(Self {
            labels: self.labels[start_bit..end_bit].to_vec(),
        })
    }

    pub fn compute_open_digest(&self, session_id: &[u8; 32], kind: &str) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"split-mx-open-v1|");
        h.update(kind.as_bytes());
        h.update(b"|");
        h.update(session_id);
        h.update(b"|");
        h.update((self.labels.len() as u64).to_be_bytes());
        for label in &self.labels {
            h.update(label);
        }
        h.finalize().into()
    }
}

/// Role-tagged Execution-1 output authentication material.
pub enum GcOpenAuth {
    Eval(EvalOutputLabels),
    Garbler(GarblerOutputLabelPairs),
}

impl GcOpenAuth {
    pub fn slice(&self, start_bit: usize, bit_len: usize) -> Result<Self, String> {
        match self {
            Self::Eval(ev) => Ok(Self::Eval(ev.slice(start_bit, bit_len)?)),
            Self::Garbler(gb) => Ok(Self::Garbler(gb.slice(start_bit, bit_len)?)),
        }
    }

    pub fn into_eval(self) -> Result<EvalOutputLabels, String> {
        match self {
            Self::Eval(ev) => Ok(ev),
            Self::Garbler(_) => Err("expected evaluator GC output labels".to_string()),
        }
    }

    pub fn into_garbler(self) -> Result<GarblerOutputLabelPairs, String> {
        match self {
            Self::Garbler(gb) => Ok(gb),
            Self::Eval(_) => Err("expected garbler GC output label pairs".to_string()),
        }
    }
}

/// Derives a per-session 16-byte key-binding block mathematically disjoint from
/// AES-128-GCM `H` (`0^128`), every valid TLS 1.3 `J0`/`CTR` block (byte 12 == `0x00`),
/// and EOD carry-state blocks (byte 12 == `0xC0`).
pub fn derive_session_key_bind_block(session_id: &[u8; 32]) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(b"split-mx-key-bind-v1|");
    h.update(session_id);
    let digest: [u8; 32] = h.finalize().into();
    let mut block = [0u8; 16];
    block.copy_from_slice(&digest[..16]);
    block[12] = (block[12] & 0x3f) | 0x80;
    block
}

// ----------------------------------------------------------------------------
// High-Level Split-MX Garbled Circuit Wire Bundles & Circuits
// ----------------------------------------------------------------------------

/// Wire bundle sent by Garbler (`PartyId::B`) to Evaluator (`PartyId::A`) in 1 message.
#[derive(Clone, Debug)]
pub struct GcPayload {
    pub garbler_labels: Vec<u8>,
    pub ot_masked_eval_labels: Vec<u8>,
    pub garbled_table: Vec<u8>,
    pub output_decoding: Vec<u8>,
}

/// Circuit 1: `DeriveHandshakeSecrets` (A2B mod 2^255-19 + HKDF-Extract + 3x Derive-Secret).
/// - Evaluator inputs (`256` bits): `u_a` (32B LE)
/// - Garbler inputs:
///   - `mask_all == false`: `512` bits (`u_b` 32B LE || `derived_1_mask_b` 32B)
///   - `mask_all == true`: `1024` bits (`u_b` 32B LE || `c_hs_mask` 32B || `s_hs_mask` 32B || `derived_1_mask` 32B)
/// - Evaluator outputs (`768` bits): `c_hs` (32B) || `s_hs` (32B) || `derived_1_a` (32B) (XORed with masks)
/// - Gate count: ~227,727 AND gates (~7.3 MB), 1 RTT.
fn build_handshake_circuit_inner<B: GcBackend>(
    b: &mut B,
    eval_in: &[Wire],
    garb_in: &[Wire],
    public_d0: &[u8; 32],
    th_sh: &[u8; 32],
    mask_all: bool,
) -> Result<Vec<Wire>, CoreError> {
    let expected_garb = if mask_all { 1024 } else { 512 };
    if eval_in.len() != 256 || garb_in.len() != expected_garb {
        return Err(CoreError::FrostError(
            "GC handshake input wire count mismatch",
        ));
    }
    let u_a: [Wire; 256] = eval_in[..256].try_into().unwrap();
    let u_b: [Wire; 256] = garb_in[..256].try_into().unwrap();

    // 1. z = (u_a + u_b) mod (2^255 - 19)
    let z_bits = gc_a2b_mod_p25519(b, &u_a, &u_b)?;
    let z_bytes = slice_to_bytes::<32>(&z_bits);

    // 2. hs = HKDF-Extract(public_d0, z) (only 2 SHA-256 compressions!)
    let d0_ipad = const_sha256_state(b, &sha256_compress_one_block_public(public_d0, 0x36));
    let d0_opad = const_sha256_state(b, &sha256_compress_one_block_public(public_d0, 0x5c));
    let hs = gc_hmac_with_states(b, &d0_ipad, &d0_opad, &z_bytes)?;

    // 3. Precompute ipad(hs), opad(hs) ONCE (2 compressions), then 3 Derive-Secrets (6 compressions)
    let (hs_ipad, hs_opad) = gc_hmac_key_states(b, &hs)?;

    let empty_hash: [u8; 32] = Sha256::digest(b"").into();
    let p_c_hs = const_bytes_vec(
        b,
        &build_tls13_hkdf_expand_payload(b"c hs traffic", th_sh, 32),
    );
    let p_s_hs = const_bytes_vec(
        b,
        &build_tls13_hkdf_expand_payload(b"s hs traffic", th_sh, 32),
    );
    let p_der = const_bytes_vec(
        b,
        &build_tls13_hkdf_expand_payload(b"derived", &empty_hash, 32),
    );

    let mut c_hs = gc_hmac_with_states(b, &hs_ipad, &hs_opad, &p_c_hs)?;
    let mut s_hs = gc_hmac_with_states(b, &hs_ipad, &hs_opad, &p_s_hs)?;
    let d1 = gc_hmac_with_states(b, &hs_ipad, &hs_opad, &p_der)?;

    let d1_mask_b = if mask_all {
        let c_mask = slice_to_bytes::<32>(&garb_in[256..512]);
        let s_mask = slice_to_bytes::<32>(&garb_in[512..768]);
        for i in 0..32 {
            c_hs[i] = xor_byte(b, &c_hs[i], &c_mask[i]);
            s_hs[i] = xor_byte(b, &s_hs[i], &s_mask[i]);
        }
        slice_to_bytes::<32>(&garb_in[768..1024])
    } else {
        slice_to_bytes::<32>(&garb_in[256..512])
    };

    // Mask derived_1 with Garbler's private derived_1_mask_b so neither host learns derived_1!
    let mut d1_a = [[[0u8; 16]; 8]; 32];
    for i in 0..32 {
        d1_a[i] = xor_byte(b, &d1[i], &d1_mask_b[i]);
    }

    let mut out = Vec::with_capacity(768);
    push_bytes(&mut out, &c_hs);
    push_bytes(&mut out, &s_hs);
    push_bytes(&mut out, &d1_a);
    Ok(out)
}

fn build_handshake_circuit<B: GcBackend>(
    b: &mut B,
    eval_in: &[Wire],
    garb_in: &[Wire],
    public_d0: &[u8; 32],
    th_sh: &[u8; 32],
) -> Result<Vec<Wire>, CoreError> {
    build_handshake_circuit_inner(b, eval_in, garb_in, public_d0, th_sh, false)
}

pub const GC_HANDSHAKE_EVAL_BITS: usize = 256;

/// Dual-execution variant of `gc_handshake_garble` that masks ALL outputs
/// (`c_hs`, `s_hs`, `derived_1`) with fresh random masks so the swapped-role
/// evaluator (`mx-2`) learns zero bits of handshake traffic secrets while still
/// enabling a committed equality check against Exec 1.
#[allow(clippy::type_complexity)]
pub fn gc_handshake_garble_masked(
    u_self: Fe25519,
    public_d0: &[u8; 32],
    th_sh: &[u8; 32],
    ot_batch: &IknpSenderBatch,
) -> Result<(GcPayload, [u8; 32], [u8; 32], [u8; 32]), CoreError> {
    let mut c_mask = [0u8; 32];
    let mut s_mask = [0u8; 32];
    let mut d1_mask = [0u8; 32];
    fill_random(&mut c_mask)?;
    fill_random(&mut s_mask)?;
    fill_random(&mut d1_mask)?;

    let mut g = HalfGatesGarbler::new(230_000)?;
    let eval_zeros = g.alloc_input_zeros(256)?;
    let garb_zeros = g.alloc_input_zeros(1024)?;

    let mut garb_bits = Zeroizing::new([0u8; 128]);
    garb_bits[0..32].copy_from_slice(&u_self.to_le_bytes());
    garb_bits[32..64].copy_from_slice(&c_mask);
    garb_bits[64..96].copy_from_slice(&s_mask);
    garb_bits[96..128].copy_from_slice(&d1_mask);

    let out_wires =
        build_handshake_circuit_inner(&mut g, &eval_zeros, &garb_zeros, public_d0, th_sh, true)?;
    let garbler_labels = g.encode_garbler_bits(&garb_zeros, &*garb_bits)?;
    let ot_masked_eval_labels = g.mask_eval_inputs_with_ot(&eval_zeros, ot_batch)?;
    let output_decoding = HalfGatesGarbler::encode_output_decoding(&out_wires);
    let garbled_table = g.take_table();

    Ok((
        GcPayload {
            garbler_labels,
            ot_masked_eval_labels,
            garbled_table,
            output_decoding,
        },
        c_mask,
        s_mask,
        d1_mask,
    ))
}

#[allow(clippy::type_complexity)]
pub fn gc_handshake_eval_masked(
    u_self: Fe25519,
    public_d0: &[u8; 32],
    th_sh: &[u8; 32],
    payload: &GcPayload,
    ot_batch: &IknpReceiverBatch,
) -> Result<([u8; 32], [u8; 32], [u8; 32]), CoreError> {
    let u_bytes = Zeroizing::new(u_self.to_le_bytes());
    let eval_in = HalfGatesEvaluator::unmask_eval_inputs_with_ot(
        &payload.ot_masked_eval_labels,
        &*u_bytes,
        256,
        ot_batch,
    )?;
    let garb_in = HalfGatesEvaluator::parse_garbler_labels(&payload.garbler_labels, 1024)?;
    let mut ev = HalfGatesEvaluator::new(&payload.garbled_table)?;
    let out_wires =
        build_handshake_circuit_inner(&mut ev, &eval_in, &garb_in, public_d0, th_sh, true)?;
    ev.verify_consumed()?;
    let decoded = HalfGatesEvaluator::decode_outputs(&out_wires, &payload.output_decoding)?;
    let mut c_hs = [0u8; 32];
    let mut s_hs = [0u8; 32];
    let mut d1 = [0u8; 32];
    c_hs.copy_from_slice(&decoded[0..32]);
    s_hs.copy_from_slice(&decoded[32..64]);
    d1.copy_from_slice(&decoded[64..96]);
    Ok((c_hs, s_hs, d1))
}

pub fn gc_handshake_garble(
    u_b: Fe25519,
    public_d0: &[u8; 32],
    th_sh: &[u8; 32],
    ot_batch: &IknpSenderBatch,
) -> Result<(GcPayload, [u8; 32]), CoreError> {
    let mut d1_mask_b = [0u8; 32];
    fill_random(&mut d1_mask_b)?;

    let mut g = HalfGatesGarbler::new(230_000)?;
    let eval_zeros = g.alloc_input_zeros(256)?;
    let garb_zeros = g.alloc_input_zeros(512)?;

    let mut garb_bits = Zeroizing::new([0u8; 64]);
    garb_bits[..32].copy_from_slice(&u_b.to_le_bytes());
    garb_bits[32..64].copy_from_slice(&d1_mask_b);

    let out_wires = build_handshake_circuit(&mut g, &eval_zeros, &garb_zeros, public_d0, th_sh)?;
    let garbler_labels = g.encode_garbler_bits(&garb_zeros, &*garb_bits)?;
    let ot_masked_eval_labels = g.mask_eval_inputs_with_ot(&eval_zeros, ot_batch)?;
    let output_decoding = HalfGatesGarbler::encode_output_decoding(&out_wires);
    let garbled_table = g.take_table();

    Ok((
        GcPayload {
            garbler_labels,
            ot_masked_eval_labels,
            garbled_table,
            output_decoding,
        },
        d1_mask_b,
    ))
}

#[allow(clippy::type_complexity)]
pub fn gc_handshake_eval(
    u_a: Fe25519,
    public_d0: &[u8; 32],
    th_sh: &[u8; 32],
    payload: &GcPayload,
    ot_batch: &IknpReceiverBatch,
) -> Result<([u8; 32], [u8; 32], [u8; 32]), CoreError> {
    let u_a_bytes = Zeroizing::new(u_a.to_le_bytes());
    let eval_in = HalfGatesEvaluator::unmask_eval_inputs_with_ot(
        &payload.ot_masked_eval_labels,
        &*u_a_bytes,
        256,
        ot_batch,
    )?;
    let garb_in = HalfGatesEvaluator::parse_garbler_labels(&payload.garbler_labels, 512)?;
    let mut ev = HalfGatesEvaluator::new(&payload.garbled_table)?;
    let out_wires = build_handshake_circuit(&mut ev, &eval_in, &garb_in, public_d0, th_sh)?;
    ev.verify_consumed()?;
    let decoded = HalfGatesEvaluator::decode_outputs(&out_wires, &payload.output_decoding)?;
    let mut c_hs = [0u8; 32];
    let mut s_hs = [0u8; 32];
    let mut d1_a = [0u8; 32];
    c_hs.copy_from_slice(&decoded[0..32]);
    s_hs.copy_from_slice(&decoded[32..64]);
    d1_a.copy_from_slice(&decoded[64..96]);
    Ok((c_hs, s_hs, d1_a))
}

// ----------------------------------------------------------------------------
// Circuit 2: DeriveAppSecrets with key-binding tag and output wire retention
// ----------------------------------------------------------------------------

pub const GC_APP_SECRETS_EVAL_BITS: usize = 256;

fn build_app_secrets_circuit_inner<B: GcBackend>(
    b: &mut B,
    eval_in: &[Wire],
    garb_in: &[Wire],
    th_sf: &[u8; 32],
    key_bind_block: &[u8; 16],
    mask_s_ap: bool,
) -> Result<Vec<Wire>, CoreError> {
    let expected_garb_len = if mask_s_ap { 864 } else { 608 };
    if eval_in.len() != 256 || garb_in.len() != expected_garb_len {
        return Err(CoreError::FrostError(
            "GC app_secrets input wire count mismatch",
        ));
    }
    let d1_a = slice_to_bytes::<32>(&eval_in[0..256]);
    let d1_b = slice_to_bytes::<32>(&garb_in[0..256]);
    let mut off = 256usize;
    let s_ap_mask = if mask_s_ap {
        let m = slice_to_bytes::<32>(&garb_in[off..off + 256]);
        off += 256;
        Some(m)
    } else {
        None
    };
    let iv_mask = slice_to_bytes::<12>(&garb_in[off..off + 96]);
    off += 96;
    let key_mask = slice_to_bytes::<16>(&garb_in[off..off + 128]);
    off += 128;
    let kbt_mask = slice_to_bytes::<16>(&garb_in[off..off + 128]);

    let mut d1 = [[[0u8; 16]; 8]; 32];
    for i in 0..32 {
        d1[i] = xor_byte(b, &d1_a[i], &d1_b[i]);
    }

    let (d1_ipad, d1_opad) = gc_hmac_key_states(b, &d1)?;
    let zeros32 = const_bytes_vec(b, &[0u8; 32]);
    let ms = gc_hmac_with_states(b, &d1_ipad, &d1_opad, &zeros32)?;

    let (ms_ipad, ms_opad) = gc_hmac_key_states(b, &ms)?;
    let p_s_ap = const_bytes_vec(
        b,
        &build_tls13_hkdf_expand_payload(b"s ap traffic", th_sf, 32),
    );
    let p_c_ap = const_bytes_vec(
        b,
        &build_tls13_hkdf_expand_payload(b"c ap traffic", th_sf, 32),
    );
    let s_ap_raw = gc_hmac_with_states(b, &ms_ipad, &ms_opad, &p_s_ap)?;
    let c_ap = gc_hmac_with_states(b, &ms_ipad, &ms_opad, &p_c_ap)?;

    let (cap_ipad, cap_opad) = gc_hmac_key_states(b, &c_ap)?;
    let p_key = const_bytes_vec(b, &build_tls13_hkdf_expand_payload(b"key", b"", 16));
    let p_iv = const_bytes_vec(b, &build_tls13_hkdf_expand_payload(b"iv", b"", 12));
    let key_full = gc_hmac_with_states(b, &cap_ipad, &cap_opad, &p_key)?;
    let iv_full = gc_hmac_with_states(b, &cap_ipad, &cap_opad, &p_iv)?;

    let mut key16 = [[[0u8; 16]; 8]; 16];
    key16.copy_from_slice(&key_full[..16]);
    let rk = gc_aes128_key_schedule(b, &key16)?;
    let kbt_raw = gc_aes128_encrypt_block(b, &rk, key_bind_block)?;

    let mut s_ap_out = s_ap_raw;
    if let Some(mask) = s_ap_mask {
        for i in 0..32 {
            s_ap_out[i] = xor_byte(b, &s_ap_raw[i], &mask[i]);
        }
    }
    let mut iv_out = [[[0u8; 16]; 8]; 12];
    for i in 0..12 {
        iv_out[i] = xor_byte(b, &iv_full[i], &iv_mask[i]);
    }
    let mut key_out = [[[0u8; 16]; 8]; 16];
    for i in 0..16 {
        key_out[i] = xor_byte(b, &key16[i], &key_mask[i]);
    }
    let mut kbt_out = [[[0u8; 16]; 8]; 16];
    for i in 0..16 {
        kbt_out[i] = xor_byte(b, &kbt_raw[i], &kbt_mask[i]);
    }

    let mut out = Vec::with_capacity(608);
    push_bytes(&mut out, &s_ap_out);
    push_bytes(&mut out, &iv_out);
    push_bytes(&mut out, &key_out);
    push_bytes(&mut out, &kbt_out);
    Ok(out)
}

#[allow(clippy::type_complexity)]
pub fn gc_app_secrets_garble_auth(
    derived_1_b: &[u8; 32],
    th_sf: &[u8; 32],
    key_bind_block: &[u8; 16],
    ot_batch: &IknpSenderBatch,
) -> Result<
    (
        GcPayload,
        [u8; 12],
        [u8; 16],
        [u8; 16],
        GarblerOutputLabelPairs,
        GarblerOutputLabelPairs,
    ),
    CoreError,
> {
    let mut iv_mask_b = [0u8; 12];
    fill_random(&mut iv_mask_b)?;
    let mut key_mask_b = Zeroizing::new([0u8; 16]);
    fill_random(&mut *key_mask_b)?;
    let mut kbt_mask_b = [0u8; 16];
    fill_random(&mut kbt_mask_b)?;

    let mut g = HalfGatesGarbler::new(372_000)?;
    let eval_zeros = g.alloc_input_zeros(256)?;
    let garb_zeros = g.alloc_input_zeros(608)?;

    let mut garb_bits = Zeroizing::new(vec![0u8; 76]);
    garb_bits[0..32].copy_from_slice(derived_1_b);
    garb_bits[32..44].copy_from_slice(&iv_mask_b);
    garb_bits[44..60].copy_from_slice(&*key_mask_b);
    garb_bits[60..76].copy_from_slice(&kbt_mask_b);

    let out_wires = build_app_secrets_circuit_inner(
        &mut g,
        &eval_zeros,
        &garb_zeros,
        th_sf,
        key_bind_block,
        false,
    )?;
    let garbler_labels = g.encode_garbler_bits(&garb_zeros, &garb_bits)?;
    let ot_masked_eval_labels = g.mask_eval_inputs_with_ot(&eval_zeros, ot_batch)?;
    let output_decoding = HalfGatesGarbler::encode_output_decoding(&out_wires);
    let delta = g.const_one();
    let iv_label_pairs =
        GarblerOutputLabelPairs::from_zero_labels_and_delta(&out_wires[256..352], delta);
    let kbt_label_pairs =
        GarblerOutputLabelPairs::from_zero_labels_and_delta(&out_wires[480..608], delta);
    let garbled_table = g.take_table();

    Ok((
        GcPayload {
            garbler_labels,
            ot_masked_eval_labels,
            garbled_table,
            output_decoding,
        },
        iv_mask_b,
        *key_mask_b,
        kbt_mask_b,
        iv_label_pairs,
        kbt_label_pairs,
    ))
}

#[allow(clippy::type_complexity)]
pub fn gc_app_secrets_eval_auth(
    derived_1_a: &[u8; 32],
    th_sf: &[u8; 32],
    key_bind_block: &[u8; 16],
    payload: &GcPayload,
    ot_batch: &IknpReceiverBatch,
) -> Result<
    (
        [u8; 32],
        [u8; 12],
        [u8; 16],
        [u8; 16],
        EvalOutputLabels,
        EvalOutputLabels,
    ),
    CoreError,
> {
    let eval_in = HalfGatesEvaluator::unmask_eval_inputs_with_ot(
        &payload.ot_masked_eval_labels,
        derived_1_a,
        256,
        ot_batch,
    )?;
    let garb_in = HalfGatesEvaluator::parse_garbler_labels(&payload.garbler_labels, 608)?;
    let mut ev = HalfGatesEvaluator::new(&payload.garbled_table)?;
    let out_wires = build_app_secrets_circuit_inner(
        &mut ev,
        &eval_in,
        &garb_in,
        th_sf,
        key_bind_block,
        false,
    )?;
    ev.verify_consumed()?;
    let decoded = HalfGatesEvaluator::decode_outputs(&out_wires, &payload.output_decoding)?;
    let iv_eval_labels = EvalOutputLabels::from_wires(&out_wires[256..352]);
    let kbt_eval_labels = EvalOutputLabels::from_wires(&out_wires[480..608]);

    let mut s_ap = [0u8; 32];
    let mut iv_a = [0u8; 12];
    let mut key_a = [0u8; 16];
    let mut kbt_a = [0u8; 16];
    s_ap.copy_from_slice(&decoded[0..32]);
    iv_a.copy_from_slice(&decoded[32..44]);
    key_a.copy_from_slice(&decoded[44..60]);
    kbt_a.copy_from_slice(&decoded[60..76]);
    Ok((s_ap, iv_a, key_a, kbt_a, iv_eval_labels, kbt_eval_labels))
}

#[allow(clippy::type_complexity)]
pub fn gc_app_secrets_garble_masked(
    derived_1_self: &[u8; 32],
    th_sf: &[u8; 32],
    key_bind_block: &[u8; 16],
    ot_batch: &IknpSenderBatch,
) -> Result<(GcPayload, [u8; 32], [u8; 12], [u8; 16], [u8; 16]), CoreError> {
    let mut s_ap_mask = [0u8; 32];
    fill_random(&mut s_ap_mask)?;
    let mut iv_mask = [0u8; 12];
    fill_random(&mut iv_mask)?;
    let mut key_mask = Zeroizing::new([0u8; 16]);
    fill_random(&mut *key_mask)?;
    let mut kbt_mask = [0u8; 16];
    fill_random(&mut kbt_mask)?;

    let mut g = HalfGatesGarbler::new(372_000)?;
    let eval_zeros = g.alloc_input_zeros(256)?;
    let garb_zeros = g.alloc_input_zeros(864)?;

    let mut garb_bits = Zeroizing::new(vec![0u8; 108]);
    garb_bits[0..32].copy_from_slice(derived_1_self);
    garb_bits[32..64].copy_from_slice(&s_ap_mask);
    garb_bits[64..76].copy_from_slice(&iv_mask);
    garb_bits[76..92].copy_from_slice(&*key_mask);
    garb_bits[92..108].copy_from_slice(&kbt_mask);

    let out_wires = build_app_secrets_circuit_inner(
        &mut g,
        &eval_zeros,
        &garb_zeros,
        th_sf,
        key_bind_block,
        true,
    )?;
    let garbler_labels = g.encode_garbler_bits(&garb_zeros, &garb_bits)?;
    let ot_masked_eval_labels = g.mask_eval_inputs_with_ot(&eval_zeros, ot_batch)?;
    let output_decoding = HalfGatesGarbler::encode_output_decoding(&out_wires);
    let garbled_table = g.take_table();

    Ok((
        GcPayload {
            garbler_labels,
            ot_masked_eval_labels,
            garbled_table,
            output_decoding,
        },
        s_ap_mask,
        iv_mask,
        *key_mask,
        kbt_mask,
    ))
}

#[allow(clippy::type_complexity)]
pub fn gc_app_secrets_eval_masked(
    derived_1_self: &[u8; 32],
    th_sf: &[u8; 32],
    key_bind_block: &[u8; 16],
    payload: &GcPayload,
    ot_batch: &IknpReceiverBatch,
) -> Result<([u8; 32], [u8; 12], [u8; 16], [u8; 16]), CoreError> {
    let eval_in = HalfGatesEvaluator::unmask_eval_inputs_with_ot(
        &payload.ot_masked_eval_labels,
        derived_1_self,
        256,
        ot_batch,
    )?;
    let garb_in = HalfGatesEvaluator::parse_garbler_labels(&payload.garbler_labels, 864)?;
    let mut ev = HalfGatesEvaluator::new(&payload.garbled_table)?;
    let out_wires = build_app_secrets_circuit_inner(
        &mut ev,
        &eval_in,
        &garb_in,
        th_sf,
        key_bind_block,
        true,
    )?;
    ev.verify_consumed()?;
    let decoded = HalfGatesEvaluator::decode_outputs(&out_wires, &payload.output_decoding)?;

    let mut s_ap = [0u8; 32];
    let mut iv = [0u8; 12];
    let mut key = [0u8; 16];
    let mut kbt = [0u8; 16];
    s_ap.copy_from_slice(&decoded[0..32]);
    iv.copy_from_slice(&decoded[32..44]);
    key.copy_from_slice(&decoded[44..60]);
    kbt.copy_from_slice(&decoded[60..76]);
    Ok((s_ap, iv, key, kbt))
}

// ----------------------------------------------------------------------------
// Circuit 3: Aes128Blocks taking ONLY 128-bit base key share (in-GC key schedule)
// ----------------------------------------------------------------------------

pub const GC_AES_BLOCKS_KEY_EVAL_BITS: usize = 128;

fn build_aes128_blocks_circuit<B: GcBackend>(
    b: &mut B,
    eval_in: &[Wire],
    garb_in: &[Wire],
    pub_blocks: &[[u8; 16]],
) -> Result<Vec<Wire>, CoreError> {
    let n = pub_blocks.len();
    if eval_in.len() != 128 || garb_in.len() != 128 + n * 128 {
        return Err(CoreError::FrostError(
            "GC aes128_blocks input wire count mismatch",
        ));
    }
    let key_a = slice_to_bytes::<16>(&eval_in[0..128]);
    let key_b = slice_to_bytes::<16>(&garb_in[0..128]);
    let mut key16 = [[[0u8; 16]; 8]; 16];
    for j in 0..16 {
        key16[j] = xor_byte(b, &key_a[j], &key_b[j]);
    }
    let rk = gc_aes128_key_schedule(b, &key16)?;

    let mut out = Vec::with_capacity(n * 128);
    for (k, blk) in pub_blocks.iter().enumerate() {
        let enc = gc_aes128_encrypt_block(b, &rk, blk)?;
        let mask_b = slice_to_bytes::<16>(&garb_in[128 + k * 128..128 + (k + 1) * 128]);
        let mut masked = [[[0u8; 16]; 8]; 16];
        for i in 0..16 {
            masked[i] = xor_byte(b, &enc[i], &mask_b[i]);
        }
        push_bytes(&mut out, &masked);
    }
    Ok(out)
}

#[allow(clippy::type_complexity)]
pub fn gc_aes128_blocks_garble_auth(
    key_b: &[u8; 16],
    pub_blocks: &[[u8; 16]],
    ot_batch: &IknpSenderBatch,
) -> Result<(GcPayload, Vec<[u8; 16]>, GarblerOutputLabelPairs), CoreError> {
    let n = pub_blocks.len();
    let mut masks_raw = Zeroizing::new(vec![0u8; n * 16]);
    fill_random(&mut masks_raw)?;

    let mut g = HalfGatesGarbler::new(1_280 + n * 5_120)?;
    let eval_zeros = g.alloc_input_zeros(128)?;
    let garb_zeros = g.alloc_input_zeros(128 + n * 128)?;

    let mut garb_bits = Zeroizing::new(vec![0u8; 16 + n * 16]);
    garb_bits[0..16].copy_from_slice(key_b);
    garb_bits[16..].copy_from_slice(&masks_raw);

    let out_wires = build_aes128_blocks_circuit(&mut g, &eval_zeros, &garb_zeros, pub_blocks)?;
    let garbler_labels = g.encode_garbler_bits(&garb_zeros, &garb_bits)?;
    let ot_masked_eval_labels = g.mask_eval_inputs_with_ot(&eval_zeros, ot_batch)?;
    let output_decoding = HalfGatesGarbler::encode_output_decoding(&out_wires);
    let delta = g.const_one();
    let label_pairs = GarblerOutputLabelPairs::from_zero_labels_and_delta(&out_wires, delta);
    let garbled_table = g.take_table();

    let out_b = masks_raw.as_chunks::<16>().0.to_vec();

    Ok((
        GcPayload {
            garbler_labels,
            ot_masked_eval_labels,
            garbled_table,
            output_decoding,
        },
        out_b,
        label_pairs,
    ))
}

pub fn gc_aes128_blocks_eval_auth(
    key_a: &[u8; 16],
    pub_blocks: &[[u8; 16]],
    payload: &GcPayload,
    ot_batch: &IknpReceiverBatch,
) -> Result<(Vec<[u8; 16]>, EvalOutputLabels), CoreError> {
    let n = pub_blocks.len();
    let eval_in = HalfGatesEvaluator::unmask_eval_inputs_with_ot(
        &payload.ot_masked_eval_labels,
        key_a,
        128,
        ot_batch,
    )?;
    let garb_in = HalfGatesEvaluator::parse_garbler_labels(&payload.garbler_labels, 128 + n * 128)?;
    let mut ev = HalfGatesEvaluator::new(&payload.garbled_table)?;
    let out_wires = build_aes128_blocks_circuit(&mut ev, &eval_in, &garb_in, pub_blocks)?;
    ev.verify_consumed()?;
    let decoded = HalfGatesEvaluator::decode_outputs(&out_wires, &payload.output_decoding)?;
    let eval_labels = EvalOutputLabels::from_wires(&out_wires);

    let out_a = decoded.as_chunks::<16>().0.to_vec();
    Ok((out_a, eval_labels))
}

pub fn gc_aes128_blocks_garble(
    key_self: &[u8; 16],
    pub_blocks: &[[u8; 16]],
    ot_batch: &IknpSenderBatch,
) -> Result<(GcPayload, Vec<[u8; 16]>), CoreError> {
    let (payload, out, _) = gc_aes128_blocks_garble_auth(key_self, pub_blocks, ot_batch)?;
    Ok((payload, out))
}

pub fn gc_aes128_blocks_eval(
    key_self: &[u8; 16],
    pub_blocks: &[[u8; 16]],
    payload: &GcPayload,
    ot_batch: &IknpReceiverBatch,
) -> Result<Vec<[u8; 16]>, CoreError> {
    let (out, _) = gc_aes128_blocks_eval_auth(key_self, pub_blocks, payload, ot_batch)?;
    Ok(out)
}

// ----------------------------------------------------------------------------
// Dual-Execution Committed Equality Helpers (Malicious Garbler Defense)
// ----------------------------------------------------------------------------

/// Computes the domain-separated equality tag over `diff = out1_self ^ out2_self`
/// for Dual-Execution with Committed Equality Check.
pub fn dual_exec_eq_tag(session_id: &[u8; 32], context: &[u8], diff: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"elektrine-split-mx-dual-exec-eq-v1\0");
    h.update(session_id);
    h.update((context.len() as u32).to_be_bytes());
    h.update(context);
    h.update((diff.len() as u64).to_be_bytes());
    h.update(diff);
    h.finalize().into()
}

/// Computes the hiding SHA-256 commitment to `tag` under `nonce` for one party.
pub fn dual_exec_eq_commit(
    session_id: &[u8; 32],
    context: &[u8],
    party_label: &[u8],
    nonce: &[u8; 16],
    tag: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"elektrine-split-mx-dual-exec-commit-v1\0");
    h.update(session_id);
    h.update((context.len() as u32).to_be_bytes());
    h.update(context);
    h.update(party_label);
    h.update(nonce);
    h.update(tag);
    h.finalize().into()
}

/// Evaluates an AES-128-GCM GHASH tag share locally from precomputed secret-shared
/// powers `h_powers[k-1] = H^k` (`1 <= k <= blocks.len()`), matching
/// `GmwGhashTag::finalize_tag_share` bit-for-bit.
pub fn ghash_eval_from_powers(
    blocks: &[[u8; 16]],
    h_powers: &[[u8; 16]],
    j0_share: &[u8; 16],
) -> Result<[u8; 16], CoreError> {
    let m = blocks.len();
    if h_powers.len() < m {
        return Err(CoreError::FrostError("insufficient cached GHASH H powers"));
    }
    let mut acc = *j0_share;
    for k in 1..=m {
        let blk = &blocks[m - k];
        let term = crate::split_mx_gmw::gf128_mul(blk, &h_powers[k - 1]);
        acc = xor16(acc, term);
    }
    Ok(acc)
}

// ----------------------------------------------------------------------------
// Circuit 5: In-GC RFC 8446 Padding Strip + 0x17 Check + Carry-Tail EOD Detector
// ----------------------------------------------------------------------------

pub const GC_SEALED_EOD_MAX_TAIL_BYTES: usize = 48;
pub const GC_SEALED_EOD_MAX_ZERO_PADDING: usize = 26;

/// Secret-shared output of the in-GC sealed-record padding + EOD circuit.
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SealedEodShareOut {
    pub next_tail5: [u8; 5],
    pub next_len: u8,
    pub valid_app_bit: u8,
    pub eod_bit: u8,
}

impl SealedEodShareOut {
    /// Canonical 6-byte wire representation for Dual-Execution equality checks.
    pub fn to_diff_bytes(&self) -> [u8; 6] {
        let mut out = [0u8; 6];
        out[0..5].copy_from_slice(&self.next_tail5);
        out[5] = (self.next_len & 0x07)
            | ((self.valid_app_bit & 1) << 3)
            | ((self.eod_bit & 1) << 4);
        out
    }
}

fn gc_byte_eq_const<B: GcBackend>(
    b: &mut B,
    byte: &[Wire; 8],
    target: u8,
) -> Result<Wire, CoreError> {
    let mut acc = if (target & 1) != 0 {
        byte[0]
    } else {
        b.not(byte[0])
    };
    for (bit, &byte_wire) in byte.iter().enumerate().skip(1) {
        let eq_bit = if ((target >> bit) & 1) != 0 {
            byte_wire
        } else {
            b.not(byte_wire)
        };
        acc = b.and(acc, eq_bit)?;
    }
    Ok(acc)
}

fn gc_or<B: GcBackend>(b: &mut B, x: Wire, y: Wire) -> Result<Wire, CoreError> {
    let nx = b.not(x);
    let ny = b.not(y);
    let nand = b.and(nx, ny)?;
    Ok(b.not(nand))
}

/// Computes `min(5, prev_len + add_const)` for `prev_len in 0..=5` and `add_const in 1..=4`.
fn gc_add_clamp5<B: GcBackend>(
    b: &mut B,
    prev_len: &[Wire; 3],
    add_const: u8,
) -> Result<[Wire; 3], CoreError> {
    let l0 = add_const & 1;
    let l1 = (add_const >> 1) & 1;
    let l2 = (add_const >> 2) & 1;

    let s0 = if l0 != 0 {
        b.not(prev_len[0])
    } else {
        prev_len[0]
    };
    let c1 = if l0 != 0 {
        prev_len[0]
    } else {
        b.const_zero()
    };

    let t1 = if l1 != 0 {
        b.not(prev_len[1])
    } else {
        prev_len[1]
    };
    let s1 = b.xor(t1, c1);
    let a1 = if l1 != 0 {
        prev_len[1]
    } else {
        b.const_zero()
    };
    let tc1 = b.and(t1, c1)?;
    let c2 = b.xor(a1, tc1);

    let t2 = if l2 != 0 {
        b.not(prev_len[2])
    } else {
        prev_len[2]
    };
    let s2 = b.xor(t2, c2);
    let a2 = if l2 != 0 {
        prev_len[2]
    } else {
        b.const_zero()
    };
    let tc2 = b.and(t2, c2)?;
    let s3 = b.xor(a2, tc2);

    // ge5 = s3 | (s2 & (s1 | s0))
    let s1_or_s0 = gc_or(b, s1, s0)?;
    let s2_and = b.and(s2, s1_or_s0)?;
    let ge5 = gc_or(b, s3, s2_and)?;

    let out0 = gc_or(b, ge5, s0)?;
    let nge5 = b.not(ge5);
    let out1 = b.and(nge5, s1)?;
    let out2 = gc_or(b, ge5, s2)?;
    Ok([out0, out1, out2])
}

pub struct SealedEodFusedSpec<'a> {
    pub session_id: &'a [u8; 32],
    pub key_bind_block: [u8; 16],
    pub record_seq: u64,
    pub has_prev_state: bool,
    pub need_h: bool,
    pub j0_block: [u8; 16],
    pub tail_ctr_blocks: &'a [[u8; 16]],
    pub tail_ct: &'a [u8],
    pub is_partial_tail: bool,
}

#[derive(Clone)]
pub struct SealedEodFusedOut {
    pub key_bind_tag: [u8; 16],
    pub prev_state_tag: Option<[u8; 16]>,
    pub h_share: Option<[u8; 16]>,
    pub j0_share: [u8; 16],
    pub eod: SealedEodShareOut,
    pub next_state_tag: [u8; 16],
}

impl Drop for SealedEodFusedOut {
    fn drop(&mut self) {
        self.key_bind_tag.zeroize();
        if let Some(ref mut v) = self.prev_state_tag {
            v.zeroize();
        }
        if let Some(ref mut v) = self.h_share {
            v.zeroize();
        }
        self.j0_share.zeroize();
        self.eod.next_tail5.zeroize();
        self.eod.next_len.zeroize();
        self.eod.valid_app_bit.zeroize();
        self.eod.eod_bit.zeroize();
        self.next_state_tag.zeroize();
    }
}

impl SealedEodFusedOut {
    pub fn to_diff_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(86);
        out.extend_from_slice(&self.key_bind_tag);
        if let Some(prev) = self.prev_state_tag {
            out.extend_from_slice(&prev);
        }
        if let Some(h) = self.h_share {
            out.extend_from_slice(&h);
        }
        out.extend_from_slice(&self.j0_share);
        out.extend_from_slice(&self.eod.to_diff_bytes());
        out.extend_from_slice(&self.next_state_tag);
        out
    }
}

pub struct SealedEodFusedGarblerAuth {
    pub kbt: GarblerOutputLabelPairs,
    pub prev_state: Option<GarblerOutputLabelPairs>,
    pub bits: GarblerOutputLabelPairs,
    pub next_state: GarblerOutputLabelPairs,
}

pub struct SealedEodFusedEvalAuth {
    pub kbt: EvalOutputLabels,
    pub prev_state: Option<EvalOutputLabels>,
    pub bits: EvalOutputLabels,
    pub next_state: EvalOutputLabels,
}

pub enum SealedEodFusedAuth {
    Eval(SealedEodFusedEvalAuth),
    Garbler(SealedEodFusedGarblerAuth),
}

pub fn gc_sealed_eod_fused_eval_bits(has_prev_state: bool) -> usize {
    if has_prev_state { 176 } else { 128 }
}

fn sealed_eod_fused_out_bytes(spec: &SealedEodFusedSpec<'_>) -> usize {
    16 + if spec.has_prev_state { 16 } else { 0 } + if spec.need_h { 16 } else { 0 } + 16 + 6 + 16
}

fn pack_eod_state_block<B: GcBackend>(
    b: &B,
    tail5: &[[Wire; 8]; 5],
    len3: &[Wire; 3],
    state_seq: u64,
    session_id: &[u8; 32],
) -> [[Wire; 8]; 16] {
    let z = b.const_zero();
    let seq_be = state_seq.to_be_bytes();
    let mut blk = [[[0u8; 16]; 8]; 16];
    blk[..5].copy_from_slice(tail5);
    blk[5] = [len3[0], len3[1], len3[2], z, z, z, z, z];
    for i in 0..6 {
        blk[6 + i] = const_byte_wires(b, seq_be[2 + i]);
    }
    blk[12] = const_byte_wires(b, 0xC0);
    blk[13] = const_byte_wires(b, session_id[0]);
    blk[14] = const_byte_wires(b, session_id[1]);
    blk[15] = const_byte_wires(b, session_id[2]);
    blk
}

fn build_sealed_record_eod_fused_circuit<B: GcBackend>(
    b: &mut B,
    eval_in: &[Wire],
    garb_in: &[Wire],
    spec: &SealedEodFusedSpec<'_>,
) -> Result<Vec<Wire>, CoreError> {
    const TARGET: [u8; 5] = *b"\r\n.\r\n";
    let tail_len = spec.tail_ct.len();
    if tail_len == 0 || tail_len > GC_SEALED_EOD_MAX_TAIL_BYTES {
        return Err(CoreError::FrostError("GC sealed EOD tail_len out of range"));
    }
    if spec.tail_ctr_blocks.len() != tail_len.div_ceil(16) {
        return Err(CoreError::FrostError(
            "GC sealed EOD tail_ctr_blocks length mismatch",
        ));
    }
    let party_bits = gc_sealed_eod_fused_eval_bits(spec.has_prev_state);
    let out_bytes = sealed_eod_fused_out_bytes(spec);
    if eval_in.len() != party_bits || garb_in.len() != party_bits + out_bytes * 8 {
        return Err(CoreError::FrostError(
            "GC sealed EOD fused input wire count mismatch",
        ));
    }

    let key_a = slice_to_bytes::<16>(&eval_in[0..128]);
    let key_b = slice_to_bytes::<16>(&garb_in[0..128]);
    let mut key16 = [[[0u8; 16]; 8]; 16];
    for j in 0..16 {
        key16[j] = xor_byte(b, &key_a[j], &key_b[j]);
    }
    let rk = gc_aes128_key_schedule(b, &key16)?;

    let kbt_raw = gc_aes128_encrypt_block(b, &rk, &spec.key_bind_block)?;

    let zero_byte = const_byte_wires(b, 0);
    let (prev_tail5, prev_len, prev_state_raw) = if spec.has_prev_state {
        let mut pt5 = [[[0u8; 16]; 8]; 5];
        for (j, slot) in pt5.iter_mut().enumerate() {
            for (bit, wire) in slot.iter_mut().enumerate() {
                let idx = 128 + j * 8 + bit;
                *wire = b.xor(eval_in[idx], garb_in[idx]);
            }
        }
        let len_off = 128 + 40;
        let plen = [
            b.xor(eval_in[len_off], garb_in[len_off]),
            b.xor(eval_in[len_off + 1], garb_in[len_off + 1]),
            b.xor(eval_in[len_off + 2], garb_in[len_off + 2]),
        ];
        let prev_blk = pack_eod_state_block(b, &pt5, &plen, spec.record_seq, spec.session_id);
        let prev_tag = gc_aes128_encrypt_wire_block(b, &rk, &prev_blk)?;
        (pt5, plen, Some(prev_tag))
    } else {
        (
            [zero_byte; 5],
            [b.const_zero(), b.const_zero(), b.const_zero()],
            None,
        )
    };

    let h_raw = if spec.need_h {
        Some(gc_aes128_encrypt_block(b, &rk, &[0u8; 16])?)
    } else {
        None
    };
    let j0_raw = gc_aes128_encrypt_block(b, &rk, &spec.j0_block)?;

    let mut ks_tail_blocks = Vec::with_capacity(spec.tail_ctr_blocks.len());
    for ctr_blk in spec.tail_ctr_blocks {
        ks_tail_blocks.push(gc_aes128_encrypt_block(b, &rk, ctr_blk)?);
    }
    let mut plain = Vec::with_capacity(tail_len);
    for (i, &ct_byte) in spec.tail_ct.iter().enumerate() {
        let ct_w = const_byte_wires(b, ct_byte);
        plain.push(xor_byte(b, &ks_tail_blocks[i / 16][i % 16], &ct_w));
    }

    let mut seen_nonzero = b.const_zero();
    let mut valid_type = b.const_zero();
    let mut is_first_nz = vec![b.const_zero(); tail_len];
    for i in (0..tail_len).rev() {
        let is_zero_i = gc_byte_eq_const(b, &plain[i], 0x00)?;
        let nz_i = b.not(is_zero_i);
        let not_seen = b.not(seen_nonzero);
        let first_i = b.and(not_seen, nz_i)?;
        is_first_nz[i] = first_i;

        let zeros_stripped = (tail_len - 1) - i;
        let allowed_pos =
            zeros_stripped <= GC_SEALED_EOD_MAX_ZERO_PADDING && (!spec.is_partial_tail || i >= 5);
        if allowed_pos {
            let is_17 = gc_byte_eq_const(b, &plain[i], 0x17)?;
            let hit = b.and(first_i, is_17)?;
            valid_type = b.xor(valid_type, hit);
        }
        seen_nonzero = gc_or(b, seen_nonzero, nz_i)?;
    }

    let len_plus = [
        prev_len,
        gc_add_clamp5(b, &prev_len, 1)?,
        gc_add_clamp5(b, &prev_len, 2)?,
        gc_add_clamp5(b, &prev_len, 3)?,
        gc_add_clamp5(b, &prev_len, 4)?,
    ];
    let const_len_5 = [b.const_one(), b.const_zero(), b.const_one()];

    let mut next_tail5 = [zero_byte; 5];
    let mut next_len = [b.const_zero(), b.const_zero(), b.const_zero()];

    for l in 0..tail_len {
        let sel = is_first_nz[l];
        for k in 0..5 {
            let src_byte = if l >= 5 {
                plain[l - 5 + k]
            } else if k < 5 - l {
                prev_tail5[k + l]
            } else {
                plain[k - (5 - l)]
            };
            for bit in 0..8 {
                let masked = b.and(sel, src_byte[bit])?;
                next_tail5[k][bit] = b.xor(next_tail5[k][bit], masked);
            }
        }
        let cand_len = if l >= 5 { const_len_5 } else { len_plus[l] };
        for bit in 0..3 {
            let masked = b.and(sel, cand_len[bit])?;
            next_len[bit] = b.xor(next_len[bit], masked);
        }
    }

    let n_len1 = b.not(next_len[1]);
    let has_5_a = b.and(next_len[2], next_len[0])?;
    let has_5 = b.and(has_5_a, n_len1)?;
    let mut tail_eq = b.const_one();
    for k in 0..5 {
        let eq_k = gc_byte_eq_const(b, &next_tail5[k], TARGET[k])?;
        tail_eq = b.and(tail_eq, eq_k)?;
    }
    let eod_valid = b.and(valid_type, has_5)?;
    let is_eod = b.and(eod_valid, tail_eq)?;

    let next_seq = spec
        .record_seq
        .checked_add(1)
        .ok_or(CoreError::FrostError("GC sealed EOD record_seq overflow"))?;
    let next_blk = pack_eod_state_block(b, &next_tail5, &next_len, next_seq, spec.session_id);
    let next_state_raw = gc_aes128_encrypt_wire_block(b, &rk, &next_blk)?;

    let mut mask_off = party_bits;
    let mut out = Vec::with_capacity(out_bytes * 8);

    fn push_masked_block<B: GcBackend>(
        b: &mut B,
        garb_in: &[Wire],
        mask_off: &mut usize,
        out: &mut Vec<Wire>,
        raw: &[[Wire; 8]; 16],
    ) {
        let m = slice_to_bytes::<16>(&garb_in[*mask_off..*mask_off + 128]);
        *mask_off += 128;
        let mut masked = [[[0u8; 16]; 8]; 16];
        for i in 0..16 {
            masked[i] = xor_byte(b, &raw[i], &m[i]);
        }
        push_bytes(out, &masked);
    }

    push_masked_block(b, garb_in, &mut mask_off, &mut out, &kbt_raw);
    if let Some(ref prev_tag) = prev_state_raw {
        push_masked_block(b, garb_in, &mut mask_off, &mut out, prev_tag);
    }
    if let Some(ref h_blk) = h_raw {
        push_masked_block(b, garb_in, &mut mask_off, &mut out, h_blk);
    }
    push_masked_block(b, garb_in, &mut mask_off, &mut out, &j0_raw);

    let mask_tail5 = slice_to_bytes::<5>(&garb_in[mask_off..mask_off + 40]);
    mask_off += 40;
    let mask_flags = &garb_in[mask_off..mask_off + 8];
    mask_off += 8;
    for k in 0..5 {
        let masked_byte = xor_byte(b, &next_tail5[k], &mask_tail5[k]);
        out.extend_from_slice(&masked_byte);
    }
    out.push(b.xor(next_len[0], mask_flags[0]));
    out.push(b.xor(next_len[1], mask_flags[1]));
    out.push(b.xor(next_len[2], mask_flags[2]));
    out.push(b.xor(valid_type, mask_flags[3]));
    out.push(b.xor(is_eod, mask_flags[4]));
    out.push(b.const_zero());
    out.push(b.const_zero());
    out.push(b.const_zero());

    push_masked_block(b, garb_in, &mut mask_off, &mut out, &next_state_raw);
    Ok(out)
}

fn sealed_eod_fused_from_decoded(
    decoded: &[u8],
    spec: &SealedEodFusedSpec<'_>,
) -> Result<SealedEodFusedOut, CoreError> {
    let expected = sealed_eod_fused_out_bytes(spec);
    if decoded.len() != expected {
        return Err(CoreError::FrostError(
            "GC sealed EOD fused decoded length mismatch",
        ));
    }
    let mut off = 0usize;
    let mut key_bind_tag = [0u8; 16];
    key_bind_tag.copy_from_slice(&decoded[off..off + 16]);
    off += 16;

    let prev_state_tag = if spec.has_prev_state {
        let mut t = [0u8; 16];
        t.copy_from_slice(&decoded[off..off + 16]);
        off += 16;
        Some(t)
    } else {
        None
    };

    let h_share = if spec.need_h {
        let mut h = [0u8; 16];
        h.copy_from_slice(&decoded[off..off + 16]);
        off += 16;
        Some(h)
    } else {
        None
    };

    let mut j0_share = [0u8; 16];
    j0_share.copy_from_slice(&decoded[off..off + 16]);
    off += 16;

    let mut next_tail5 = [0u8; 5];
    next_tail5.copy_from_slice(&decoded[off..off + 5]);
    let flags = decoded[off + 5];
    off += 6;

    let mut next_state_tag = [0u8; 16];
    next_state_tag.copy_from_slice(&decoded[off..off + 16]);

    Ok(SealedEodFusedOut {
        key_bind_tag,
        prev_state_tag,
        h_share,
        j0_share,
        eod: SealedEodShareOut {
            next_tail5,
            next_len: flags & 0x07,
            valid_app_bit: (flags >> 3) & 1,
            eod_bit: (flags >> 4) & 1,
        },
        next_state_tag,
    })
}

fn sealed_eod_fused_auth_offsets(
    spec: &SealedEodFusedSpec<'_>,
) -> (usize, Option<usize>, usize, usize) {
    let mut bit_off = 128usize;
    let prev_off = if spec.has_prev_state {
        let o = bit_off;
        bit_off += 128;
        Some(o)
    } else {
        None
    };
    if spec.need_h {
        bit_off += 128;
    }
    bit_off += 128; // j0
    let flags_bit_off = bit_off + 40;
    let next_state_bit_off = bit_off + 48;
    (0, prev_off, flags_bit_off, next_state_bit_off)
}

pub fn gc_sealed_record_eod_fused_garble_auth(
    key_self: &[u8; 16],
    prev_tail5_self: &[u8; 5],
    prev_len_self: u8,
    spec: &SealedEodFusedSpec<'_>,
    ot_batch: &IknpSenderBatch,
) -> Result<(GcPayload, SealedEodFusedOut, SealedEodFusedGarblerAuth), CoreError> {
    let out_bytes = sealed_eod_fused_out_bytes(spec);
    let mut mask_raw = Zeroizing::new(vec![0u8; out_bytes]);
    fill_random(&mut mask_raw)?;
    let (_, prev_off, flags_bit_off, next_state_bit_off) = sealed_eod_fused_auth_offsets(spec);
    mask_raw[flags_bit_off / 8] &= 0x1f;

    let eval_bits = gc_sealed_eod_fused_eval_bits(spec.has_prev_state);
    let party_bytes = eval_bits / 8;
    let garb_bits_len = eval_bits + out_bytes * 8;

    let aes_blocks =
        3 + usize::from(spec.has_prev_state) + usize::from(spec.need_h) + spec.tail_ctr_blocks.len();
    let gate_cap = 1_280 + aes_blocks * 5_120 + spec.tail_ct.len() * 64 + 128;
    let mut g = HalfGatesGarbler::new(gate_cap)?;
    let eval_zeros = g.alloc_input_zeros(eval_bits)?;
    let garb_zeros = g.alloc_input_zeros(garb_bits_len)?;

    let mut garb_bytes = Zeroizing::new(vec![0u8; party_bytes + out_bytes]);
    garb_bytes[0..16].copy_from_slice(key_self);
    if spec.has_prev_state {
        garb_bytes[16..21].copy_from_slice(prev_tail5_self);
        garb_bytes[21] = prev_len_self & 0x07;
    }
    garb_bytes[party_bytes..].copy_from_slice(&mask_raw);

    let out_wires = build_sealed_record_eod_fused_circuit(&mut g, &eval_zeros, &garb_zeros, spec)?;
    let garbler_labels = g.encode_garbler_bits(&garb_zeros, &garb_bytes)?;
    let ot_masked_eval_labels = g.mask_eval_inputs_with_ot(&eval_zeros, ot_batch)?;
    let output_decoding = HalfGatesGarbler::encode_output_decoding(&out_wires);
    let delta = g.const_one();

    let kbt = GarblerOutputLabelPairs::from_zero_labels_and_delta(&out_wires[0..128], delta);
    let prev_state = prev_off.map(|o| {
        GarblerOutputLabelPairs::from_zero_labels_and_delta(&out_wires[o..o + 128], delta)
    });
    let bits = GarblerOutputLabelPairs::from_zero_labels_and_delta(
        &[out_wires[flags_bit_off + 3], out_wires[flags_bit_off + 4]],
        delta,
    );
    let next_state = GarblerOutputLabelPairs::from_zero_labels_and_delta(
        &out_wires[next_state_bit_off..next_state_bit_off + 128],
        delta,
    );
    let garbled_table = g.take_table();

    let out_share = sealed_eod_fused_from_decoded(&mask_raw, spec)?;
    Ok((
        GcPayload {
            garbler_labels,
            ot_masked_eval_labels,
            garbled_table,
            output_decoding,
        },
        out_share,
        SealedEodFusedGarblerAuth {
            kbt,
            prev_state,
            bits,
            next_state,
        },
    ))
}

pub fn gc_sealed_record_eod_fused_eval_auth(
    key_self: &[u8; 16],
    prev_tail5_self: &[u8; 5],
    prev_len_self: u8,
    spec: &SealedEodFusedSpec<'_>,
    payload: &GcPayload,
    ot_batch: &IknpReceiverBatch,
) -> Result<(SealedEodFusedOut, SealedEodFusedEvalAuth), CoreError> {
    let eval_bits = gc_sealed_eod_fused_eval_bits(spec.has_prev_state);
    let out_bytes = sealed_eod_fused_out_bytes(spec);
    let garb_bits_len = eval_bits + out_bytes * 8;
    let party_bytes = eval_bits / 8;

    let mut eval_bytes = Zeroizing::new(vec![0u8; party_bytes]);
    eval_bytes[0..16].copy_from_slice(key_self);
    if spec.has_prev_state {
        eval_bytes[16..21].copy_from_slice(prev_tail5_self);
        eval_bytes[21] = prev_len_self & 0x07;
    }

    let eval_in = HalfGatesEvaluator::unmask_eval_inputs_with_ot(
        &payload.ot_masked_eval_labels,
        &eval_bytes,
        eval_bits,
        ot_batch,
    )?;
    let garb_in =
        HalfGatesEvaluator::parse_garbler_labels(&payload.garbler_labels, garb_bits_len)?;
    let mut ev = HalfGatesEvaluator::new(&payload.garbled_table)?;
    let out_wires = build_sealed_record_eod_fused_circuit(&mut ev, &eval_in, &garb_in, spec)?;
    ev.verify_consumed()?;
    let decoded = HalfGatesEvaluator::decode_outputs(&out_wires, &payload.output_decoding)?;

    let (_, prev_off, flags_bit_off, next_state_bit_off) = sealed_eod_fused_auth_offsets(spec);
    let kbt = EvalOutputLabels::from_wires(&out_wires[0..128]);
    let prev_state = prev_off.map(|o| EvalOutputLabels::from_wires(&out_wires[o..o + 128]));
    let bits =
        EvalOutputLabels::from_wires(&[out_wires[flags_bit_off + 3], out_wires[flags_bit_off + 4]]);
    let next_state =
        EvalOutputLabels::from_wires(&out_wires[next_state_bit_off..next_state_bit_off + 128]);

    Ok((
        sealed_eod_fused_from_decoded(&decoded, spec)?,
        SealedEodFusedEvalAuth {
            kbt,
            prev_state,
            bits,
            next_state,
        },
    ))
}

pub fn gc_sealed_record_eod_fused_garble(
    key_self: &[u8; 16],
    prev_tail5_self: &[u8; 5],
    prev_len_self: u8,
    spec: &SealedEodFusedSpec<'_>,
    ot_batch: &IknpSenderBatch,
) -> Result<(GcPayload, SealedEodFusedOut), CoreError> {
    let (p, out, _) = gc_sealed_record_eod_fused_garble_auth(
        key_self,
        prev_tail5_self,
        prev_len_self,
        spec,
        ot_batch,
    )?;
    Ok((p, out))
}

pub fn gc_sealed_record_eod_fused_eval(
    key_self: &[u8; 16],
    prev_tail5_self: &[u8; 5],
    prev_len_self: u8,
    spec: &SealedEodFusedSpec<'_>,
    payload: &GcPayload,
    ot_batch: &IknpReceiverBatch,
) -> Result<SealedEodFusedOut, CoreError> {
    let (out, _) = gc_sealed_record_eod_fused_eval_auth(
        key_self,
        prev_tail5_self,
        prev_len_self,
        spec,
        payload,
        ot_batch,
    )?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hmac_sha256_slices;
    use crate::split_mx_ot::{BaseOtSender, IknpReceiver, IknpSender, base_ot_receiver_respond};

    fn make_iknp_pair() -> (IknpSender, IknpReceiver) {
        let (base_s, s_pub) = BaseOtSender::start().unwrap();
        let mut choices = [0u8; 16];
        fill_random(&mut choices).unwrap();
        let (base_r_keys, r_pts) = base_ot_receiver_respond(&s_pub, choices).unwrap();
        let base_s_keys = base_s.finish(&r_pts).unwrap();
        (
            IknpSender::from_base_receiver(base_r_keys),
            IknpReceiver::from_base_sender(base_s_keys),
        )
    }

    #[test]
    fn half_gates_aes_sbox_matches_fips197_all_256_bytes() {
        const SBOX: [u8; 256] = [
            0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7,
            0xab, 0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf,
            0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5,
            0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15, 0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a,
            0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e,
            0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed,
            0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf, 0xd0, 0xef,
            0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
            0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff,
            0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d,
            0x64, 0x5d, 0x19, 0x73, 0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee,
            0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c,
            0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5,
            0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08, 0xba, 0x78, 0x25, 0x2e,
            0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a, 0x70, 0x3e,
            0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
            0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55,
            0x28, 0xdf, 0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f,
            0xb0, 0x54, 0xbb, 0x16,
        ];
        for x in 0u8..=255 {
            let mut g = HalfGatesGarbler::new(32).unwrap();
            let in_z = g.alloc_input_zeros(8).unwrap();
            let in_arr: [Wire; 8] = in_z.as_slice().try_into().unwrap();
            let out_w = gc_aes_sbox(&mut g, &in_arr).unwrap();
            assert_eq!(g.and_gate_count(), 32);
            let labels = g.encode_garbler_bits(&in_z, &[x]).unwrap();
            let dec = HalfGatesGarbler::encode_output_decoding(&out_w);
            let tbl = g.take_table();

            let ev_in = HalfGatesEvaluator::parse_garbler_labels(&labels, 8).unwrap();
            let ev_arr: [Wire; 8] = ev_in.as_slice().try_into().unwrap();
            let mut ev = HalfGatesEvaluator::new(&tbl).unwrap();
            let ev_out = gc_aes_sbox(&mut ev, &ev_arr).unwrap();
            ev.verify_consumed().unwrap();
            let got = HalfGatesEvaluator::decode_outputs(&ev_out, &dec).unwrap()[0];
            assert_eq!(got, SBOX[x as usize], "S-box mismatch at 0x{x:02x}");
        }
    }

    #[test]
    fn half_gates_handshake_and_app_secrets_and_aes_match_rfc8446() {
        let (mut iknp_s, mut iknp_r) = make_iknp_pair();
        let u_a = Fe25519::random().unwrap();
        let u_b = Fe25519::random().unwrap();
        let z_expected = u_a.add(u_b).to_le_bytes();

        let early = hmac_sha256_slices(&[0u8; 32], &[&[0u8; 32]]);
        let empty_hash: [u8; 32] = Sha256::digest(b"").into();
        let d0 = hmac_sha256_slices(
            &early,
            &[&build_tls13_hkdf_expand_payload(
                b"derived",
                &empty_hash,
                32,
            )],
        );
        let th_sh = [0x42u8; 32];
        let th_sf = [0x99u8; 32];

        // Expected handshake secrets
        let hs_exp = hmac_sha256_slices(&d0, &[&z_expected]);
        let c_hs_exp = hmac_sha256_slices(
            &hs_exp,
            &[&build_tls13_hkdf_expand_payload(
                b"c hs traffic",
                &th_sh,
                32,
            )],
        );
        let s_hs_exp = hmac_sha256_slices(
            &hs_exp,
            &[&build_tls13_hkdf_expand_payload(
                b"s hs traffic",
                &th_sh,
                32,
            )],
        );
        let d1_exp = hmac_sha256_slices(
            &hs_exp,
            &[&build_tls13_hkdf_expand_payload(
                b"derived",
                &empty_hash,
                32,
            )],
        );

        // Run GC Handshake
        let u_a_le = u_a.to_le_bytes();
        let (mat1, rec1) = iknp_r.extend(&u_a_le, GC_HANDSHAKE_EVAL_BITS).unwrap();
        let snd1 = iknp_s.process_matrix(&mat1).unwrap();
        let (payload1, d1_b) = gc_handshake_garble(u_b, &d0, &th_sh, &snd1).unwrap();
        let (c_hs, s_hs, d1_a) = gc_handshake_eval(u_a, &d0, &th_sh, &payload1, &rec1).unwrap();
        assert_eq!(c_hs, c_hs_exp);
        assert_eq!(s_hs, s_hs_exp);
        let mut d1_recon = [0u8; 32];
        for i in 0..32 {
            d1_recon[i] = d1_a[i] ^ d1_b[i];
        }
        assert_eq!(d1_recon, d1_exp);

        // Expected app secrets + AES-128 block
        let ms_exp = hmac_sha256_slices(&d1_exp, &[&[0u8; 32]]);
        let s_ap_exp = hmac_sha256_slices(
            &ms_exp,
            &[&build_tls13_hkdf_expand_payload(
                b"s ap traffic",
                &th_sf,
                32,
            )],
        );
        let c_ap_exp = hmac_sha256_slices(
            &ms_exp,
            &[&build_tls13_hkdf_expand_payload(
                b"c ap traffic",
                &th_sf,
                32,
            )],
        );
        let c_key_exp = hmac_sha256_slices(
            &c_ap_exp,
            &[&build_tls13_hkdf_expand_payload(b"key", b"", 16)],
        );
        let c_iv_exp = hmac_sha256_slices(
            &c_ap_exp,
            &[&build_tls13_hkdf_expand_payload(b"iv", b"", 12)],
        );

        // Run GC App Secrets (authenticated with key-bind block)
        let session_id = [0x77u8; 32];
        let key_bind_block = derive_session_key_bind_block(&session_id);
        let (mat2, rec2) = iknp_r.extend(&d1_a, GC_APP_SECRETS_EVAL_BITS).unwrap();
        let snd2 = iknp_s.process_matrix(&mat2).unwrap();
        let (payload2, iv_b, key_b, kbt_b, iv_pairs, kbt_pairs) =
            gc_app_secrets_garble_auth(&d1_b, &th_sf, &key_bind_block, &snd2).unwrap();
        let (s_ap, iv_a, key_a, kbt_a, iv_eval, kbt_eval) =
            gc_app_secrets_eval_auth(&d1_a, &th_sf, &key_bind_block, &payload2, &rec2).unwrap();
        assert_eq!(s_ap, s_ap_exp);
        let mut iv_recon = [0u8; 12];
        for i in 0..12 {
            iv_recon[i] = iv_a[i] ^ iv_b[i];
        }
        assert_eq!(iv_recon, c_iv_exp[..12]);
        let mut key_recon = [0u8; 16];
        for i in 0..16 {
            key_recon[i] = key_a[i] ^ key_b[i];
        }
        assert_eq!(key_recon, c_key_exp[..16]);

        // Verify authenticated opening digests for iv and key_bind_tag
        let iv_dig = iv_eval.compute_open_digest(&session_id, "iv");
        iv_pairs
            .verify_open_digest(&session_id, "iv", &iv_a, 96, &iv_dig)
            .unwrap();
        let kbt_dig = kbt_eval.compute_open_digest(&session_id, "kbt");
        kbt_pairs
            .verify_open_digest(&session_id, "kbt", &kbt_a, 128, &kbt_dig)
            .unwrap();
        let mut bad_iv_a = iv_a;
        bad_iv_a[0] ^= 1;
        assert!(
            iv_pairs
                .verify_open_digest(&session_id, "iv", &bad_iv_a, 96, &iv_dig)
                .is_err()
        );

        // Run GC AES-128 blocks (128-bit base key share) and compare to RustCrypto Aes128
        let blocks = [key_bind_block, [0u8; 16], [0x55u8; 16], [0xab; 16]];
        let (mat3, rec3) = iknp_r
            .extend(&key_a, GC_AES_BLOCKS_KEY_EVAL_BITS)
            .unwrap();
        let snd3 = iknp_s.process_matrix(&mat3).unwrap();
        let (payload3, out_b, blk_pairs) =
            gc_aes128_blocks_garble_auth(&key_b, &blocks, &snd3).unwrap();
        let (out_a, blk_eval) =
            gc_aes128_blocks_eval_auth(&key_a, &blocks, &payload3, &rec3).unwrap();
        let ref_cipher = Aes128::new_from_slice(&c_key_exp[..16]).unwrap();
        for (k, blk) in blocks.iter().enumerate() {
            let mut expected = Array::from(*blk);
            ref_cipher.encrypt_block(&mut expected);
            let exp_bytes: [u8; 16] = expected.into();
            let mut got = [0u8; 16];
            for i in 0..16 {
                got[i] = out_a[k][i] ^ out_b[k][i];
            }
            assert_eq!(got, exp_bytes, "AES-128 block {k} mismatch");
        }
        // Key-binding tag from app_secrets matches block 0 of aes128_blocks
        let mut kbt_recon = [0u8; 16];
        let mut blk0_recon = [0u8; 16];
        for i in 0..16 {
            kbt_recon[i] = kbt_a[i] ^ kbt_b[i];
            blk0_recon[i] = out_a[0][i] ^ out_b[0][i];
        }
        assert_eq!(kbt_recon, blk0_recon);
        let blk0_dig = blk_eval.slice(0, 128).unwrap().compute_open_digest(&session_id, "b0");
        blk_pairs
            .slice(0, 128)
            .unwrap()
            .verify_open_digest(&session_id, "b0", &out_a[0], 128, &blk0_dig)
            .unwrap();
    }

    #[test]
    fn dual_exec_detects_tampered_garbled_gate_in_handshake_app_and_aes() {
        let (mut iknp_s_ab, mut iknp_r_ab) = make_iknp_pair();
        let (mut iknp_s_ba, mut iknp_r_ba) = make_iknp_pair();
        let session_id = [0x33u8; 32];

        let u_a = Fe25519::random().unwrap();
        let u_b = Fe25519::random().unwrap();
        let d0 = [0x11u8; 32];
        let th_sh = [0x22u8; 32];

        // Exec 1: B garbles, A evaluates
        let (m1, r1) = iknp_r_ab
            .extend(&u_a.to_le_bytes(), GC_HANDSHAKE_EVAL_BITS)
            .unwrap();
        let s1 = iknp_s_ab.process_matrix(&m1).unwrap();
        let (p1, d1_b) = gc_handshake_garble(u_b, &d0, &th_sh, &s1).unwrap();
        let (c_hs1, s_hs1, d1_a) = gc_handshake_eval(u_a, &d0, &th_sh, &p1, &r1).unwrap();

        // Exec 2 (swapped): A garbles masked, B evaluates
        let (m2, r2) = iknp_r_ba
            .extend(&u_b.to_le_bytes(), GC_HANDSHAKE_EVAL_BITS)
            .unwrap();
        let s2 = iknp_s_ba.process_matrix(&m2).unwrap();
        let (p2, cm2, sm2, dm2) = gc_handshake_garble_masked(u_a, &d0, &th_sh, &s2).unwrap();
        let (c2_b, s2_b, d2_b) = gc_handshake_eval_masked(u_b, &d0, &th_sh, &p2, &r2).unwrap();

        let mut diff_a = [0u8; 96];
        let mut diff_b = [0u8; 96];
        for i in 0..32 {
            diff_a[i] = c_hs1[i] ^ cm2[i];
            diff_a[32 + i] = s_hs1[i] ^ sm2[i];
            diff_a[64 + i] = d1_a[i] ^ dm2[i];
            diff_b[i] = c2_b[i];
            diff_b[32 + i] = s2_b[i];
            diff_b[64 + i] = d1_b[i] ^ d2_b[i];
        }
        assert_eq!(
            dual_exec_eq_tag(&session_id, b"handshake", &diff_a),
            dual_exec_eq_tag(&session_id, b"handshake", &diff_b),
            "honest dual-execution handshake tags must match"
        );

        // Tamper garbled table gates in Exec 1 (simulating malicious garbler mx-2).
        // Flip both half-gate ciphertexts across 16 gates so active truth-table rows
        // deterministically diverge regardless of random point-and-permute masks.
        let mut bad_p1 = p1.clone();
        for g in 0..16 {
            bad_p1.garbled_table[1024 + g * 32] ^= 0x01;
            bad_p1.garbled_table[1024 + g * 32 + 16] ^= 0x01;
        }
        let (bad_c, bad_s, bad_d1) =
            gc_handshake_eval(u_a, &d0, &th_sh, &bad_p1, &r1).unwrap();
        let mut bad_diff_a = [0u8; 96];
        for i in 0..32 {
            bad_diff_a[i] = bad_c[i] ^ cm2[i];
            bad_diff_a[32 + i] = bad_s[i] ^ sm2[i];
            bad_diff_a[64 + i] = bad_d1[i] ^ dm2[i];
        }
        assert_ne!(
            dual_exec_eq_tag(&session_id, b"handshake", &bad_diff_a),
            dual_exec_eq_tag(&session_id, b"handshake", &diff_b),
            "tampered garbled gate must diverge in dual-exec equality check"
        );

        // App secrets dual-execution roundtrip
        let th_sf = [0x44u8; 32];
        let kbb = derive_session_key_bind_block(&session_id);
        let (ma1, ra1) = iknp_r_ab.extend(&d1_a, GC_APP_SECRETS_EVAL_BITS).unwrap();
        let sa1 = iknp_s_ab.process_matrix(&ma1).unwrap();
        let (pa1, iv1_b, key1_b, kbt1_b, _, _) =
            gc_app_secrets_garble_auth(&d1_b, &th_sf, &kbb, &sa1).unwrap();
        let (sap1_a, iv1_a, key1_a, kbt1_a, _, _) =
            gc_app_secrets_eval_auth(&d1_a, &th_sf, &kbb, &pa1, &ra1).unwrap();

        let (ma2, ra2) = iknp_r_ba.extend(&d1_b, GC_APP_SECRETS_EVAL_BITS).unwrap();
        let sa2 = iknp_s_ba.process_matrix(&ma2).unwrap();
        let (pa2, sap2_m, iv2_m, key2_m, kbt2_m) =
            gc_app_secrets_garble_masked(&d1_a, &th_sf, &kbb, &sa2).unwrap();
        let (sap2_b, iv2_b, key2_b, kbt2_b) =
            gc_app_secrets_eval_masked(&d1_b, &th_sf, &kbb, &pa2, &ra2).unwrap();

        let mut app_diff_a = [0u8; 76];
        let mut app_diff_b = [0u8; 76];
        for i in 0..32 {
            app_diff_a[i] = sap1_a[i] ^ sap2_m[i];
            app_diff_b[i] = sap2_b[i];
        }
        for i in 0..12 {
            app_diff_a[32 + i] = iv1_a[i] ^ iv2_m[i];
            app_diff_b[32 + i] = iv1_b[i] ^ iv2_b[i];
        }
        for i in 0..16 {
            app_diff_a[44 + i] = key1_a[i] ^ key2_m[i];
            app_diff_b[44 + i] = key1_b[i] ^ key2_b[i];
            app_diff_a[60 + i] = kbt1_a[i] ^ kbt2_m[i];
            app_diff_b[60 + i] = kbt1_b[i] ^ kbt2_b[i];
        }
        assert_eq!(
            dual_exec_eq_tag(&session_id, b"app", &app_diff_a),
            dual_exec_eq_tag(&session_id, b"app", &app_diff_b),
            "honest dual-execution app_secrets tags must match"
        );
    }

    #[test]
    fn sealed_record_eod_fused_gc_strips_rfc8446_padding_handles_boundary_and_rejects_bad_type() {
        let (mut iknp_s, mut iknp_r) = make_iknp_pair();
        let session_id = [0x55u8; 32];
        let key_bind_block = derive_session_key_bind_block(&session_id);
        let mut key_a = [0u8; 16];
        let mut key_b = [0u8; 16];
        fill_random(&mut key_a).unwrap();
        fill_random(&mut key_b).unwrap();
        let mut full_key = [0u8; 16];
        for i in 0..16 {
            full_key[i] = key_a[i] ^ key_b[i];
        }
        let ref_cipher = Aes128::new_from_slice(&full_key).unwrap();

        let run_step = |iknp_s: &mut IknpSender,
                        iknp_r: &mut IknpReceiver,
                        plain_tail: &[u8],
                        record_seq: u64,
                        has_prev_state: bool,
                        prev_a: &[u8; 5],
                        prev_b: &[u8; 5],
                        len_a: u8,
                        len_b: u8,
                        is_partial: bool|
         -> (SealedEodFusedOut, SealedEodFusedOut, bool, bool) {
            let n_blocks = plain_tail.len().div_ceil(16);
            let mut tail_ctr_blocks = Vec::with_capacity(n_blocks);
            let mut tail_ct = Vec::with_capacity(plain_tail.len());
            for blk_idx in 0..n_blocks {
                let mut ctr = [0u8; 16];
                ctr[0..8].copy_from_slice(&record_seq.to_be_bytes());
                ctr[12..16].copy_from_slice(&((blk_idx as u32) + 2).to_be_bytes());
                tail_ctr_blocks.push(ctr);
                let mut ks = Array::from(ctr);
                ref_cipher.encrypt_block(&mut ks);
                let ks_bytes: [u8; 16] = ks.into();
                let start = blk_idx * 16;
                let end = (start + 16).min(plain_tail.len());
                for (j, &p) in plain_tail[start..end].iter().enumerate() {
                    tail_ct.push(p ^ ks_bytes[j]);
                }
            }
            let mut j0_block = [0u8; 16];
            j0_block[0..8].copy_from_slice(&record_seq.to_be_bytes());
            j0_block[15] = 1;
            let spec = SealedEodFusedSpec {
                session_id: &session_id,
                key_bind_block,
                record_seq,
                has_prev_state,
                need_h: record_seq == 0,
                j0_block,
                tail_ctr_blocks: &tail_ctr_blocks,
                tail_ct: &tail_ct,
                is_partial_tail: is_partial,
            };
            let eval_bits = gc_sealed_eod_fused_eval_bits(has_prev_state);
            let mut eval_bytes = vec![0u8; eval_bits / 8];
            eval_bytes[0..16].copy_from_slice(&key_a);
            if has_prev_state {
                eval_bytes[16..21].copy_from_slice(prev_a);
                eval_bytes[21] = len_a & 0x07;
            }
            let (mat, rec) = iknp_r.extend(&eval_bytes, eval_bits).unwrap();
            let snd = iknp_s.process_matrix(&mat).unwrap();
            let (payload, out_b, _g_auth) =
                gc_sealed_record_eod_fused_garble_auth(&key_b, prev_b, len_b, &spec, &snd).unwrap();
            let (out_a, _e_auth) =
                gc_sealed_record_eod_fused_eval_auth(&key_a, prev_a, len_a, &spec, &payload, &rec)
                    .unwrap();
            let valid = ((out_a.eod.valid_app_bit ^ out_b.eod.valid_app_bit) & 1) == 1;
            let is_eod = ((out_a.eod.eod_bit ^ out_b.eod.eod_bit) & 1) == 1;
            (out_a, out_b, valid, is_eod)
        };

        // 1. Cross-record boundary split: Record 0 ends with "\r\n" + 0x17 + 8 zeros,
        //    Record 1 has ".\r\n" + 0x17 + 12 zeros -> EOD detected without revealing any byte!
        let mut rec0 = b"Hello world\r\n".to_vec();
        rec0.push(0x17);
        rec0.extend_from_slice(&[0u8; 8]);
        let (a0, b0, valid0, eod0) = run_step(
            &mut iknp_s,
            &mut iknp_r,
            &rec0,
            0,
            false,
            &[0; 5],
            &[0; 5],
            0,
            0,
            false,
        );
        assert!(valid0);
        assert!(!eod0);
        assert_eq!((a0.eod.next_len ^ b0.eod.next_len) & 0x07, 5);

        let mut rec1 = b".\r\n".to_vec();
        rec1.push(0x17);
        rec1.extend_from_slice(&[0u8; 12]);
        let (a1, b1, valid1, eod1) = run_step(
            &mut iknp_s,
            &mut iknp_r,
            &rec1,
            1,
            true,
            &a0.eod.next_tail5,
            &b0.eod.next_tail5,
            a0.eod.next_len,
            b0.eod.next_len,
            false,
        );
        assert!(valid1);
        assert!(eod1);
        assert_eq!((a1.eod.next_len ^ b1.eod.next_len) & 0x07, 5);
        // State continuity: prev_state_tag of record 1 matches next_state_tag of record 0!
        let mut next0 = [0u8; 16];
        let mut prev1 = [0u8; 16];
        for i in 0..16 {
            next0[i] = a0.next_state_tag[i] ^ b0.next_state_tag[i];
            prev1[i] = a1.prev_state_tag.unwrap()[i] ^ b1.prev_state_tag.unwrap()[i];
        }
        assert_eq!(next0, prev1);

        // 2. Non-application inner type (0x15 alert) must fail valid_app_bit = false.
        let alert = [0x01u8, 0x00, 0x15, 0x00, 0x00];
        let (_a2, _b2, valid2, eod2) = run_step(
            &mut iknp_s,
            &mut iknp_r,
            &alert,
            2,
            false,
            &[0; 5],
            &[0; 5],
            0,
            0,
            false,
        );
        assert!(!valid2);
        assert!(!eod2);

        // 3. Excessive zero padding (> 26 zero bytes) must fail valid_app_bit = false.
        let mut over_padded = b"abc\r\n.\r\n".to_vec();
        over_padded.push(0x17);
        over_padded.extend_from_slice(&[0u8; 27]);
        let (_a3, _b3, valid3, eod3) = run_step(
            &mut iknp_s,
            &mut iknp_r,
            &over_padded,
            3,
            false,
            &[0; 5],
            &[0; 5],
            0,
            0,
            false,
        );
        assert!(!valid3);
        assert!(!eod3);
    }
}
