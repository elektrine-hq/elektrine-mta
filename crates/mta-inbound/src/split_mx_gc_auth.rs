//! Authenticated Execution-1 Yao Garbled Circuit wrappers for Split-MX.
//!
//! Retains the garbler's `(L_i^0, L_i^1)` output wire label pairs on `mx-2` and
//! the evaluator's active output wire labels `L_i^{b_i}` on `mx-1` for every
//! output bit that `mx-1` opens to `mx-2` (`iv_share_a`, `ks_a`, `bits_a`).
//!
//! Because Free-XOR Half-Gates generates a fresh 128-bit random `Delta` per
//! circuit evaluation and masks every opened output with a fresh random garbler
//! mask wire, a compromised `mx-1` cannot forge a single flipped output bit
//! without guessing `Delta` (probability <= 2^-127).

use elektrine_core::{
    CoreError, GC_SEALED_EOD_MAX_TAIL_BYTES, GC_SEALED_EOD_MAX_ZERO_PADDING, GcBackend, GcPayload,
    HalfGatesEvaluator, HalfGatesGarbler, IknpReceiverBatch, IknpSenderBatch, SealedEodShareOut,
    Wire, build_tls13_hkdf_expand_payload, gc_aes_sbox, gc_sealed_eod_eval_bits,
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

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

#[inline(always)]
fn xor16(a: Wire, b: Wire) -> Wire {
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = a[i] ^ b[i];
    }
    out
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
        let expected =
            self.compute_open_digest(session_id, kind, claimed_bits_lsb, bit_len)?;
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

fn fill_random(dest: &mut [u8]) -> Result<(), CoreError> {
    getrandom::fill(dest).map_err(|_| CoreError::EntropyUnavailable)
}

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

fn be_bytes_to_u32_wires(bytes: &[[Wire; 8]; 4]) -> [Wire; 32] {
    let mut w = [[0u8; 16]; 32];
    for bi in 0..4 {
        let src = &bytes[3 - bi];
        for bit in 0..8 {
            w[bi * 8 + bit] = src[bit];
        }
    }
    w
}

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

fn xor_byte<B: GcBackend>(b: &mut B, x: &[Wire; 8], y: &[Wire; 8]) -> [Wire; 8] {
    let mut out = [[0u8; 16]; 8];
    for i in 0..8 {
        out[i] = b.xor(x[i], y[i]);
    }
    out
}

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

        let mut ch = [[0u8; 16]; 32];
        for bit in 0..32 {
            let fg = b.xor(st[5][bit], st[6][bit]);
            let a = b.and(fg, st[4][bit])?;
            ch[bit] = b.xor(a, st[6][bit]);
        }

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

fn const_bytes_vec<B: GcBackend>(b: &B, data: &[u8]) -> Vec<[Wire; 8]> {
    data.iter().map(|&v| const_byte_wires(b, v)).collect()
}

fn gc_aes128_key_schedule<B: GcBackend>(
    b: &mut B,
    key: &[[Wire; 8]; 16],
) -> Result<[[[Wire; 8]; 16]; 11], CoreError> {
    const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
    let mut rk = [[[[0u8; 16]; 8]; 16]; 11];
    rk[0] = *key;
    for r in 1..=10 {
        let prev = rk[r - 1];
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

fn gc_aes128_encrypt_block<B: GcBackend>(
    b: &mut B,
    rk: &[[[Wire; 8]; 16]; 11],
    plaintext: &[u8; 16],
) -> Result<[[Wire; 8]; 16], CoreError> {
    let mut st = [[[0u8; 16]; 8]; 16];
    for i in 0..16 {
        let pt = const_byte_wires(b, plaintext[i]);
        st[i] = xor_byte(b, &pt, &rk[0][i]);
    }

    for (r, rk_round) in rk.iter().enumerate().skip(1) {
        let mut sub = [[[0u8; 16]; 8]; 16];
        for i in 0..16 {
            sub[i] = gc_aes_sbox(b, &st[i])?;
        }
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

// ----------------------------------------------------------------------------
// Circuit 2 (Exec 1): DeriveAppSecrets with output wire label retention
// ----------------------------------------------------------------------------

fn build_app_secrets_circuit<B: GcBackend>(
    b: &mut B,
    eval_in: &[Wire],
    garb_in: &[Wire],
    th_sf: &[u8; 32],
) -> Result<Vec<Wire>, CoreError> {
    if eval_in.len() != 256 || garb_in.len() != 1760 {
        return Err(CoreError::FrostError(
            "GC app_secrets input wire count mismatch",
        ));
    }
    let d1_a = slice_to_bytes::<32>(&eval_in[0..256]);
    let d1_b = slice_to_bytes::<32>(&garb_in[0..256]);
    let iv_mask_b = slice_to_bytes::<12>(&garb_in[256..352]);
    let rk_mask_b = slice_to_bytes::<176>(&garb_in[352..1760]);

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
    let s_ap = gc_hmac_with_states(b, &ms_ipad, &ms_opad, &p_s_ap)?;
    let c_ap = gc_hmac_with_states(b, &ms_ipad, &ms_opad, &p_c_ap)?;

    let (cap_ipad, cap_opad) = gc_hmac_key_states(b, &c_ap)?;
    let p_key = const_bytes_vec(b, &build_tls13_hkdf_expand_payload(b"key", b"", 16));
    let p_iv = const_bytes_vec(b, &build_tls13_hkdf_expand_payload(b"iv", b"", 12));
    let key_full = gc_hmac_with_states(b, &cap_ipad, &cap_opad, &p_key)?;
    let iv_full = gc_hmac_with_states(b, &cap_ipad, &cap_opad, &p_iv)?;

    let mut key16 = [[[0u8; 16]; 8]; 16];
    key16.copy_from_slice(&key_full[..16]);
    let rk = gc_aes128_key_schedule(b, &key16)?;

    let mut iv_a = [[[0u8; 16]; 8]; 12];
    for i in 0..12 {
        iv_a[i] = xor_byte(b, &iv_full[i], &iv_mask_b[i]);
    }
    let mut rk_a = [[[0u8; 16]; 8]; 176];
    for (r, rk_round) in rk.iter().enumerate() {
        for (j, rk_byte) in rk_round.iter().enumerate() {
            let idx = r * 16 + j;
            rk_a[idx] = xor_byte(b, rk_byte, &rk_mask_b[idx]);
        }
    }

    let mut out = Vec::with_capacity(1760);
    push_bytes(&mut out, &s_ap);
    push_bytes(&mut out, &iv_a);
    push_bytes(&mut out, &rk_a);
    Ok(out)
}

#[allow(clippy::type_complexity)]
pub fn gc_app_secrets_garble_auth(
    derived_1_b: &[u8; 32],
    th_sf: &[u8; 32],
    ot_batch: &IknpSenderBatch,
) -> Result<(GcPayload, [u8; 12], [[u8; 16]; 11], GarblerOutputLabelPairs), CoreError> {
    let mut iv_mask_b = [0u8; 12];
    fill_random(&mut iv_mask_b)?;
    let mut rk_mask_flat = Zeroizing::new([0u8; 176]);
    fill_random(&mut *rk_mask_flat)?;

    let mut g = HalfGatesGarbler::new(366_000)?;
    let eval_zeros = g.alloc_input_zeros(256)?;
    let garb_zeros = g.alloc_input_zeros(1760)?;

    let mut garb_bits = Zeroizing::new(vec![0u8; 220]);
    garb_bits[0..32].copy_from_slice(derived_1_b);
    garb_bits[32..44].copy_from_slice(&iv_mask_b);
    garb_bits[44..220].copy_from_slice(&*rk_mask_flat);

    let out_wires = build_app_secrets_circuit(&mut g, &eval_zeros, &garb_zeros, th_sf)?;
    let garbler_labels = g.encode_garbler_bits(&garb_zeros, &garb_bits)?;
    let ot_masked_eval_labels = g.mask_eval_inputs_with_ot(&eval_zeros, ot_batch)?;
    let output_decoding = HalfGatesGarbler::encode_output_decoding(&out_wires);
    let delta = g.const_one();
    let iv_label_pairs =
        GarblerOutputLabelPairs::from_zero_labels_and_delta(&out_wires[256..352], delta);
    let garbled_table = g.take_table();

    let mut rk_b = [[0u8; 16]; 11];
    for r in 0..11 {
        rk_b[r].copy_from_slice(&rk_mask_flat[r * 16..(r + 1) * 16]);
    }

    Ok((
        GcPayload {
            garbler_labels,
            ot_masked_eval_labels,
            garbled_table,
            output_decoding,
        },
        iv_mask_b,
        rk_b,
        iv_label_pairs,
    ))
}

#[allow(clippy::type_complexity)]
pub fn gc_app_secrets_eval_auth(
    derived_1_a: &[u8; 32],
    th_sf: &[u8; 32],
    payload: &GcPayload,
    ot_batch: &IknpReceiverBatch,
) -> Result<([u8; 32], [u8; 12], [[u8; 16]; 11], EvalOutputLabels), CoreError> {
    let eval_in = HalfGatesEvaluator::unmask_eval_inputs_with_ot(
        &payload.ot_masked_eval_labels,
        derived_1_a,
        256,
        ot_batch,
    )?;
    let garb_in = HalfGatesEvaluator::parse_garbler_labels(&payload.garbler_labels, 1760)?;
    let mut ev = HalfGatesEvaluator::new(&payload.garbled_table)?;
    let out_wires = build_app_secrets_circuit(&mut ev, &eval_in, &garb_in, th_sf)?;
    ev.verify_consumed()?;
    let decoded = HalfGatesEvaluator::decode_outputs(&out_wires, &payload.output_decoding)?;
    let iv_eval_labels = EvalOutputLabels::from_wires(&out_wires[256..352]);

    let mut s_ap = [0u8; 32];
    let mut iv_a = [0u8; 12];
    let mut rk_a = [[0u8; 16]; 11];
    s_ap.copy_from_slice(&decoded[0..32]);
    iv_a.copy_from_slice(&decoded[32..44]);
    for r in 0..11 {
        rk_a[r].copy_from_slice(&decoded[44 + r * 16..44 + (r + 1) * 16]);
    }
    Ok((s_ap, iv_a, rk_a, iv_eval_labels))
}

// ----------------------------------------------------------------------------
// Circuit 3 (Exec 1): Aes128Blocks with output wire label retention
// ----------------------------------------------------------------------------

fn build_aes128_blocks_circuit<B: GcBackend>(
    b: &mut B,
    eval_in: &[Wire],
    garb_in: &[Wire],
    pub_blocks: &[[u8; 16]],
) -> Result<Vec<Wire>, CoreError> {
    let n = pub_blocks.len();
    if eval_in.len() != 1408 || garb_in.len() != 1408 + n * 128 {
        return Err(CoreError::FrostError(
            "GC aes128_blocks input wire count mismatch",
        ));
    }
    let rk_a_flat = slice_to_bytes::<176>(&eval_in[0..1408]);
    let rk_b_flat = slice_to_bytes::<176>(&garb_in[0..1408]);
    let mut rk = [[[[0u8; 16]; 8]; 16]; 11];
    for r in 0..11 {
        for j in 0..16 {
            rk[r][j] = xor_byte(b, &rk_a_flat[r * 16 + j], &rk_b_flat[r * 16 + j]);
        }
    }

    let mut out = Vec::with_capacity(n * 128);
    for (k, blk) in pub_blocks.iter().enumerate() {
        let enc = gc_aes128_encrypt_block(b, &rk, blk)?;
        let mask_b = slice_to_bytes::<16>(&garb_in[1408 + k * 128..1408 + (k + 1) * 128]);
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
    rk_b: &[[u8; 16]; 11],
    pub_blocks: &[[u8; 16]],
    ot_batch: &IknpSenderBatch,
) -> Result<(GcPayload, Vec<[u8; 16]>, GarblerOutputLabelPairs), CoreError> {
    let n = pub_blocks.len();
    let mut masks_raw = Zeroizing::new(vec![0u8; n * 16]);
    fill_random(&mut masks_raw)?;

    let mut g = HalfGatesGarbler::new(n * 5_120)?;
    let eval_zeros = g.alloc_input_zeros(1408)?;
    let garb_zeros = g.alloc_input_zeros(1408 + n * 128)?;

    let mut garb_bits = Zeroizing::new(vec![0u8; 176 + n * 16]);
    for r in 0..11 {
        garb_bits[r * 16..(r + 1) * 16].copy_from_slice(&rk_b[r]);
    }
    garb_bits[176..].copy_from_slice(&masks_raw);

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
    rk_a: &[[u8; 16]; 11],
    pub_blocks: &[[u8; 16]],
    payload: &GcPayload,
    ot_batch: &IknpReceiverBatch,
) -> Result<(Vec<[u8; 16]>, EvalOutputLabels), CoreError> {
    let n = pub_blocks.len();
    let mut rk_a_flat = Zeroizing::new([0u8; 176]);
    for r in 0..11 {
        rk_a_flat[r * 16..(r + 1) * 16].copy_from_slice(&rk_a[r]);
    }
    let eval_in = HalfGatesEvaluator::unmask_eval_inputs_with_ot(
        &payload.ot_masked_eval_labels,
        &*rk_a_flat,
        1408,
        ot_batch,
    )?;
    let garb_in =
        HalfGatesEvaluator::parse_garbler_labels(&payload.garbler_labels, 1408 + n * 128)?;
    let mut ev = HalfGatesEvaluator::new(&payload.garbled_table)?;
    let out_wires = build_aes128_blocks_circuit(&mut ev, &eval_in, &garb_in, pub_blocks)?;
    ev.verify_consumed()?;
    let decoded = HalfGatesEvaluator::decode_outputs(&out_wires, &payload.output_decoding)?;
    let eval_labels = EvalOutputLabels::from_wires(&out_wires);

    let out_a = decoded.as_chunks::<16>().0.to_vec();
    Ok((out_a, eval_labels))
}

// ----------------------------------------------------------------------------
// Circuit 5 (Exec 1): SealedRecordEod with output wire label retention
// ----------------------------------------------------------------------------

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

    let s1_or_s0 = gc_or(b, s1, s0)?;
    let s2_and = b.and(s2, s1_or_s0)?;
    let ge5 = gc_or(b, s3, s2_and)?;

    let out0 = gc_or(b, ge5, s0)?;
    let nge5 = b.not(ge5);
    let out1 = b.and(nge5, s1)?;
    let out2 = gc_or(b, ge5, s2)?;
    Ok([out0, out1, out2])
}

fn build_sealed_record_eod_circuit<B: GcBackend>(
    b: &mut B,
    eval_in: &[Wire],
    garb_in: &[Wire],
    tail_len: usize,
    is_partial_tail: bool,
) -> Result<Vec<Wire>, CoreError> {
    const TARGET: [u8; 5] = *b"\r\n.\r\n";
    if tail_len == 0 || tail_len > GC_SEALED_EOD_MAX_TAIL_BYTES {
        return Err(CoreError::FrostError("GC sealed EOD tail_len out of range"));
    }
    let party_bits = (tail_len + 6) * 8;
    if eval_in.len() != party_bits || garb_in.len() != party_bits + 48 {
        return Err(CoreError::FrostError(
            "GC sealed EOD input wire count mismatch",
        ));
    }

    let mut plain = Vec::with_capacity(tail_len);
    for i in 0..tail_len {
        let mut byte = [[0u8; 16]; 8];
        for bit in 0..8 {
            byte[bit] = b.xor(eval_in[i * 8 + bit], garb_in[i * 8 + bit]);
        }
        plain.push(byte);
    }

    let prev_off = tail_len * 8;
    let mut prev_tail5 = [[[0u8; 16]; 8]; 5];
    for (j, tail_byte) in prev_tail5.iter_mut().enumerate() {
        for (bit, slot) in tail_byte.iter_mut().enumerate() {
            let idx = prev_off + j * 8 + bit;
            *slot = b.xor(eval_in[idx], garb_in[idx]);
        }
    }
    let len_off = (tail_len + 5) * 8;
    let prev_len = [
        b.xor(eval_in[len_off], garb_in[len_off]),
        b.xor(eval_in[len_off + 1], garb_in[len_off + 1]),
        b.xor(eval_in[len_off + 2], garb_in[len_off + 2]),
    ];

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
            zeros_stripped <= GC_SEALED_EOD_MAX_ZERO_PADDING && (!is_partial_tail || i >= 5);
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

    let zero_byte = const_byte_wires(b, 0);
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

    let mask_off = party_bits;
    let mask_tail5 = slice_to_bytes::<5>(&garb_in[mask_off..mask_off + 40]);
    let mask_flags = &garb_in[mask_off + 40..mask_off + 48];

    let mut out = Vec::with_capacity(48);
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
    Ok(out)
}

fn sealed_eod_from_decoded(decoded: &[u8]) -> Result<SealedEodShareOut, CoreError> {
    if decoded.len() != 6 {
        return Err(CoreError::FrostError(
            "GC sealed EOD decoded length mismatch",
        ));
    }
    let mut next_tail5 = [0u8; 5];
    next_tail5.copy_from_slice(&decoded[0..5]);
    let flags = decoded[5];
    Ok(SealedEodShareOut {
        next_tail5,
        next_len: flags & 0x07,
        valid_app_bit: (flags >> 3) & 1,
        eod_bit: (flags >> 4) & 1,
    })
}

pub fn gc_sealed_record_eod_garble_auth(
    tail_share_self: &[u8],
    prev_tail5_self: &[u8; 5],
    prev_len_self: u8,
    is_partial_tail: bool,
    ot_batch: &IknpSenderBatch,
) -> Result<(GcPayload, SealedEodShareOut, GarblerOutputLabelPairs), CoreError> {
    let tail_len = tail_share_self.len();
    if tail_len == 0 || tail_len > GC_SEALED_EOD_MAX_TAIL_BYTES {
        return Err(CoreError::FrostError("GC sealed EOD tail_len out of range"));
    }
    let mut mask_raw = [0u8; 6];
    fill_random(&mut mask_raw)?;
    mask_raw[5] &= 0x1f;

    let eval_bits = gc_sealed_eod_eval_bits(tail_len);
    let garb_bits_len = eval_bits + 48;

    let mut g = HalfGatesGarbler::new(tail_len * 64 + 128)?;
    let eval_zeros = g.alloc_input_zeros(eval_bits)?;
    let garb_zeros = g.alloc_input_zeros(garb_bits_len)?;

    let mut garb_bytes = Zeroizing::new(vec![0u8; tail_len + 12]);
    garb_bytes[0..tail_len].copy_from_slice(tail_share_self);
    garb_bytes[tail_len..tail_len + 5].copy_from_slice(prev_tail5_self);
    garb_bytes[tail_len + 5] = prev_len_self & 0x07;
    garb_bytes[tail_len + 6..tail_len + 12].copy_from_slice(&mask_raw);

    let out_wires = build_sealed_record_eod_circuit(
        &mut g,
        &eval_zeros,
        &garb_zeros,
        tail_len,
        is_partial_tail,
    )?;
    let garbler_labels = g.encode_garbler_bits(&garb_zeros, &garb_bytes)?;
    let ot_masked_eval_labels = g.mask_eval_inputs_with_ot(&eval_zeros, ot_batch)?;
    let output_decoding = HalfGatesGarbler::encode_output_decoding(&out_wires);
    let delta = g.const_one();
    // Output wires 43 and 44 correspond to `valid_app_bit` (bit 0 of `bits_a`)
    // and `eod_bit` (bit 1 of `bits_a`).
    let bits_label_pairs = GarblerOutputLabelPairs::from_zero_labels_and_delta(
        &[out_wires[43], out_wires[44]],
        delta,
    );
    let garbled_table = g.take_table();

    let out_share = sealed_eod_from_decoded(&mask_raw)?;
    Ok((
        GcPayload {
            garbler_labels,
            ot_masked_eval_labels,
            garbled_table,
            output_decoding,
        },
        out_share,
        bits_label_pairs,
    ))
}

pub fn gc_sealed_record_eod_eval_auth(
    tail_share_self: &[u8],
    prev_tail5_self: &[u8; 5],
    prev_len_self: u8,
    is_partial_tail: bool,
    payload: &GcPayload,
    ot_batch: &IknpReceiverBatch,
) -> Result<(SealedEodShareOut, EvalOutputLabels), CoreError> {
    let tail_len = tail_share_self.len();
    if tail_len == 0 || tail_len > GC_SEALED_EOD_MAX_TAIL_BYTES {
        return Err(CoreError::FrostError("GC sealed EOD tail_len out of range"));
    }
    let eval_bits = gc_sealed_eod_eval_bits(tail_len);
    let garb_bits_len = eval_bits + 48;

    let mut eval_bytes = Zeroizing::new(vec![0u8; tail_len + 6]);
    eval_bytes[0..tail_len].copy_from_slice(tail_share_self);
    eval_bytes[tail_len..tail_len + 5].copy_from_slice(prev_tail5_self);
    eval_bytes[tail_len + 5] = prev_len_self & 0x07;

    let eval_in = HalfGatesEvaluator::unmask_eval_inputs_with_ot(
        &payload.ot_masked_eval_labels,
        &eval_bytes,
        eval_bits,
        ot_batch,
    )?;
    let garb_in =
        HalfGatesEvaluator::parse_garbler_labels(&payload.garbler_labels, garb_bits_len)?;
    let mut ev = HalfGatesEvaluator::new(&payload.garbled_table)?;
    let out_wires =
        build_sealed_record_eod_circuit(&mut ev, &eval_in, &garb_in, tail_len, is_partial_tail)?;
    ev.verify_consumed()?;
    let decoded = HalfGatesEvaluator::decode_outputs(&out_wires, &payload.output_decoding)?;
    let bits_eval_labels = EvalOutputLabels::from_wires(&[out_wires[43], out_wires[44]]);
    Ok((sealed_eod_from_decoded(&decoded)?, bits_eval_labels))
}
