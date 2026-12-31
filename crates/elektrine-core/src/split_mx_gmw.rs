//! Genuine interactive two-party GMW / MPC primitives for Split-MX TLS 1.3.
//!
//! Every protocol here runs as two strictly separate party states (`PartyId::A`
//! on `mx-1` and `PartyId::B` on `mx-2`) that exchange ONLY masked Beaver
//! openings over the wire. Neither party ever learns the peer's secret shares,
//! the ECDHE shared secret, the TLS 1.3 application key, or email plaintext.

use alloc::vec;
use alloc::vec::Vec;

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::montgomery::MontgomeryPoint;
use curve25519_dalek::scalar::Scalar;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::split_mx_ot::{Fe25519, Gf128BeaverTripleShare};
use crate::{CoreError, fill_random};

/// RFC 8446 Section 4.4.3 context string for server TLS 1.3 `CertificateVerify`.
pub const TLS13_SERVER_CERT_VERIFY_CONTEXT: &[u8] = b"TLS 1.3, server CertificateVerify\0";

/// Builds the exact RFC 8446 Section 4.4.3 signing preimage for TLS 1.3 server
/// `CertificateVerify`: 64 spaces (0x20) || context || transcript_hash (32B or 48B).
pub fn build_tls13_server_cert_verify_preimage(
    transcript_hash: &[u8],
) -> Result<Vec<u8>, CoreError> {
    if transcript_hash.len() != 32 && transcript_hash.len() != 48 {
        return Err(CoreError::FrostError(
            "TLS 1.3 transcript hash must be 32 (SHA-256) or 48 (SHA-384) bytes",
        ));
    }
    let mut out =
        Vec::with_capacity(64 + TLS13_SERVER_CERT_VERIFY_CONTEXT.len() + transcript_hash.len());
    out.extend_from_slice(&[0x20u8; 64]);
    out.extend_from_slice(TLS13_SERVER_CERT_VERIFY_CONTEXT);
    out.extend_from_slice(transcript_hash);
    Ok(out)
}

/// Validates that `message` is strictly a well-formed RFC 8446 Section 4.4.3
/// TLS 1.3 server `CertificateVerify` preimage (used by Monarch `tls_cert` policy).
pub fn is_valid_tls13_server_cert_verify_preimage(message: &[u8]) -> bool {
    let prefix_len = 64 + TLS13_SERVER_CERT_VERIFY_CONTEXT.len();
    let total = message.len();
    (total == prefix_len + 32 || total == prefix_len + 48)
        && message[..64].iter().all(|&b| b == 0x20)
        && &message[64..prefix_len] == TLS13_SERVER_CERT_VERIFY_CONTEXT
}

/// Pre-correlated Beaver AND triple share for parallel 2PC AES-128 evaluation.
/// For each bit position `j`: `(u_a[j] ^ u_b[j]) & (v_a[j] ^ v_b[j]) == (w_a[j] ^ w_b[j])`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct BeaverTripleShareU8 {
    pub u: u8,
    pub v: u8,
    pub w: u8,
}

/// Linear squaring in GF(2^8) (zero communication / zero AND gates, branchless).
#[inline]
pub(crate) fn gf256_square(x: u8) -> u8 {
    const SQ_BASIS: [u8; 8] = [0x01, 0x04, 0x10, 0x40, 0x1b, 0x6c, 0xab, 0x9a];
    let mut out = 0u8;
    for (i, &basis) in SQ_BASIS.iter().enumerate() {
        out ^= basis & 0u8.wrapping_sub((x >> i) & 1);
    }
    out
}

#[inline]
pub(crate) fn gf256_xtime(x: u8) -> u8 {
    let hi = (x >> 7) & 1;
    (x << 1) ^ (0x1b * hi)
}

/// Linear AES S-box affine transform over GF(2) (applied locally to shares; constant
/// `0x63` added only to Party A's share).
#[inline]
pub(crate) fn aes_affine_linear(x: u8) -> u8 {
    x ^ x.rotate_left(1) ^ x.rotate_left(2) ^ x.rotate_left(3) ^ x.rotate_left(4)
}

pub(crate) fn aes_shift_rows(s: &mut [u8; 16]) {
    let t = s[1];
    s[1] = s[5];
    s[5] = s[9];
    s[9] = s[13];
    s[13] = t;
    s.swap(2, 10);
    s.swap(6, 14);
    let t = s[15];
    s[15] = s[11];
    s[11] = s[7];
    s[7] = s[3];
    s[3] = t;
}

pub(crate) fn aes_mix_columns(s: &mut [u8; 16]) {
    for col in 0..4 {
        let i = col * 4;
        let a0 = s[i];
        let a1 = s[i + 1];
        let a2 = s[i + 2];
        let a3 = s[i + 3];
        let xor_all = a0 ^ a1 ^ a2 ^ a3;
        s[i] = a0 ^ xor_all ^ gf256_xtime(a0 ^ a1);
        s[i + 1] = a1 ^ xor_all ^ gf256_xtime(a1 ^ a2);
        s[i + 2] = a2 ^ xor_all ^ gf256_xtime(a2 ^ a3);
        s[i + 3] = a3 ^ xor_all ^ gf256_xtime(a3 ^ a0);
    }
}

/// Constant-time NIST SP 800-38D GF(2^128) multiplication with reduction
/// polynomial `x^128 + x^7 + x^2 + x + 1` (`R = 0xE1 || 0^120`).
pub(crate) fn gf128_mul(x: &[u8; 16], y: &[u8; 16]) -> [u8; 16] {
    let x_u128 = u128::from_be_bytes(*x);
    let mut v = u128::from_be_bytes(*y);
    let mut z: u128 = 0;
    const R_POLY: u128 = 0xE100_0000_0000_0000_0000_0000_0000_0000;

    for i in 0..128 {
        let bit_mask = 0u128.wrapping_sub((x_u128 >> (127 - i)) & 1);
        z ^= v & bit_mask;
        let lsb_mask = 0u128.wrapping_sub(v & 1);
        v = (v >> 1) ^ (R_POLY & lsb_mask);
    }
    z.to_be_bytes()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PartyId {
    A,
    B,
}

// ----------------------------------------------------------------------------
// Per-Party Triple Cursors (never shared between parties)
// ----------------------------------------------------------------------------

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct BoolTripleCursor {
    triples: Vec<BeaverTripleShareU8>,
    cursor: usize,
}

impl BoolTripleCursor {
    pub fn new(triples: Vec<BeaverTripleShareU8>) -> Self {
        Self { triples, cursor: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.triples.len().saturating_sub(self.cursor)
    }

    pub fn take(&mut self, count: usize) -> Result<Vec<BeaverTripleShareU8>, CoreError> {
        let end = self
            .cursor
            .checked_add(count)
            .ok_or(CoreError::FrostError("bool triple cursor overflow"))?;
        if end > self.triples.len() {
            return Err(CoreError::FrostError("bool Beaver triple pool exhausted"));
        }
        let slice = self.triples[self.cursor..end].to_vec();
        self.cursor = end;
        Ok(slice)
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Gf128TripleCursor {
    triples: Vec<Gf128BeaverTripleShare>,
    cursor: usize,
}

impl Gf128TripleCursor {
    pub fn new(triples: Vec<Gf128BeaverTripleShare>) -> Self {
        Self { triples, cursor: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.triples.len().saturating_sub(self.cursor)
    }

    pub fn take(&mut self, count: usize) -> Result<Vec<Gf128BeaverTripleShare>, CoreError> {
        let end = self
            .cursor
            .checked_add(count)
            .ok_or(CoreError::FrostError("gf128 triple cursor overflow"))?;
        if end > self.triples.len() {
            return Err(CoreError::FrostError("gf128 Beaver triple pool exhausted"));
        }
        let slice = self.triples[self.cursor..end].to_vec();
        self.cursor = end;
        Ok(slice)
    }
}

// ----------------------------------------------------------------------------
// Interactive Batched Byte-Wide GMW AND Gate (1 RTT per batch of N bytes)
// ----------------------------------------------------------------------------

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct GmwAndRound {
    d_self: Vec<u8>,
    e_self: Vec<u8>,
    triples: Vec<BeaverTripleShareU8>,
}

pub fn gmw_and_batch_start(
    x_self: &[u8],
    y_self: &[u8],
    cursor: &mut BoolTripleCursor,
) -> Result<(GmwAndRound, Vec<u8>), CoreError> {
    let n = x_self.len();
    if y_self.len() != n {
        return Err(CoreError::FrostError("GMW AND batch length mismatch"));
    }
    let triples = cursor.take(n)?;
    let mut d_self = Vec::with_capacity(n);
    let mut e_self = Vec::with_capacity(n);
    let mut wire = Vec::with_capacity(n * 2);
    for i in 0..n {
        let d = x_self[i] ^ triples[i].u;
        let e = y_self[i] ^ triples[i].v;
        d_self.push(d);
        e_self.push(e);
        wire.push(d);
    }
    wire.extend_from_slice(&e_self);
    Ok((
        GmwAndRound {
            d_self,
            e_self,
            triples,
        },
        wire,
    ))
}

pub fn gmw_and_batch_finish(
    party: PartyId,
    round: GmwAndRound,
    peer_wire: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let n = round.d_self.len();
    if peer_wire.len() != n * 2 {
        return Err(CoreError::FrostError("GMW AND peer wire length mismatch"));
    }
    let d_peer = &peer_wire[..n];
    let e_peer = &peer_wire[n..];
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let d = round.d_self[i] ^ d_peer[i];
        let e = round.e_self[i] ^ e_peer[i];
        let t = &round.triples[i];
        let mut z = t.w ^ (d & t.v) ^ (e & t.u);
        if party == PartyId::A {
            z ^= d & e;
        }
        out.push(z);
    }
    Ok(out)
}

// ----------------------------------------------------------------------------
// Interactive Batched GF(2^8) Multiplication & AES S-box (4 RTTs for N bytes)
// ----------------------------------------------------------------------------

pub struct GmwGf256MulRound {
    n: usize,
    and_round: GmwAndRound,
}

pub fn gmw_gf256_mul_batch_start(
    x_self: &[u8],
    y_self: &[u8],
    cursor: &mut BoolTripleCursor,
) -> Result<(GmwGf256MulRound, Vec<u8>), CoreError> {
    let n = x_self.len();
    if y_self.len() != n {
        return Err(CoreError::FrostError("GMW GF256 batch length mismatch"));
    }
    let mut flat_x = Vec::with_capacity(n * 8);
    let mut flat_y = Vec::with_capacity(n * 8);
    for i in 0..n {
        let mut cur_x = x_self[i];
        let y_val = y_self[i];
        for bit in 0..8 {
            flat_x.push(cur_x);
            flat_y.push(0u8.wrapping_sub((y_val >> bit) & 1));
            cur_x = gf256_xtime(cur_x);
        }
    }
    let (and_round, wire) = gmw_and_batch_start(&flat_x, &flat_y, cursor)?;
    flat_x.zeroize();
    flat_y.zeroize();
    Ok((GmwGf256MulRound { n, and_round }, wire))
}

pub fn gmw_gf256_mul_batch_finish(
    party: PartyId,
    round: GmwGf256MulRound,
    peer_wire: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let mut flat_z = gmw_and_batch_finish(party, round.and_round, peer_wire)?;
    let mut out = vec![0u8; round.n];
    for i in 0..round.n {
        let mut acc = 0u8;
        for bit in 0..8 {
            acc ^= flat_z[i * 8 + bit];
        }
        out[i] = acc;
    }
    flat_z.zeroize();
    Ok(out)
}

/// 4-round batched AES S-box state machine for `N` secret-shared bytes in parallel.
pub struct GmwAesSboxBatch {
    party: PartyId,
    step: u8,
    x2: Vec<u8>,
    x12: Vec<u8>,
    mul: Option<GmwGf256MulRound>,
}

impl GmwAesSboxBatch {
    pub fn start(
        party: PartyId,
        x_self: &[u8],
        cursor: &mut BoolTripleCursor,
    ) -> Result<(Self, Vec<u8>), CoreError> {
        let x2: Vec<u8> = x_self.iter().map(|&b| gf256_square(b)).collect();
        let (mul, wire) = gmw_gf256_mul_batch_start(&x2, x_self, cursor)?;
        Ok((
            Self {
                party,
                step: 0,
                x2,
                x12: Vec::new(),
                mul: Some(mul),
            },
            wire,
        ))
    }

    /// Advances one RTT. Returns `Ok(Err(next_wire))` if another round is needed,
    /// or `Ok(Ok(sbox_outputs))` once all 4 rounds complete.
    pub fn advance(
        &mut self,
        peer_wire: &[u8],
        cursor: &mut BoolTripleCursor,
    ) -> Result<Result<Vec<u8>, Vec<u8>>, CoreError> {
        let mul = self
            .mul
            .take()
            .ok_or(CoreError::FrostError("GMW S-box already completed"))?;
        let prod = gmw_gf256_mul_batch_finish(self.party, mul, peer_wire)?;

        match self.step {
            0 => {
                // prod = x^3 -> x^12 = sq(sq(x^3)), mul x^12 * x^3 -> x^15
                self.x12 = prod
                    .iter()
                    .map(|&b| gf256_square(gf256_square(b)))
                    .collect();
                let (next_mul, wire) = gmw_gf256_mul_batch_start(&self.x12, &prod, cursor)?;
                self.mul = Some(next_mul);
                self.step = 1;
                Ok(Err(wire))
            }
            1 => {
                // prod = x^15 -> x^240 = sq^4(x^15), mul x^240 * x^12 -> x^252
                let x240: Vec<u8> = prod
                    .iter()
                    .map(|&b| {
                        let mut v = b;
                        for _ in 0..4 {
                            v = gf256_square(v);
                        }
                        v
                    })
                    .collect();
                let (next_mul, wire) = gmw_gf256_mul_batch_start(&x240, &self.x12, cursor)?;
                self.mul = Some(next_mul);
                self.step = 2;
                Ok(Err(wire))
            }
            2 => {
                // prod = x^252 -> mul x^252 * x^2 -> x^254 (GF(2^8) inverse)
                let (next_mul, wire) = gmw_gf256_mul_batch_start(&prod, &self.x2, cursor)?;
                self.mul = Some(next_mul);
                self.step = 3;
                Ok(Err(wire))
            }
            3 => {
                let c = if self.party == PartyId::A { 0x63 } else { 0x00 };
                let out: Vec<u8> = prod.iter().map(|&b| aes_affine_linear(b) ^ c).collect();
                self.x2.zeroize();
                self.x12.zeroize();
                self.step = 4;
                Ok(Ok(out))
            }
            _ => Err(CoreError::FrostError("invalid GMW S-box state")),
        }
    }
}

// ----------------------------------------------------------------------------
// Interactive 2PC AES-128 Key Schedule (40 small RTTs once per TLS session)
// ----------------------------------------------------------------------------

const AES_RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

pub struct GmwAes128KeySchedule {
    party: PartyId,
    round: usize,
    rk: [[u8; 16]; 11],
    sbox: Option<GmwAesSboxBatch>,
}

impl GmwAes128KeySchedule {
    pub fn triples_needed() -> usize {
        40 * 32
    }

    pub fn start(
        party: PartyId,
        key_share: &[u8; 16],
        cursor: &mut BoolTripleCursor,
    ) -> Result<(Self, Vec<u8>), CoreError> {
        let mut rk = [[0u8; 16]; 11];
        rk[0] = *key_share;
        let rot_word = [rk[0][13], rk[0][14], rk[0][15], rk[0][12]];
        let (sbox, wire) = GmwAesSboxBatch::start(party, &rot_word, cursor)?;
        Ok((
            Self {
                party,
                round: 1,
                rk,
                sbox: Some(sbox),
            },
            wire,
        ))
    }

    pub fn advance(
        &mut self,
        peer_wire: &[u8],
        cursor: &mut BoolTripleCursor,
    ) -> Result<Result<[[u8; 16]; 11], Vec<u8>>, CoreError> {
        let sbox = self
            .sbox
            .as_mut()
            .ok_or(CoreError::FrostError("AES key schedule already finished"))?;
        match sbox.advance(peer_wire, cursor)? {
            Err(next_wire) => Ok(Err(next_wire)),
            Ok(mut sub) => {
                let r = self.round;
                if self.party == PartyId::A {
                    sub[0] ^= AES_RCON[r - 1];
                }
                let prev = self.rk[r - 1];
                for j in 0..4 {
                    self.rk[r][j] = prev[j] ^ sub[j];
                }
                for col in 1..4 {
                    for j in 0..4 {
                        let idx = col * 4 + j;
                        self.rk[r][idx] = self.rk[r][idx - 4] ^ prev[idx];
                    }
                }
                sub.zeroize();
                if r == 10 {
                    self.sbox = None;
                    let out = self.rk;
                    self.rk.zeroize();
                    Ok(Ok(out))
                } else {
                    self.round = r + 1;
                    let cur = self.rk[r];
                    let rot_word = [cur[13], cur[14], cur[15], cur[12]];
                    let (next_sbox, wire) = GmwAesSboxBatch::start(self.party, &rot_word, cursor)?;
                    self.sbox = Some(next_sbox);
                    Ok(Err(wire))
                }
            }
        }
    }
}

// ----------------------------------------------------------------------------
// Interactive Batched 2PC AES-128 Block Evaluation (40 RTTs for ALL B blocks!)
// ----------------------------------------------------------------------------

pub struct GmwAes128Blocks {
    party: PartyId,
    round: usize,
    rk: [[u8; 16]; 11],
    num_blocks: usize,
    sbox: Option<GmwAesSboxBatch>,
}

impl GmwAes128Blocks {
    pub fn triples_needed(num_blocks: usize) -> usize {
        num_blocks * 160 * 32
    }

    pub fn start(
        party: PartyId,
        rk: [[u8; 16]; 11],
        public_blocks: &[[u8; 16]],
        cursor: &mut BoolTripleCursor,
    ) -> Result<(Self, Vec<u8>), CoreError> {
        let num_blocks = public_blocks.len();
        if num_blocks == 0 {
            return Err(CoreError::FrostError("GMW AES blocks cannot be empty"));
        }
        let mut flat = Vec::with_capacity(num_blocks * 16);
        for blk in public_blocks {
            for i in 0..16 {
                let v = if party == PartyId::A {
                    blk[i] ^ rk[0][i]
                } else {
                    rk[0][i]
                };
                flat.push(v);
            }
        }
        let (sbox, wire) = GmwAesSboxBatch::start(party, &flat, cursor)?;
        flat.zeroize();
        Ok((
            Self {
                party,
                round: 1,
                rk,
                num_blocks,
                sbox: Some(sbox),
            },
            wire,
        ))
    }

    pub fn advance(
        &mut self,
        peer_wire: &[u8],
        cursor: &mut BoolTripleCursor,
    ) -> Result<Result<Vec<[u8; 16]>, Vec<u8>>, CoreError> {
        let sbox = self
            .sbox
            .as_mut()
            .ok_or(CoreError::FrostError("GMW AES blocks already finished"))?;
        match sbox.advance(peer_wire, cursor)? {
            Err(next_wire) => Ok(Err(next_wire)),
            Ok(mut flat) => {
                let r = self.round;
                let mut blocks = vec![[0u8; 16]; self.num_blocks];
                for b in 0..self.num_blocks {
                    let mut st = [0u8; 16];
                    st.copy_from_slice(&flat[b * 16..(b + 1) * 16]);
                    aes_shift_rows(&mut st);
                    if r < 10 {
                        aes_mix_columns(&mut st);
                    }
                    for (dst, rk_b) in st.iter_mut().zip(self.rk[r].iter()) {
                        *dst ^= *rk_b;
                    }
                    blocks[b] = st;
                }
                flat.zeroize();

                if r == 10 {
                    self.sbox = None;
                    self.rk.zeroize();
                    Ok(Ok(blocks))
                } else {
                    let mut next_flat = Vec::with_capacity(self.num_blocks * 16);
                    for st in &blocks {
                        next_flat.extend_from_slice(st);
                    }
                    self.round = r + 1;
                    let (next_sbox, wire) = GmwAesSboxBatch::start(self.party, &next_flat, cursor)?;
                    next_flat.zeroize();
                    self.sbox = Some(next_sbox);
                    Ok(Err(wire))
                }
            }
        }
    }
}

// ----------------------------------------------------------------------------
// Interactive Batched 2PC GHASH in GF(2^128) (O(log2(m)) RTTs!)
// ----------------------------------------------------------------------------

fn xor16(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = a[i] ^ b[i];
    }
    out
}

/// Linear squaring in `GF(2^128)`: `(a ^ b)^2 == a^2 ^ b^2` (zero communication!).
#[inline]
pub fn gf128_square(x: &[u8; 16]) -> [u8; 16] {
    gf128_mul(x, x)
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Gf128MulRound {
    d_self: Vec<[u8; 16]>,
    e_self: Vec<[u8; 16]>,
    triples: Vec<Gf128BeaverTripleShare>,
}

pub fn gf128_mul_batch_start(
    x_self: &[[u8; 16]],
    y_self: &[[u8; 16]],
    cursor: &mut Gf128TripleCursor,
) -> Result<(Gf128MulRound, Vec<u8>), CoreError> {
    let n = x_self.len();
    if y_self.len() != n {
        return Err(CoreError::FrostError("GF128 mul batch length mismatch"));
    }
    let triples = cursor.take(n)?;
    let mut d_self = Vec::with_capacity(n);
    let mut e_self = Vec::with_capacity(n);
    let mut wire = Vec::with_capacity(n * 32);
    for i in 0..n {
        let d = xor16(&x_self[i], &triples[i].u);
        let e = xor16(&y_self[i], &triples[i].v);
        d_self.push(d);
        e_self.push(e);
        wire.extend_from_slice(&d);
    }
    for e in &e_self {
        wire.extend_from_slice(e);
    }
    Ok((
        Gf128MulRound {
            d_self,
            e_self,
            triples,
        },
        wire,
    ))
}

pub fn gf128_mul_batch_finish(
    party: PartyId,
    round: Gf128MulRound,
    peer_wire: &[u8],
) -> Result<Vec<[u8; 16]>, CoreError> {
    let n = round.d_self.len();
    if peer_wire.len() != n * 32 {
        return Err(CoreError::FrostError("GF128 mul peer wire length mismatch"));
    }
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let mut d_peer = [0u8; 16];
        let mut e_peer = [0u8; 16];
        d_peer.copy_from_slice(&peer_wire[i * 16..(i + 1) * 16]);
        e_peer.copy_from_slice(&peer_wire[(n + i) * 16..(n + i + 1) * 16]);
        let d = xor16(&round.d_self[i], &d_peer);
        let e = xor16(&round.e_self[i], &e_peer);
        let t = &round.triples[i];
        let mut z = xor16(&t.w, &gf128_mul(&d, &t.v));
        z = xor16(&z, &gf128_mul(&e, &t.u));
        if party == PartyId::A {
            z = xor16(&z, &gf128_mul(&d, &e));
        }
        out.push(z);
    }
    Ok(out)
}

/// Computes `H^1 .. H^m` shares in `O(log2(m))` batched rounds using linear squaring +
/// parallel GF(2^128) Beaver multiplications, then returns this party's 16-byte GHASH tag share.
pub struct GmwGhashTag {
    party: PartyId,
    j0_share: [u8; 16],
    blocks: Vec<[u8; 16]>,
    /// `powers[k]` holds our share of `H^(k+1)` (0-indexed: `powers[0] = H^1`).
    powers: Vec<[u8; 16]>,
    mul_round: Option<Gf128MulRound>,
}

impl GmwGhashTag {
    pub fn build_ghash_blocks(aad: &[u8], ciphertext: &[u8]) -> Vec<[u8; 16]> {
        let mut ghash_blocks =
            Vec::with_capacity(aad.len().div_ceil(16) + ciphertext.len().div_ceil(16) + 1);
        for chunk in aad.chunks(16) {
            let mut blk = [0u8; 16];
            blk[..chunk.len()].copy_from_slice(chunk);
            ghash_blocks.push(blk);
        }
        for chunk in ciphertext.chunks(16) {
            let mut blk = [0u8; 16];
            blk[..chunk.len()].copy_from_slice(chunk);
            ghash_blocks.push(blk);
        }
        let mut len_blk = [0u8; 16];
        len_blk[..8].copy_from_slice(&((aad.len() as u64).wrapping_mul(8)).to_be_bytes());
        len_blk[8..16].copy_from_slice(&((ciphertext.len() as u64).wrapping_mul(8)).to_be_bytes());
        ghash_blocks.push(len_blk);
        ghash_blocks
    }

    pub fn triples_needed(num_ghash_blocks: usize) -> usize {
        if num_ghash_blocks <= 2 {
            return 0;
        }
        // Upper bound: each doubling step computes at most `cap - 1` odd/shifted powers.
        let mut len = 1usize;
        let mut total = 0usize;
        while len < num_ghash_blocks {
            // Next power of two is free via squaring of `powers[len - 1]` if len is power of 2.
            let next_pow2 = len * 2;
            let want_hi = num_ghash_blocks.min(next_pow2 - 1);
            if want_hi > len {
                total += want_hi - len;
            }
            len = num_ghash_blocks.min(next_pow2);
        }
        total
    }

    #[allow(clippy::type_complexity)]
    pub fn start(
        party: PartyId,
        h_share: [u8; 16],
        j0_share: [u8; 16],
        aad: &[u8],
        ciphertext: &[u8],
        cursor: &mut Gf128TripleCursor,
    ) -> Result<(Self, Result<[u8; 16], Vec<u8>>), CoreError> {
        let blocks = Self::build_ghash_blocks(aad, ciphertext);
        let mut powers = Vec::with_capacity(blocks.len());
        powers.push(h_share);
        if blocks.len() >= 2 {
            powers.push(gf128_square(&h_share));
        }

        let mut this = Self {
            party,
            j0_share,
            blocks,
            powers,
            mul_round: None,
        };
        let step = this.prepare_next_step(cursor)?;
        Ok((this, step))
    }

    fn prepare_next_step(
        &mut self,
        cursor: &mut Gf128TripleCursor,
    ) -> Result<Result<[u8; 16], Vec<u8>>, CoreError> {
        let m = self.blocks.len();
        if self.powers.len() >= m {
            return Ok(Ok(self.finalize_tag_share()));
        }
        // Currently `self.powers` has powers `1 ..= p` where `p` is a power of 2 (at least 2).
        let p = self.powers.len();
        let high = m.min(2 * p - 1);
        let count = high - p; // compute H^(p+1) ..= H^high in 1 parallel batch!
        let mut xs = Vec::with_capacity(count);
        let mut ys = Vec::with_capacity(count);
        let h_p = self.powers[p - 1];
        for j in 1..=count {
            xs.push(h_p);
            ys.push(self.powers[j - 1]);
        }
        let (round, wire) = gf128_mul_batch_start(&xs, &ys, cursor)?;
        self.mul_round = Some(round);
        Ok(Err(wire))
    }

    pub fn advance(
        &mut self,
        peer_wire: &[u8],
        cursor: &mut Gf128TripleCursor,
    ) -> Result<Result<[u8; 16], Vec<u8>>, CoreError> {
        let round = self
            .mul_round
            .take()
            .ok_or(CoreError::FrostError("GMW GHASH already finished"))?;
        let batch = gf128_mul_batch_finish(self.party, round, peer_wire)?;
        let prev_p = self.powers.len();
        self.powers.extend_from_slice(&batch);
        // Append H^(2*prev_p) = (H^prev_p)^2 locally for free if still needed.
        if self.powers.len() < self.blocks.len() && self.powers.len() == 2 * prev_p - 1 {
            let sq = gf128_square(&self.powers[prev_p - 1]);
            self.powers.push(sq);
        }
        self.prepare_next_step(cursor)
    }

    fn finalize_tag_share(&self) -> [u8; 16] {
        let m = self.blocks.len();
        let mut acc = self.j0_share;
        for k in 1..=m {
            let blk = &self.blocks[m - k];
            let term = gf128_mul(blk, &self.powers[k - 1]);
            acc = xor16(&acc, &term);
        }
        acc
    }

    pub fn verify_opened_tag(
        tag_share_a: &[u8; 16],
        tag_share_b: &[u8; 16],
        expected_tag: &[u8; 16],
    ) -> Result<(), CoreError> {
        let computed = xor16(tag_share_a, tag_share_b);
        if bool::from(computed.ct_eq(expected_tag)) {
            Ok(())
        } else {
            Err(CoreError::AeadOpenFailed)
        }
    }
}

// ----------------------------------------------------------------------------
// Interactive 2PC X25519 (RFC 7748) via Edwards Additive Shares + F_p MtA
// ----------------------------------------------------------------------------

/// Per-party X25519 secret scalar share (clamped multiple of 8 so cofactor-8
/// torsion cancels automatically when lifting Montgomery `u` to Edwards).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SplitMxX25519Share {
    scalar: Scalar,
    #[zeroize(skip)]
    pub_edwards: EdwardsPoint,
}

impl SplitMxX25519Share {
    pub fn generate() -> Result<Self, CoreError> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        for _ in 0..16 {
            fill_random(&mut *bytes)?;
            // Clamp low 3 bits to 0 (multiple of 8) and top 4 bits (bits 252..=255) to 0
            // so the integer value is strictly < 2^252 < l and undergoes zero mod-l
            // reduction (preserving exact divisibility by 8 to cancel Curve25519 cofactor).
            bytes[0] &= 248;
            bytes[31] &= 0x0f;
            let scalar = Scalar::from_bytes_mod_order(*bytes);
            if scalar == Scalar::ZERO {
                continue;
            }
            let pub_edwards = scalar * ED25519_BASEPOINT_POINT;
            return Ok(Self {
                scalar,
                pub_edwards,
            });
        }
        Err(CoreError::EntropyUnavailable)
    }

    pub fn edwards_public_bytes(&self) -> [u8; 32] {
        self.pub_edwards.compress().to_bytes()
    }

    /// Combines `mx-1` and `mx-2` Edwards public points into the single RFC 7748
    /// X25519 Montgomery `u`-coordinate sent in TLS 1.3 `ServerHello`.
    pub fn combine_to_x25519_public(p1: &[u8; 32], p2: &[u8; 32]) -> Result<[u8; 32], CoreError> {
        let pt1 = curve25519_dalek::edwards::CompressedEdwardsY(*p1)
            .decompress()
            .ok_or(CoreError::FrostError("invalid X25519 Edwards point 1"))?;
        let pt2 = curve25519_dalek::edwards::CompressedEdwardsY(*p2)
            .decompress()
            .ok_or(CoreError::FrostError("invalid X25519 Edwards point 2"))?;
        if !pt1.is_torsion_free() || !pt2.is_torsion_free() {
            return Err(CoreError::FrostError("non-prime-order X25519 point"));
        }
        Ok((pt1 + pt2).to_montgomery().to_bytes())
    }

    /// Lifts the client's RFC 7748 X25519 public key `u_c` onto Twisted Edwards and
    /// computes this party's affine share `(x_i, y_i) in F_p x F_p` of `a_i * lift(u_c)`.
    pub fn compute_edwards_affine_share(
        &self,
        client_x25519_u: &[u8; 32],
    ) -> Result<(Fe25519, Fe25519), CoreError> {
        let lifted = MontgomeryPoint(*client_x25519_u)
            .to_edwards(0)
            .ok_or(CoreError::FrostError("invalid client X25519 u-coordinate"))?;
        let pt = self.scalar * lifted;
        edwards_to_affine_fe(&pt)
    }
}

/// Extracts exact canonical affine `(x, y)` in `F_p` from an `EdwardsPoint`.
pub fn edwards_to_affine_fe(pt: &EdwardsPoint) -> Result<(Fe25519, Fe25519), CoreError> {
    let compressed = pt.compress().to_bytes();
    let sign_bit = (compressed[31] >> 7) & 1;
    let mut y_bytes = compressed;
    y_bytes[31] &= 0x7f;
    let y = Fe25519::from_le_bytes_mod_p(&y_bytes);

    // Recover x from -x^2 + y^2 = 1 + d * x^2 * y^2  =>  x^2 = (y^2 - 1) / (d * y^2 + 1)
    let y2 = y.mul(y);
    let num = y2.sub(Fe25519::ONE);
    let den = Fe25519::D.mul(y2).add(Fe25519::ONE);
    let x2 = num.mul(den.invert());

    let x = sqrt_mod_p_25519(x2).ok_or(CoreError::FrostError(
        "Edwards point x-coordinate sqrt failed",
    ))?;
    let x_final = if x.bit(0) != sign_bit { x.neg() } else { x };
    Ok((x_final, y))
}

/// Computes a square root in `F_p` (`p = 2^255 - 19`, `p == 5 mod 8`).
fn sqrt_mod_p_25519(a: Fe25519) -> Option<Fe25519> {
    if a == Fe25519::ZERO {
        return Some(Fe25519::ZERO);
    }
    // (p + 3) / 8 = 2^252 - 2
    let exp_p3_8 = crypto_bigint::U256::from_be_hex(
        "0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
    );
    let mut cand = pow_fe(a, exp_p3_8);
    if cand.mul(cand) == a {
        return Some(cand);
    }
    // sqrt(-1) = 2^((p-1)/4) mod p
    let sqrt_m1 = Fe25519(crypto_bigint::U256::from_be_hex(
        "2b8324804fc1df0b2b4d00993dfbd7a72f431806ad2fe478c4ee1b274a0ea0b0",
    ));
    cand = cand.mul(sqrt_m1);
    if cand.mul(cand) == a {
        Some(cand)
    } else {
        None
    }
}

fn pow_fe(mut base: Fe25519, exp: crypto_bigint::U256) -> Fe25519 {
    let bytes = exp.to_le_bytes();
    let mut res = Fe25519::ONE;
    for byte in bytes.as_ref() {
        for bit in 0..8 {
            if ((byte >> bit) & 1) == 1 {
                res = res.mul(base);
            }
            base = base.mul(base);
        }
    }
    res
}

/// Given party A's MtA outputs `(ax_a, ay_a, ac_a)` and party B's `(ax_b, ay_b, ac_b)`
/// for `x1*x2`, `y1*y2`, `(d*x1*y1)*(x2*y2)`, returns each party's local additive
/// shares `(num_share, den_share)` of `u = (D + N) / (D - N) mod p`.
pub fn x25519_combine_mta_to_num_den(
    party: PartyId,
    ax: Fe25519,
    ay: Fe25519,
    ac: Fe25519,
) -> (Fe25519, Fe25519) {
    let n = ax.add(ay);
    let d = if party == PartyId::A {
        Fe25519::ONE.sub(ac)
    } else {
        ac.neg()
    };
    (d.add(n), d.sub(n))
}

// ----------------------------------------------------------------------------
// Interactive 2PC Boolean Primitives: Kogge-Stone Adder, A2B mod p, SHA-256,
// TLS 1.3 HKDF, and 1-bit End-of-DATA (`\r\n.\r\n`) Detector
// ----------------------------------------------------------------------------

/// Packs/unpacks bit vectors as `Vec<u8>` (1 bit per byte, value 0 or 1) for simple
/// bit-parallel GMW circuits, packing 8 gates into 1 byte-wide Beaver triple on the wire!
#[inline]
fn pack_bits_to_bytes(bits: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; bits.len().div_ceil(8)];
    for (i, &b) in bits.iter().enumerate() {
        out[i / 8] |= (b & 1) << (i % 8);
    }
    out
}

#[inline]
fn unpack_bytes_to_bits(bytes: &[u8], num_bits: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(num_bits);
    for i in 0..num_bits {
        out.push((bytes[i / 8] >> (i % 8)) & 1);
    }
    out
}

/// Runs a single batched bit-AND round over `num_bits` parallel 1-bit shares (0/1).
pub struct BitAndRound {
    num_bits: usize,
    inner: GmwAndRound,
}

pub fn bit_and_start(
    x_bits: &[u8],
    y_bits: &[u8],
    cursor: &mut BoolTripleCursor,
) -> Result<(BitAndRound, Vec<u8>), CoreError> {
    let num_bits = x_bits.len();
    if y_bits.len() != num_bits {
        return Err(CoreError::FrostError("bit AND length mismatch"));
    }
    let px = pack_bits_to_bytes(x_bits);
    let py = pack_bits_to_bytes(y_bits);
    let (inner, wire) = gmw_and_batch_start(&px, &py, cursor)?;
    Ok((BitAndRound { num_bits, inner }, wire))
}

pub fn bit_and_finish(
    party: PartyId,
    round: BitAndRound,
    peer_wire: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let packed = gmw_and_batch_finish(party, round.inner, peer_wire)?;
    Ok(unpack_bytes_to_bits(&packed, round.num_bits))
}

/// Interactive `W`-bit Kogge-Stone parallel-prefix adder (`W` is a power of 2, e.g. 32 or 256)
/// running `K` independent `W`-bit additions in parallel!
/// Depth = `1 + log2(W)` RTTs (6 RTTs for 32-bit, 9 RTTs for 256-bit!).
pub struct GmwKoggeStoneAdd {
    party: PartyId,
    width: usize,
    count: usize,
    /// `p_init[lane][bit] = a ^ b` (saved for final sum `p_init ^ carry_in`)
    p_init: Vec<u8>,
    /// Current generate & propagate bits (`count * width`)
    g: Vec<u8>,
    p: Vec<u8>,
    /// Optional initial carry-in per lane (0 or 1, XORed into Party A only!)
    cin: Vec<u8>,
    stride: usize,
    phase: u8, // 0 = initial g = a & b, 1 = prefix doubling
    and_round: Option<BitAndRound>,
}

impl GmwKoggeStoneAdd {
    pub fn triples_needed(width: usize, count: usize) -> usize {
        let total_bits = width * count;
        let mut triples = total_bits.div_ceil(8); // initial a & b
        let mut stride = 1usize;
        while stride < width {
            let active = count * (width - stride);
            // We do g_hi_and_p_lo and p_hi_and_p_lo in one packed batch (`2 * active` bits)
            triples += (2 * active).div_ceil(8);
            stride *= 2;
        }
        triples
    }

    /// Starts `count` parallel `width`-bit additions `a[k] + b[k] + cin[k]` (LSB-first bits).
    /// Returns `(state, first_wire)`.
    pub fn start(
        party: PartyId,
        width: usize,
        a_bits: &[u8],
        b_bits: &[u8],
        cin_per_lane: &[u8],
        cursor: &mut BoolTripleCursor,
    ) -> Result<(Self, Vec<u8>), CoreError> {
        if width == 0 || !width.is_power_of_two() || a_bits.len() != b_bits.len() {
            return Err(CoreError::FrostError(
                "invalid Kogge-Stone adder dimensions",
            ));
        }
        let count = a_bits.len() / width;
        if a_bits.len() != count * width || cin_per_lane.len() != count {
            return Err(CoreError::FrostError("Kogge-Stone lane count mismatch"));
        }
        let p_init: Vec<u8> = a_bits
            .iter()
            .zip(b_bits.iter())
            .map(|(&a, &b)| (a ^ b) & 1)
            .collect();
        let (and_round, wire) = bit_and_start(a_bits, b_bits, cursor)?;
        Ok((
            Self {
                party,
                width,
                count,
                p_init: p_init.clone(),
                g: Vec::new(),
                p: p_init,
                cin: cin_per_lane.to_vec(),
                stride: 1,
                phase: 0,
                and_round: Some(and_round),
            },
            wire,
        ))
    }

    /// Returns `Ok(Err(wire))` while prefix rounds continue, or `Ok(Ok((sum_bits, cout_bits)))`.
    #[allow(clippy::type_complexity)]
    pub fn advance(
        &mut self,
        peer_wire: &[u8],
        cursor: &mut BoolTripleCursor,
    ) -> Result<Result<(Vec<u8>, Vec<u8>), Vec<u8>>, CoreError> {
        let round = self
            .and_round
            .take()
            .ok_or(CoreError::FrostError("Kogge-Stone already finished"))?;
        let res = bit_and_finish(self.party, round, peer_wire)?;

        if self.phase == 0 {
            self.g = res;
            // Incorporate carry-in into bit 0: g'[0] = g[0] ^ (p[0] & cin)
            // Since cin is public (0 or 1), `p[0] & cin` is purely local!
            for lane in 0..self.count {
                if (self.cin[lane] & 1) == 1 {
                    let idx = lane * self.width;
                    self.g[idx] ^= self.p[idx];
                }
            }
            self.phase = 1;
            self.stride = 1;
            return self.start_prefix_step(cursor);
        }

        // Unpack `active` pairs of `(p_hi & g_lo, p_hi & p_lo)`.
        let stride = self.stride;
        let per_lane = self.width - stride;
        let active = self.count * per_lane;
        let pg_part = &res[..active];
        let pp_part = &res[active..];
        let mut next_g = self.g.clone();
        let mut next_p = self.p.clone();
        let mut pos = 0usize;
        for lane in 0..self.count {
            let base = lane * self.width;
            for i in stride..self.width {
                next_g[base + i] = self.g[base + i] ^ pg_part[pos];
                next_p[base + i] = pp_part[pos];
                pos += 1;
            }
        }
        self.g = next_g;
        self.p = next_p;
        self.stride *= 2;

        if self.stride >= self.width {
            let mut sum = vec![0u8; self.count * self.width];
            let mut cout = vec![0u8; self.count];
            for (lane, cout_slot) in cout.iter_mut().enumerate() {
                let base = lane * self.width;
                let cin_share = if self.party == PartyId::A {
                    self.cin[lane] & 1
                } else {
                    0
                };
                sum[base] = self.p_init[base] ^ cin_share;
                for i in 1..self.width {
                    sum[base + i] = self.p_init[base + i] ^ self.g[base + i - 1];
                }
                *cout_slot = self.g[base + self.width - 1];
            }
            Ok(Ok((sum, cout)))
        } else {
            self.start_prefix_step(cursor)
        }
    }

    #[allow(clippy::type_complexity)]
    fn start_prefix_step(
        &mut self,
        cursor: &mut BoolTripleCursor,
    ) -> Result<Result<(Vec<u8>, Vec<u8>), Vec<u8>>, CoreError> {
        let stride = self.stride;
        let per_lane = self.width - stride;
        let active = self.count * per_lane;
        let mut xs = Vec::with_capacity(active * 2);
        let mut ys = Vec::with_capacity(active * 2);
        for lane in 0..self.count {
            let base = lane * self.width;
            for i in stride..self.width {
                xs.push(self.p[base + i]);
                ys.push(self.g[base + i - stride]);
            }
        }
        for lane in 0..self.count {
            let base = lane * self.width;
            for i in stride..self.width {
                xs.push(self.p[base + i]);
                ys.push(self.p[base + i - stride]);
            }
        }
        let (round, wire) = bit_and_start(&xs, &ys, cursor)?;
        self.and_round = Some(round);
        Ok(Err(wire))
    }
}

/// Interactive 2PC Arithmetic-to-Boolean conversion for `F_p` (`p = 2^255 - 19`):
/// Party A inputs `u_a` (`0 <= u_a < p`), Party B inputs `u_b` (`0 <= u_b < p`).
/// Output: 32-byte boolean XOR share `z_self` such that `z_a ^ z_b == ((u_a + u_b) mod p).to_le_bytes()`.
pub struct GmwA2bModP25519 {
    party: PartyId,
    phase: u8, // 0 = sum u_a + u_b, 1 = subtract p, 2 = mux
    sum_bits: Vec<u8>,
    sub_bits: Vec<u8>,
    carry1: u8,
    adder: Option<GmwKoggeStoneAdd>,
    and_round: Option<BitAndRound>,
}

impl GmwA2bModP25519 {
    pub fn triples_needed() -> usize {
        GmwKoggeStoneAdd::triples_needed(256, 1) * 2 + 256 / 8 + 1
    }

    pub fn start(
        party: PartyId,
        u_self: Fe25519,
        cursor: &mut BoolTripleCursor,
    ) -> Result<(Self, Vec<u8>), CoreError> {
        let bytes = u_self.to_le_bytes();
        let self_bits = unpack_bytes_to_bits(&bytes, 256);
        let zeros = vec![0u8; 256];
        let (a_in, b_in) = match party {
            PartyId::A => (self_bits, zeros),
            PartyId::B => (zeros, self_bits),
        };
        let (adder, wire) = GmwKoggeStoneAdd::start(party, 256, &a_in, &b_in, &[0], cursor)?;
        Ok((
            Self {
                party,
                phase: 0,
                sum_bits: Vec::new(),
                sub_bits: Vec::new(),
                carry1: 0,
                adder: Some(adder),
                and_round: None,
            },
            wire,
        ))
    }

    pub fn advance(
        &mut self,
        peer_wire: &[u8],
        cursor: &mut BoolTripleCursor,
    ) -> Result<Result<[u8; 32], Vec<u8>>, CoreError> {
        match self.phase {
            0 => {
                let adder = self
                    .adder
                    .as_mut()
                    .ok_or(CoreError::FrostError("A2B state"))?;
                match adder.advance(peer_wire, cursor)? {
                    Err(wire) => Ok(Err(wire)),
                    Ok((sum_bits, cout)) => {
                        self.sum_bits = sum_bits;
                        self.carry1 = cout[0];
                        // Compute `sum + (2^256 - p)` = `sum + (2^255 + 19)`:
                        // `sum >= p` iff `carry1 | carry2 == 1`!
                        // Wait: `2^256 - (2^255 - 19) = 2^255 + 19` = `0x8000...0013`!
                        let mut neg_p = [0u8; 32];
                        neg_p[0] = 19;
                        neg_p[31] = 0x80;
                        let neg_p_bits = if self.party == PartyId::A {
                            unpack_bytes_to_bits(&neg_p, 256)
                        } else {
                            vec![0u8; 256]
                        };
                        let (adder2, wire) = GmwKoggeStoneAdd::start(
                            self.party,
                            256,
                            &self.sum_bits,
                            &neg_p_bits,
                            &[0],
                            cursor,
                        )?;
                        self.adder = Some(adder2);
                        self.phase = 1;
                        Ok(Err(wire))
                    }
                }
            }
            1 => {
                let adder = self
                    .adder
                    .as_mut()
                    .ok_or(CoreError::FrostError("A2B state"))?;
                match adder.advance(peer_wire, cursor)? {
                    Err(wire) => Ok(Err(wire)),
                    Ok((sub_bits, cout2)) => {
                        self.adder = None;
                        self.sub_bits = sub_bits;
                        // Since u_a < p and u_b < p, u_a + u_b < 2p < 2^256, so carry1 is ALWAYS 0!
                        // Thus `sel = cout2[0]` (`1` iff `u_a + u_b >= p`).
                        let sel = cout2[0];
                        let sel_vec = vec![sel; 256];
                        let diff: Vec<u8> = self
                            .sum_bits
                            .iter()
                            .zip(self.sub_bits.iter())
                            .map(|(&s, &d)| (s ^ d) & 1)
                            .collect();
                        let (and_round, wire) = bit_and_start(&sel_vec, &diff, cursor)?;
                        self.and_round = Some(and_round);
                        self.phase = 2;
                        Ok(Err(wire))
                    }
                }
            }
            2 => {
                let round = self
                    .and_round
                    .take()
                    .ok_or(CoreError::FrostError("A2B mux state"))?;
                let masked = bit_and_finish(self.party, round, peer_wire)?;
                let final_bits: Vec<u8> = self
                    .sum_bits
                    .iter()
                    .zip(masked.iter())
                    .map(|(&s, &m)| (s ^ m) & 1)
                    .collect();
                let packed = pack_bits_to_bytes(&final_bits);
                let mut out = [0u8; 32];
                out.copy_from_slice(&packed[..32]);
                self.sum_bits.zeroize();
                self.sub_bits.zeroize();
                self.phase = 3;
                Ok(Ok(out))
            }
            _ => Err(CoreError::FrostError("A2B already completed")),
        }
    }
}

// ----------------------------------------------------------------------------
// Interactive 2PC SHA-256 Compression (runs `K` independent blocks in parallel!)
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

pub const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

fn u32_to_bits_le(v: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = ((v >> i) & 1) as u8;
    }
    out
}

fn bits_le_to_u32(bits: &[u8]) -> u32 {
    let mut v = 0u32;
    for (i, &bit) in bits.iter().take(32).enumerate() {
        v |= ((bit & 1) as u32) << i;
    }
    v
}

#[inline]
fn rotr_bits(x: &[u8; 32], n: usize) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = x[(i + n) % 32];
    }
    out
}

#[inline]
fn shr_bits(x: &[u8; 32], n: usize) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..(32 - n)].copy_from_slice(&x[n..32]);
    out
}

#[inline]
fn xor3_bits(a: &[u8; 32], b: &[u8; 32], c: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = (a[i] ^ b[i] ^ c[i]) & 1;
    }
    out
}

/// Interactive 2PC SHA-256 block compression for `K` parallel blocks (each 64-byte block
/// plus 32-byte chaining state `h_in`, both secret-shared!).
/// Uses carry-save (3:2 CSA) reduction before each Kogge-Stone add to minimize round trips!
pub struct GmwSha256Compress {
    party: PartyId,
    count: usize,
    init_h: Vec<[[u8; 32]; 8]>,
    state: Vec<[[u8; 32]; 8]>,
    w: Vec<Vec<[u8; 32]>>,
    /// Message schedule expansion index `16..64` (stepped 16 at a time? No: `w[t]` depends on `w[t-2]`, so 2 at a time!)
    w_idx: usize,
    /// Compression round `0..64`
    round: usize,
    /// Phase:
    /// 0 = message schedule step (CSA1: s1 + w[t-7] + s0 -> (u, v), then CSA2 + add)
    /// 1 = message schedule CSA2 -> add
    /// 2 = message schedule final add
    /// 3 = round step: Ch + Maj + CSA1
    /// 4 = round step: CSA2 + add (t1 and t2)
    /// 5 = round step: final add (d + t1, t1 + t2)
    /// 6 = final state + init_h (8 * count parallel 32-bit adds)
    phase: u8,
    tmp_u: Vec<[u8; 32]>,
    tmp_v: Vec<[u8; 32]>,
    tmp_extra: Vec<[u8; 32]>,
    tmp_extra2: Vec<[u8; 32]>,
    tmp_t1_a: Vec<[u8; 32]>,
    tmp_t1_b: Vec<[u8; 32]>,
    tmp_t2_a: Vec<[u8; 32]>,
    tmp_t2_b: Vec<[u8; 32]>,
    and_round: Option<BitAndRound>,
    adder: Option<GmwKoggeStoneAdd>,
}

/// Helper: 1-RTT 3:2 Carry-Save Adder (`x + y + z = sum + carry` where `sum = x^y^z`,
/// `carry = ((x^z)&(y^z) ^ z) << 1`). Zero-depth carry-save collapses 3 addends to 2 in 1 RTT!
fn csa_and_inputs(x: &[u8; 32], y: &[u8; 32], z: &[u8; 32], ax: &mut Vec<u8>, ay: &mut Vec<u8>) {
    for i in 0..31 {
        ax.push((x[i] ^ z[i]) & 1);
        ay.push((y[i] ^ z[i]) & 1);
    }
}

fn csa_finish(x: &[u8; 32], y: &[u8; 32], z: &[u8; 32], and_bits: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut sum = [0u8; 32];
    let mut carry = [0u8; 32];
    for i in 0..32 {
        sum[i] = (x[i] ^ y[i] ^ z[i]) & 1;
    }
    for i in 0..31 {
        carry[i + 1] = (and_bits[i] ^ z[i]) & 1;
    }
    (sum, carry)
}

impl GmwSha256Compress {
    pub fn triples_needed(count: usize) -> usize {
        // Exact per-block triple usage:
        // - Message schedule: 24 steps * (2 CSAs of 62 bits + 1 Kogge-Stone(32, 2))
        // - 64 rounds * (95-bit Ch/Maj/CSA1 + 2*31-bit CSAs + 2 Kogge-Stone(32, 2))
        // - Finalize: 1 Kogge-Stone(32, 8)
        let ks2 = GmwKoggeStoneAdd::triples_needed(32, count * 2);
        let ks8 = GmwKoggeStoneAdd::triples_needed(32, count * 8);
        let w_triples = 24 * (2 * (count * 2 * 31).div_ceil(8) + ks2);
        let r_triples = 64 * ((count * 95).div_ceil(8) + 2 * (count * 31).div_ceil(8) + 2 * ks2);
        w_triples + r_triples + ks8 + 64
    }

    /// Starts `K` parallel 2PC SHA-256 block compressions.
    /// `h_in_bytes[k]` is 32 bytes (8 big-endian u32s), `blocks[k]` is 64 bytes (16 big-endian u32s).
    pub fn start(
        party: PartyId,
        h_in_bytes: &[[u8; 32]],
        blocks: &[[u8; 64]],
        cursor: &mut BoolTripleCursor,
    ) -> Result<(Self, Vec<u8>), CoreError> {
        let count = blocks.len();
        if count == 0 || h_in_bytes.len() != count {
            return Err(CoreError::FrostError("GMW SHA-256 block count mismatch"));
        }

        let mut init_h = Vec::with_capacity(count);
        let mut w = Vec::with_capacity(count);
        for k in 0..count {
            let mut h = [[0u8; 32]; 8];
            for j in 0..8 {
                let word = u32::from_be_bytes([
                    h_in_bytes[k][j * 4],
                    h_in_bytes[k][j * 4 + 1],
                    h_in_bytes[k][j * 4 + 2],
                    h_in_bytes[k][j * 4 + 3],
                ]);
                h[j] = u32_to_bits_le(word);
            }
            init_h.push(h);

            let mut wk = vec![[0u8; 32]; 64];
            for j in 0..16 {
                let word = u32::from_be_bytes([
                    blocks[k][j * 4],
                    blocks[k][j * 4 + 1],
                    blocks[k][j * 4 + 2],
                    blocks[k][j * 4 + 3],
                ]);
                wk[j] = u32_to_bits_le(word);
            }
            w.push(wk);
        }

        let state = init_h.clone();
        let mut this = Self {
            party,
            count,
            init_h,
            state,
            w,
            w_idx: 16,
            round: 0,
            phase: 0,
            tmp_u: Vec::new(),
            tmp_v: Vec::new(),
            tmp_extra: Vec::new(),
            tmp_extra2: Vec::new(),
            tmp_t1_a: Vec::new(),
            tmp_t1_b: Vec::new(),
            tmp_t2_a: Vec::new(),
            tmp_t2_b: Vec::new(),
            and_round: None,
            adder: None,
        };
        let wire = this.start_w_step(cursor)?;
        Ok((this, wire))
    }

    /// Computes `w[t]` and `w[t+1]` simultaneously (since `w[t]` only depends on `t-2, t-7, t-15, t-16`,
    /// `w[t]` and `w[t+1]` are independent!). 24 steps instead of 48!
    fn start_w_step(&mut self, cursor: &mut BoolTripleCursor) -> Result<Vec<u8>, CoreError> {
        let t = self.w_idx;
        let mut ax = Vec::with_capacity(self.count * 2 * 31);
        let mut ay = Vec::with_capacity(self.count * 2 * 31);
        self.tmp_u.clear();
        self.tmp_v.clear();
        self.tmp_extra.clear();
        self.tmp_extra2.clear();

        for k in 0..self.count {
            for off in 0..2 {
                let idx = t + off;
                let w15 = &self.w[k][idx - 15];
                let s0 = xor3_bits(&rotr_bits(w15, 7), &rotr_bits(w15, 18), &shr_bits(w15, 3));
                let w2 = &self.w[k][idx - 2];
                let s1 = xor3_bits(&rotr_bits(w2, 17), &rotr_bits(w2, 19), &shr_bits(w2, 10));
                let w7 = self.w[k][idx - 7];
                let w16 = self.w[k][idx - 16];
                csa_and_inputs(&s1, &w7, &s0, &mut ax, &mut ay);
                self.tmp_u.push(s1);
                self.tmp_v.push(w7);
                self.tmp_extra.push(s0);
                self.tmp_extra2.push(w16);
            }
        }
        let (round, wire) = bit_and_start(&ax, &ay, cursor)?;
        self.and_round = Some(round);
        self.phase = 0;
        Ok(wire)
    }

    fn start_round_step(&mut self, cursor: &mut BoolTripleCursor) -> Result<Vec<u8>, CoreError> {
        // Compute in 1 single parallel AND batch:
        // - Ch(e, f, g) = g ^ (e & (f ^ g))   [32 bits per block]
        // - Maj(a, b, c) = c ^ ((a ^ c) & (b ^ c))  [32 bits per block]
        // - CSA1(h, S1(e), K[r] + W[r]? No: CSA1(h, S1(e), W[r])) [31 bits per block]
        let mut ax = Vec::with_capacity(self.count * (32 + 32 + 31));
        let mut ay = Vec::with_capacity(self.count * (32 + 32 + 31));
        self.tmp_u.clear();
        self.tmp_v.clear();
        self.tmp_extra.clear();

        for k in 0..self.count {
            let st = &self.state[k];
            let (a, b, c, _d, e, f, g, h) = (
                &st[0], &st[1], &st[2], &st[3], &st[4], &st[5], &st[6], &st[7],
            );
            // Ch
            for i in 0..32 {
                ax.push(e[i]);
                ay.push((f[i] ^ g[i]) & 1);
            }
            // Maj
            for i in 0..32 {
                ax.push((a[i] ^ c[i]) & 1);
                ay.push((b[i] ^ c[i]) & 1);
            }
            // CSA1(h, S1(e), W[r])
            let s1 = xor3_bits(&rotr_bits(e, 6), &rotr_bits(e, 11), &rotr_bits(e, 25));
            let wr = self.w[k][self.round];
            csa_and_inputs(h, &s1, &wr, &mut ax, &mut ay);
            self.tmp_u.push(*h);
            self.tmp_v.push(s1);
            self.tmp_extra.push(wr);
        }
        let (round, wire) = bit_and_start(&ax, &ay, cursor)?;
        self.and_round = Some(round);
        self.phase = 3;
        Ok(wire)
    }

    pub fn advance(
        &mut self,
        peer_wire: &[u8],
        cursor: &mut BoolTripleCursor,
    ) -> Result<Result<Vec<[u8; 32]>, Vec<u8>>, CoreError> {
        match self.phase {
            0 => {
                // Finish CSA1(s1, w7, s0) -> (sum1, carry1), start CSA2(sum1, carry1, w16)
                let round = self
                    .and_round
                    .take()
                    .ok_or(CoreError::FrostError("sha phase 0"))?;
                let bits = bit_and_finish(self.party, round, peer_wire)?;
                let lanes = self.count * 2;
                let mut ax = Vec::with_capacity(lanes * 31);
                let mut ay = Vec::with_capacity(lanes * 31);
                let mut s1s = Vec::with_capacity(lanes);
                let mut c1s = Vec::with_capacity(lanes);
                for lane in 0..lanes {
                    let (s1, c1) = csa_finish(
                        &self.tmp_u[lane],
                        &self.tmp_v[lane],
                        &self.tmp_extra[lane],
                        &bits[lane * 31..(lane + 1) * 31],
                    );
                    csa_and_inputs(&s1, &c1, &self.tmp_extra2[lane], &mut ax, &mut ay);
                    s1s.push(s1);
                    c1s.push(c1);
                }
                self.tmp_u = s1s;
                self.tmp_v = c1s;
                let (next_round, wire) = bit_and_start(&ax, &ay, cursor)?;
                self.and_round = Some(next_round);
                self.phase = 1;
                Ok(Err(wire))
            }
            1 => {
                // Finish CSA2 -> (u2, v2), start Kogge-Stone add(u2, v2)
                let round = self
                    .and_round
                    .take()
                    .ok_or(CoreError::FrostError("sha phase 1"))?;
                let bits = bit_and_finish(self.party, round, peer_wire)?;
                let lanes = self.count * 2;
                let mut a_flat = Vec::with_capacity(lanes * 32);
                let mut b_flat = Vec::with_capacity(lanes * 32);
                for lane in 0..lanes {
                    let (u2, v2) = csa_finish(
                        &self.tmp_u[lane],
                        &self.tmp_v[lane],
                        &self.tmp_extra2[lane],
                        &bits[lane * 31..(lane + 1) * 31],
                    );
                    a_flat.extend_from_slice(&u2);
                    b_flat.extend_from_slice(&v2);
                }
                let cins = vec![0u8; lanes];
                let (adder, wire) =
                    GmwKoggeStoneAdd::start(self.party, 32, &a_flat, &b_flat, &cins, cursor)?;
                self.adder = Some(adder);
                self.phase = 2;
                Ok(Err(wire))
            }
            2 => {
                // Finish Kogge-Stone add for w[t], w[t+1]
                let adder = self
                    .adder
                    .as_mut()
                    .ok_or(CoreError::FrostError("sha phase 2"))?;
                match adder.advance(peer_wire, cursor)? {
                    Err(wire) => Ok(Err(wire)),
                    Ok((sum_bits, _)) => {
                        self.adder = None;
                        let mut lane = 0usize;
                        for k in 0..self.count {
                            for off in 0..2 {
                                let mut w_val = [0u8; 32];
                                w_val.copy_from_slice(&sum_bits[lane * 32..(lane + 1) * 32]);
                                self.w[k][self.w_idx + off] = w_val;
                                lane += 1;
                            }
                        }
                        self.w_idx += 2;
                        if self.w_idx < 64 {
                            let wire = self.start_w_step(cursor)?;
                            Ok(Err(wire))
                        } else {
                            self.round = 0;
                            let wire = self.start_round_step(cursor)?;
                            Ok(Err(wire))
                        }
                    }
                }
            }
            3 => {
                // Unpack Ch, Maj, CSA1(h, S1(e), W[r]) -> (s1, c1).
                // Now collapse `t1 = s1 + c1 + Ch + K[r]` using CSA2(s1, c1, Ch) and `t2 = S0(a) + Maj`.
                let round = self
                    .and_round
                    .take()
                    .ok_or(CoreError::FrostError("sha phase 3"))?;
                let bits = bit_and_finish(self.party, round, peer_wire)?;
                let stride = 32 + 32 + 31;
                let mut ax = Vec::with_capacity(self.count * 31);
                let mut ay = Vec::with_capacity(self.count * 31);
                self.tmp_t1_a.clear();
                self.tmp_t1_b.clear();
                self.tmp_t2_a.clear();
                self.tmp_t2_b.clear();
                self.tmp_extra2.clear();

                for k in 0..self.count {
                    let base = k * stride;
                    let ch_and = &bits[base..base + 32];
                    let maj_and = &bits[base + 32..base + 64];
                    let csa1_and = &bits[base + 64..base + 95];

                    let st = &self.state[k];
                    let mut ch = [0u8; 32];
                    let mut maj = [0u8; 32];
                    for i in 0..32 {
                        ch[i] = (st[6][i] ^ ch_and[i]) & 1;
                        maj[i] = (st[2][i] ^ maj_and[i]) & 1;
                    }
                    let (s1, c1) =
                        csa_finish(&self.tmp_u[k], &self.tmp_v[k], &self.tmp_extra[k], csa1_and);
                    let s0 = xor3_bits(
                        &rotr_bits(&st[0], 2),
                        &rotr_bits(&st[0], 13),
                        &rotr_bits(&st[0], 22),
                    );
                    csa_and_inputs(&s1, &c1, &ch, &mut ax, &mut ay);
                    self.tmp_t1_a.push(s1);
                    self.tmp_t1_b.push(c1);
                    self.tmp_extra2.push(ch);
                    self.tmp_t2_a.push(s0);
                    self.tmp_t2_b.push(maj);
                }
                let (next_round, wire) = bit_and_start(&ax, &ay, cursor)?;
                self.and_round = Some(next_round);
                self.phase = 4;
                Ok(Err(wire))
            }
            4 => {
                // Finish CSA2(s1, c1, Ch) -> (s2, c2).
                // Collapse `s2 + c2 + K[r]` via CSA3 -> (t1_x, t1_y)!
                let round = self
                    .and_round
                    .take()
                    .ok_or(CoreError::FrostError("sha phase 4"))?;
                let bits = bit_and_finish(self.party, round, peer_wire)?;
                let kr_bits = if self.party == PartyId::A {
                    u32_to_bits_le(SHA256_K[self.round])
                } else {
                    [0u8; 32]
                };
                let mut ax = Vec::with_capacity(self.count * 31);
                let mut ay = Vec::with_capacity(self.count * 31);
                let mut next_a = Vec::with_capacity(self.count);
                let mut next_b = Vec::with_capacity(self.count);
                for k in 0..self.count {
                    let (s2, c2) = csa_finish(
                        &self.tmp_t1_a[k],
                        &self.tmp_t1_b[k],
                        &self.tmp_extra2[k],
                        &bits[k * 31..(k + 1) * 31],
                    );
                    csa_and_inputs(&s2, &c2, &kr_bits, &mut ax, &mut ay);
                    next_a.push(s2);
                    next_b.push(c2);
                }
                self.tmp_t1_a = next_a;
                self.tmp_t1_b = next_b;
                let (next_round, wire) = bit_and_start(&ax, &ay, cursor)?;
                self.and_round = Some(next_round);
                self.phase = 5;
                Ok(Err(wire))
            }
            5 => {
                // Finish CSA3 -> (t1_x, t1_y).
                // Now run 2 * count parallel 32-bit Kogge-Stone adds:
                // lane 2k:   t1 = t1_x + t1_y
                // lane 2k+1: t2 = s0 + maj
                let round = self
                    .and_round
                    .take()
                    .ok_or(CoreError::FrostError("sha phase 5"))?;
                let bits = bit_and_finish(self.party, round, peer_wire)?;
                let kr_bits = if self.party == PartyId::A {
                    u32_to_bits_le(SHA256_K[self.round])
                } else {
                    [0u8; 32]
                };
                let lanes = self.count * 2;
                let mut a_flat = Vec::with_capacity(lanes * 32);
                let mut b_flat = Vec::with_capacity(lanes * 32);
                for k in 0..self.count {
                    let (t1x, t1y) = csa_finish(
                        &self.tmp_t1_a[k],
                        &self.tmp_t1_b[k],
                        &kr_bits,
                        &bits[k * 31..(k + 1) * 31],
                    );
                    a_flat.extend_from_slice(&t1x);
                    b_flat.extend_from_slice(&t1y);
                    a_flat.extend_from_slice(&self.tmp_t2_a[k]);
                    b_flat.extend_from_slice(&self.tmp_t2_b[k]);
                }
                let cins = vec![0u8; lanes];
                let (adder, wire) =
                    GmwKoggeStoneAdd::start(self.party, 32, &a_flat, &b_flat, &cins, cursor)?;
                self.adder = Some(adder);
                self.phase = 6;
                Ok(Err(wire))
            }
            6 => {
                // Finish t1 & t2 adds, then run 2 * count parallel adds:
                // lane 2k:   new_e = d + t1
                // lane 2k+1: new_a = t1 + t2
                let adder = self
                    .adder
                    .as_mut()
                    .ok_or(CoreError::FrostError("sha phase 6"))?;
                match adder.advance(peer_wire, cursor)? {
                    Err(wire) => Ok(Err(wire)),
                    Ok((sum_bits, _)) => {
                        self.adder = None;
                        let lanes = self.count * 2;
                        let mut a_flat = Vec::with_capacity(lanes * 32);
                        let mut b_flat = Vec::with_capacity(lanes * 32);
                        for k in 0..self.count {
                            let t1 = &sum_bits[(k * 2) * 32..(k * 2 + 1) * 32];
                            let t2 = &sum_bits[(k * 2 + 1) * 32..(k * 2 + 2) * 32];
                            a_flat.extend_from_slice(&self.state[k][3]); // d
                            b_flat.extend_from_slice(t1);
                            a_flat.extend_from_slice(t1);
                            b_flat.extend_from_slice(t2);
                        }
                        let cins = vec![0u8; lanes];
                        let (adder2, wire) = GmwKoggeStoneAdd::start(
                            self.party, 32, &a_flat, &b_flat, &cins, cursor,
                        )?;
                        self.adder = Some(adder2);
                        self.phase = 7;
                        Ok(Err(wire))
                    }
                }
            }
            7 => {
                // Finish new_e and new_a, rotate SHA-256 state!
                let adder = self
                    .adder
                    .as_mut()
                    .ok_or(CoreError::FrostError("sha phase 7"))?;
                match adder.advance(peer_wire, cursor)? {
                    Err(wire) => Ok(Err(wire)),
                    Ok((sum_bits, _)) => {
                        self.adder = None;
                        for k in 0..self.count {
                            let mut new_e = [0u8; 32];
                            let mut new_a = [0u8; 32];
                            new_e.copy_from_slice(&sum_bits[(k * 2) * 32..(k * 2 + 1) * 32]);
                            new_a.copy_from_slice(&sum_bits[(k * 2 + 1) * 32..(k * 2 + 2) * 32]);
                            let st = &mut self.state[k];
                            st[7] = st[6];
                            st[6] = st[5];
                            st[5] = st[4];
                            st[4] = new_e;
                            st[3] = st[2];
                            st[2] = st[1];
                            st[1] = st[0];
                            st[0] = new_a;
                        }
                        self.round += 1;
                        if self.round < 64 {
                            let wire = self.start_round_step(cursor)?;
                            Ok(Err(wire))
                        } else {
                            // Finalize: add `init_h` + `state` (8 * count parallel 32-bit adds)
                            let lanes = self.count * 8;
                            let mut a_flat = Vec::with_capacity(lanes * 32);
                            let mut b_flat = Vec::with_capacity(lanes * 32);
                            for k in 0..self.count {
                                for j in 0..8 {
                                    a_flat.extend_from_slice(&self.init_h[k][j]);
                                    b_flat.extend_from_slice(&self.state[k][j]);
                                }
                            }
                            let cins = vec![0u8; lanes];
                            let (adder_fin, wire) = GmwKoggeStoneAdd::start(
                                self.party, 32, &a_flat, &b_flat, &cins, cursor,
                            )?;
                            self.adder = Some(adder_fin);
                            self.phase = 8;
                            Ok(Err(wire))
                        }
                    }
                }
            }
            8 => {
                let adder = self
                    .adder
                    .as_mut()
                    .ok_or(CoreError::FrostError("sha phase 8"))?;
                match adder.advance(peer_wire, cursor)? {
                    Err(wire) => Ok(Err(wire)),
                    Ok((sum_bits, _)) => {
                        self.adder = None;
                        let mut out = Vec::with_capacity(self.count);
                        for k in 0..self.count {
                            let mut digest = [0u8; 32];
                            for j in 0..8 {
                                let w = bits_le_to_u32(
                                    &sum_bits[(k * 8 + j) * 32..(k * 8 + j + 1) * 32],
                                );
                                digest[j * 4..(j + 1) * 4].copy_from_slice(&w.to_be_bytes());
                            }
                            out.push(digest);
                        }
                        self.phase = 9;
                        Ok(Ok(out))
                    }
                }
            }
            _ => Err(CoreError::FrostError("GMW SHA-256 already finished")),
        }
    }
}

/// Helper: standard SHA-256 IV bytes for Party A (zeros for Party B).
pub fn sha256_iv_share(party: PartyId) -> [u8; 32] {
    let mut out = [0u8; 32];
    if party == PartyId::A {
        for (j, &w) in SHA256_IV.iter().enumerate() {
            out[j * 4..(j + 1) * 4].copy_from_slice(&w.to_be_bytes());
        }
    }
    out
}

/// Pads a secret-shared SHA-256 message (`<= 55` bytes, or `<= 119` bytes in 2 blocks)
/// into 64-byte SHA-256 blocks. Public padding bytes (`0x80`, length) are XORed into Party A only.
pub fn sha256_pad_share(party: PartyId, msg_share: &[u8]) -> Vec<[u8; 64]> {
    let len = msg_share.len();
    let total_blocks = (len + 9).div_ceil(64);
    let mut buf = vec![0u8; total_blocks * 64];
    buf[..len].copy_from_slice(msg_share);
    if party == PartyId::A {
        buf[len] ^= 0x80;
        let bit_len = (len as u64) * 8;
        let last = buf.len();
        buf[last - 8..last].copy_from_slice(&bit_len.to_be_bytes());
    }
    buf.as_chunks::<64>().0.to_vec()
}

/// Builds a 2PC HMAC-SHA-256 inner/outer block pair for a 32-byte key share and
/// a message of length `<= 55` bytes (1 inner data block after ipad, 1 outer data block after opad).
/// Notice: for a 32-byte secret key `K`, `K_ipad` (64B) is block 0 and `msg_padded` (64B) is block 1!
pub fn hmac_key_pad_block(party: PartyId, key32_share: &[u8; 32], pad_byte: u8) -> [u8; 64] {
    let mut blk = [0u8; 64];
    blk[..32].copy_from_slice(key32_share);
    if party == PartyId::A {
        for b in &mut blk {
            *b ^= pad_byte;
        }
    }
    blk
}

/// Builds the 2nd SHA-256 block of an HMAC-SHA-256 inner or outer hash when total
/// message length is `64 + payload.len()` and `payload.len() <= 55`.
pub fn hmac_second_block(party: PartyId, payload_share: &[u8]) -> Result<[u8; 64], CoreError> {
    if payload_share.len() > 55 {
        return Err(CoreError::FrostError(
            "HMAC payload exceeds single SHA-256 block",
        ));
    }
    let mut blk = [0u8; 64];
    blk[..payload_share.len()].copy_from_slice(payload_share);
    if party == PartyId::A {
        blk[payload_share.len()] ^= 0x80;
        let bit_len = ((64 + payload_share.len()) as u64) * 8;
        blk[56..64].copy_from_slice(&bit_len.to_be_bytes());
    }
    Ok(blk)
}

/// Builds the exact RFC 8446 Section 7.1 `HkdfLabel` payload (`|| 0x01` counter byte)
/// for `HKDF-Expand-Label(secret, label, context, length)` (`length <= 32`, `context.len() <= 32`).
pub fn build_tls13_hkdf_expand_payload(label: &[u8], context: &[u8], length: u16) -> Vec<u8> {
    let full_label_len = 6 + label.len(); // "tls13 " + label
    let mut out = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len() + 1);
    out.extend_from_slice(&length.to_be_bytes());
    out.push(full_label_len as u8);
    out.extend_from_slice(b"tls13 ");
    out.extend_from_slice(label);
    out.push(context.len() as u8);
    out.extend_from_slice(context);
    out.push(0x01); // HKDF-Expand counter = 1
    out
}

/// Interactive 2PC 1-bit End-of-DATA (`\r\n.\r\n`) equality detector on the trailing 5
/// decrypted share bytes of an SMTP `DATA` TLS record. Reveals ONLY 1 bit (`is_eod`).
pub struct GmwEodDetector {
    party: PartyId,
    bits: Vec<u8>,
    and_round: Option<BitAndRound>,
}

impl GmwEodDetector {
    pub fn triples_needed() -> usize {
        12
    }

    pub fn start(
        party: PartyId,
        tail5_share: &[u8; 5],
        cursor: &mut BoolTripleCursor,
    ) -> Result<(Self, Vec<u8>), CoreError> {
        const EOD: [u8; 5] = *b"\r\n.\r\n";
        let mut xored = *tail5_share;
        if party == PartyId::A {
            for i in 0..5 {
                // Invert so bit == 1 iff tail5[i] == EOD[i]!
                xored[i] = !(xored[i] ^ EOD[i]);
            }
        }
        let bits = unpack_bytes_to_bits(&xored, 40);
        let mut this = Self {
            party,
            bits,
            and_round: None,
        };
        let wire = this.start_fold(cursor)?;
        Ok((this, wire))
    }

    fn start_fold(&mut self, cursor: &mut BoolTripleCursor) -> Result<Vec<u8>, CoreError> {
        let pairs = self.bits.len() / 2;
        let xs: Vec<u8> = (0..pairs).map(|i| self.bits[i * 2]).collect();
        let ys: Vec<u8> = (0..pairs).map(|i| self.bits[i * 2 + 1]).collect();
        let (round, wire) = bit_and_start(&xs, &ys, cursor)?;
        self.and_round = Some(round);
        Ok(wire)
    }

    pub fn advance(
        &mut self,
        peer_wire: &[u8],
        cursor: &mut BoolTripleCursor,
    ) -> Result<Result<u8, Vec<u8>>, CoreError> {
        let round = self
            .and_round
            .take()
            .ok_or(CoreError::FrostError("EOD detector already finished"))?;
        let mut next = bit_and_finish(self.party, round, peer_wire)?;
        if self.bits.len() % 2 == 1 {
            next.push(*self.bits.last().unwrap());
        }
        self.bits = next;
        if self.bits.len() == 1 {
            Ok(Ok(self.bits[0] & 1))
        } else {
            let wire = self.start_fold(cursor)?;
            Ok(Err(wire))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::split_mx_ot::{
        BaseOtSender, IknpReceiver, IknpSender, assemble_bool_beaver_triples,
        assemble_gf128_beaver_triples, base_ot_receiver_respond, gf128_pack_choice_bits,
        mta_pack_choice_bits, ot_bool_cross_receiver, ot_bool_cross_sender,
        ot_gf128_cross_receiver, ot_gf128_cross_sender, ot_mta_mod_p_receiver, ot_mta_mod_p_sender,
    };
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes128Gcm, Nonce};
    use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
    use sha2::Sha256;

    fn make_ot_pair() -> (IknpSender, IknpReceiver) {
        let (bs, s) = BaseOtSender::start().unwrap();
        let mut d = [0u8; 16];
        fill_random(&mut d).unwrap();
        let (rk, rpts) = base_ot_receiver_respond(&s, d).unwrap();
        let sk = bs.finish(&rpts).unwrap();
        (
            IknpSender::from_base_receiver(rk),
            IknpReceiver::from_base_sender(sk),
        )
    }

    fn make_bool_cursors(count: usize) -> (BoolTripleCursor, BoolTripleCursor) {
        let (mut as_, mut br) = make_ot_pair();
        let (mut bs, mut ar) = make_ot_pair();
        let mut ua = vec![0u8; count];
        let mut va = vec![0u8; count];
        let mut ub = vec![0u8; count];
        let mut vb = vec![0u8; count];
        fill_random(&mut ua).unwrap();
        fill_random(&mut va).unwrap();
        fill_random(&mut ub).unwrap();
        fill_random(&mut vb).unwrap();
        let (m1, rb1) = br.extend(&vb, count * 8).unwrap();
        let sb1 = as_.process_matrix(&m1).unwrap();
        let (s1a, c1) = ot_bool_cross_sender(&ua, &sb1).unwrap();
        let s1b = ot_bool_cross_receiver(&vb, &c1, &rb1).unwrap();
        let (m2, rb2) = ar.extend(&va, count * 8).unwrap();
        let sb2 = bs.process_matrix(&m2).unwrap();
        let (s2b, c2) = ot_bool_cross_sender(&ub, &sb2).unwrap();
        let s2a = ot_bool_cross_receiver(&va, &c2, &rb2).unwrap();
        (
            BoolTripleCursor::new(assemble_bool_beaver_triples(&ua, &va, &s1a, &s2a).unwrap()),
            BoolTripleCursor::new(assemble_bool_beaver_triples(&ub, &vb, &s2b, &s1b).unwrap()),
        )
    }

    fn make_gf128_cursors(count: usize) -> (Gf128TripleCursor, Gf128TripleCursor) {
        let (mut as_, mut br) = make_ot_pair();
        let (mut bs, mut ar) = make_ot_pair();
        let mut ua = vec![[0u8; 16]; count];
        let mut va = vec![[0u8; 16]; count];
        let mut ub = vec![[0u8; 16]; count];
        let mut vb = vec![[0u8; 16]; count];
        for i in 0..count {
            fill_random(&mut ua[i]).unwrap();
            fill_random(&mut va[i]).unwrap();
            fill_random(&mut ub[i]).unwrap();
            fill_random(&mut vb[i]).unwrap();
        }
        let (m1, rb1) = br
            .extend(&gf128_pack_choice_bits(&vb), count * 128)
            .unwrap();
        let sb1 = as_.process_matrix(&m1).unwrap();
        let (s1a, c1) = ot_gf128_cross_sender(&ua, &sb1).unwrap();
        let s1b = ot_gf128_cross_receiver(&vb, &c1, &rb1).unwrap();
        let (m2, rb2) = ar
            .extend(&gf128_pack_choice_bits(&va), count * 128)
            .unwrap();
        let sb2 = bs.process_matrix(&m2).unwrap();
        let (s2b, c2) = ot_gf128_cross_sender(&ub, &sb2).unwrap();
        let s2a = ot_gf128_cross_receiver(&va, &c2, &rb2).unwrap();
        (
            Gf128TripleCursor::new(assemble_gf128_beaver_triples(&ua, &va, &s1a, &s2a).unwrap()),
            Gf128TripleCursor::new(assemble_gf128_beaver_triples(&ub, &vb, &s2b, &s1b).unwrap()),
        )
    }

    fn run_mta(
        xs: &[Fe25519],
        ys: &[Fe25519],
        sender: &mut IknpSender,
        receiver: &mut IknpReceiver,
    ) -> (Vec<Fe25519>, Vec<Fe25519>) {
        let (m, rb) = receiver
            .extend(&mta_pack_choice_bits(ys), ys.len() * 255)
            .unwrap();
        let sb = sender.process_matrix(&m).unwrap();
        let (a, cts) = ot_mta_mod_p_sender(xs, &sb).unwrap();
        let b = ot_mta_mod_p_receiver(ys, &cts, &rb).unwrap();
        (a, b)
    }

    #[test]
    fn interactive_2pc_x25519_and_a2b_match_rfc7748_byte_for_byte() {
        let (mut a_s, mut b_r) = make_ot_pair();
        let (mut b_s, mut a_r) = make_ot_pair();

        let mx1 = SplitMxX25519Share::generate().unwrap();
        let mx2 = SplitMxX25519Share::generate().unwrap();
        let server_u = SplitMxX25519Share::combine_to_x25519_public(
            &mx1.edwards_public_bytes(),
            &mx2.edwards_public_bytes(),
        )
        .unwrap();

        let mut client_sec_bytes = [0u8; 32];
        fill_random(&mut client_sec_bytes).unwrap();
        let client_sec = x25519_dalek::StaticSecret::from(client_sec_bytes);
        let client_pub = x25519_dalek::PublicKey::from(&client_sec);
        let expected_shared = client_sec
            .diffie_hellman(&x25519_dalek::PublicKey::from(server_u))
            .to_bytes();

        let (x1, y1) = mx1
            .compute_edwards_affine_share(client_pub.as_bytes())
            .unwrap();
        let (x2, y2) = mx2
            .compute_edwards_affine_share(client_pub.as_bytes())
            .unwrap();

        // Round 1: 3 parallel MtAs
        let (r1_a, r1_b) = run_mta(
            &[x1, y1, Fe25519::D.mul(x1).mul(y1)],
            &[x2, y2, x2.mul(y2)],
            &mut a_s,
            &mut b_r,
        );
        let (num_a, den_a) = x25519_combine_mta_to_num_den(PartyId::A, r1_a[0], r1_a[1], r1_a[2]);
        let (num_b, den_b) = x25519_combine_mta_to_num_den(PartyId::B, r1_b[0], r1_b[1], r1_b[2]);

        // Round 2: Beaver inversion of den = den_a + den_b
        let ra = Fe25519::random().unwrap();
        let rb = Fe25519::random().unwrap();
        let (m1a, m1b) = run_mta(&[ra], &[den_b], &mut a_s, &mut b_r);
        let (m2b, m2a) = run_mta(&[rb], &[den_a], &mut b_s, &mut a_r);
        let prod_a = ra.mul(den_a).add(m1a[0]).add(m2a[0]);
        let prod_b = rb.mul(den_b).add(m1b[0]).add(m2b[0]);
        let inv_prod = prod_a.add(prod_b).invert();
        let inv_a = ra.mul(inv_prod);
        let inv_b = rb.mul(inv_prod);

        // Round 3: u = num * inv
        let (f1a, f1b) = run_mta(&[num_a], &[inv_b], &mut a_s, &mut b_r);
        let (f2b, f2a) = run_mta(&[num_b], &[inv_a], &mut b_s, &mut a_r);
        let u_a = num_a.mul(inv_a).add(f1a[0]).add(f2a[0]);
        let u_b = num_b.mul(inv_b).add(f1b[0]).add(f2b[0]);

        assert_eq!(u_a.add(u_b).to_le_bytes(), expected_shared);

        // Now convert additive (u_a, u_b) mod p -> boolean XOR shares (z_a, z_b) in 2PC!
        let (mut ca, mut cb) = make_bool_cursors(GmwA2bModP25519::triples_needed());
        let (mut st_a, mut wa) = GmwA2bModP25519::start(PartyId::A, u_a, &mut ca).unwrap();
        let (mut st_b, mut wb) = GmwA2bModP25519::start(PartyId::B, u_b, &mut cb).unwrap();
        let (za, zb) = loop {
            match (
                st_a.advance(&wb, &mut ca).unwrap(),
                st_b.advance(&wa, &mut cb).unwrap(),
            ) {
                (Ok(a), Ok(b)) => break (a, b),
                (Err(na), Err(nb)) => {
                    wa = na;
                    wb = nb;
                }
                _ => panic!("party desync"),
            }
        };
        let mut combined = [0u8; 32];
        for i in 0..32 {
            combined[i] = za[i] ^ zb[i];
        }
        assert_eq!(combined, expected_shared);
    }

    #[test]
    fn interactive_2pc_aes128_gcm_and_ghash_match_standard_cipher() {
        let mut key_a = [0u8; 16];
        let mut key_b = [0u8; 16];
        let mut iv = [0u8; 12];
        fill_random(&mut key_a).unwrap();
        fill_random(&mut key_b).unwrap();
        fill_random(&mut iv).unwrap();
        let mut key = [0u8; 16];
        for i in 0..16 {
            key[i] = key_a[i] ^ key_b[i];
        }

        let aad = b"\x17\x03\x03\x00\x55";
        let plaintext = b"From: alice@gmail.com\r\nSubject: Split-MX 2PC\r\n\r\nReal dealerless interactive GMW!\r\n.\r\n";
        let cipher = Aes128Gcm::new(&key.into());
        let ct_and_tag = cipher
            .encrypt(
                &Nonce::from(iv),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .unwrap();
        let (ct, tag_slice) = ct_and_tag.split_at(ct_and_tag.len() - 16);
        let expected_tag: [u8; 16] = tag_slice.try_into().unwrap();

        let num_payload_blocks = ct.len().div_ceil(16);
        let total_aes_blocks = 2 + num_payload_blocks; // block 0 = 0^128 (H), block 1 = J0, 2.. = CTR
        let triples_needed = GmwAes128KeySchedule::triples_needed()
            + GmwAes128Blocks::triples_needed(total_aes_blocks)
            + 64;
        let (mut ca, mut cb) = make_bool_cursors(triples_needed);

        // 1. Interactive 2PC Key Schedule
        let (mut ksa, mut wa) = GmwAes128KeySchedule::start(PartyId::A, &key_a, &mut ca).unwrap();
        let (mut ksb, mut wb) = GmwAes128KeySchedule::start(PartyId::B, &key_b, &mut cb).unwrap();
        let (rka, rkb) = loop {
            match (
                ksa.advance(&wb, &mut ca).unwrap(),
                ksb.advance(&wa, &mut cb).unwrap(),
            ) {
                (Ok(a), Ok(b)) => break (a, b),
                (Err(na), Err(nb)) => {
                    wa = na;
                    wb = nb;
                }
                _ => panic!("desync"),
            }
        };

        // 2. Interactive 2PC Batched AES-128 (H, J0, and ALL CTR blocks in 40 RTTs total!)
        let mut pub_blocks = Vec::with_capacity(total_aes_blocks);
        pub_blocks.push([0u8; 16]);
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(&iv);
        j0[12..16].copy_from_slice(&1u32.to_be_bytes());
        pub_blocks.push(j0);
        for b in 0..num_payload_blocks {
            let mut ctr = [0u8; 16];
            ctr[..12].copy_from_slice(&iv);
            ctr[12..16].copy_from_slice(&((b as u32) + 2).to_be_bytes());
            pub_blocks.push(ctr);
        }

        let (mut ba, mut wa) =
            GmwAes128Blocks::start(PartyId::A, rka, &pub_blocks, &mut ca).unwrap();
        let (mut bb, mut wb) =
            GmwAes128Blocks::start(PartyId::B, rkb, &pub_blocks, &mut cb).unwrap();
        let (out_a, out_b) = loop {
            match (
                ba.advance(&wb, &mut ca).unwrap(),
                bb.advance(&wa, &mut cb).unwrap(),
            ) {
                (Ok(a), Ok(b)) => break (a, b),
                (Err(na), Err(nb)) => {
                    wa = na;
                    wb = nb;
                }
                _ => panic!("desync"),
            }
        };

        // 3. Interactive 2PC GHASH Tag Verification
        let ghash_blocks = GmwGhashTag::build_ghash_blocks(aad, ct).len();
        let (mut gca, mut gcb) = make_gf128_cursors(GmwGhashTag::triples_needed(ghash_blocks) + 2);
        let (mut ga, mut step_a) =
            GmwGhashTag::start(PartyId::A, out_a[0], out_a[1], aad, ct, &mut gca).unwrap();
        let (mut gb, mut step_b) =
            GmwGhashTag::start(PartyId::B, out_b[0], out_b[1], aad, ct, &mut gcb).unwrap();
        let (tag_a, tag_b) = loop {
            match (step_a, step_b) {
                (Ok(a), Ok(b)) => break (a, b),
                (Err(wa), Err(wb)) => {
                    step_a = ga.advance(&wb, &mut gca).unwrap();
                    step_b = gb.advance(&wa, &mut gcb).unwrap();
                }
                _ => panic!("desync"),
            }
        };
        GmwGhashTag::verify_opened_tag(&tag_a, &tag_b, &expected_tag).unwrap();

        // 4. Verify XOR shares recover exact plaintext AND 1-bit EOD detector returns 1!
        let mut share_a = Vec::with_capacity(ct.len());
        let mut share_b = Vec::with_capacity(ct.len());
        for (i, &c) in ct.iter().enumerate() {
            let blk = 2 + (i / 16);
            let off = i % 16;
            share_a.push(c ^ out_a[blk][off]);
            share_b.push(out_b[blk][off]);
        }
        let recovered: Vec<u8> = share_a
            .iter()
            .zip(share_b.iter())
            .map(|(a, b)| a ^ b)
            .collect();
        assert_eq!(recovered, plaintext);

        let tail_a: [u8; 5] = share_a[share_a.len() - 5..].try_into().unwrap();
        let tail_b: [u8; 5] = share_b[share_b.len() - 5..].try_into().unwrap();
        let (mut ea, mut wa) = GmwEodDetector::start(PartyId::A, &tail_a, &mut ca).unwrap();
        let (mut eb, mut wb) = GmwEodDetector::start(PartyId::B, &tail_b, &mut cb).unwrap();
        let (ba_bit, bb_bit) = loop {
            match (
                ea.advance(&wb, &mut ca).unwrap(),
                eb.advance(&wa, &mut cb).unwrap(),
            ) {
                (Ok(a), Ok(b)) => break (a, b),
                (Err(na), Err(nb)) => {
                    wa = na;
                    wb = nb;
                }
                _ => panic!("desync"),
            }
        };
        assert_eq!(ba_bit ^ bb_bit, 1);
    }

    #[test]
    fn interactive_2pc_sha256_and_hmac_match_standard_sha2() {
        let mut key_a = [0u8; 32];
        let mut key_b = [0u8; 32];
        fill_random(&mut key_a).unwrap();
        fill_random(&mut key_b).unwrap();
        let mut key = [0u8; 32];
        for i in 0..32 {
            key[i] = key_a[i] ^ key_b[i];
        }

        let payload = build_tls13_hkdf_expand_payload(b"key", b"", 16);
        let mut mac = <Hmac<Sha256> as HmacKeyInit>::new_from_slice(&key).unwrap();
        mac.update(&payload);
        let expected: [u8; 32] = mac.finalize().into_bytes().into();

        let (mut ca, mut cb) = make_bool_cursors(GmwSha256Compress::triples_needed(2) * 3);

        let run_sha = |ha: &[[u8; 32]],
                       ba: &[[u8; 64]],
                       hb: &[[u8; 32]],
                       bb: &[[u8; 64]],
                       ca: &mut BoolTripleCursor,
                       cb: &mut BoolTripleCursor| {
            let (mut sa, mut wa) = GmwSha256Compress::start(PartyId::A, ha, ba, ca).unwrap();
            let (mut sb, mut wb) = GmwSha256Compress::start(PartyId::B, hb, bb, cb).unwrap();
            loop {
                match (sa.advance(&wb, ca).unwrap(), sb.advance(&wa, cb).unwrap()) {
                    (Ok(a), Ok(b)) => return (a, b),
                    (Err(na), Err(nb)) => {
                        wa = na;
                        wb = nb;
                    }
                    _ => panic!("sha desync"),
                }
            }
        };

        // Step 1: Compress ipad and opad blocks in parallel (2 blocks)!
        let iv_a = sha256_iv_share(PartyId::A);
        let iv_b = sha256_iv_share(PartyId::B);
        let ipad_a = hmac_key_pad_block(PartyId::A, &key_a, 0x36);
        let ipad_b = hmac_key_pad_block(PartyId::B, &key_b, 0x36);
        let opad_a = hmac_key_pad_block(PartyId::A, &key_a, 0x5c);
        let opad_b = hmac_key_pad_block(PartyId::B, &key_b, 0x5c);
        let (st1_a, st1_b) = run_sha(
            &[iv_a, iv_a],
            &[ipad_a, opad_a],
            &[iv_b, iv_b],
            &[ipad_b, opad_b],
            &mut ca,
            &mut cb,
        );

        // Step 2: Inner payload block (public payload XORed into Party A only)
        let pay_b = vec![0u8; payload.len()];
        let blk_in_a = hmac_second_block(PartyId::A, &payload).unwrap();
        let blk_in_b = hmac_second_block(PartyId::B, &pay_b).unwrap();
        let (in_a, in_b) = run_sha(
            &[st1_a[0]],
            &[blk_in_a],
            &[st1_b[0]],
            &[blk_in_b],
            &mut ca,
            &mut cb,
        );

        // Step 3: Outer hash of inner digest!
        let blk_out_a = hmac_second_block(PartyId::A, &in_a[0]).unwrap();
        let blk_out_b = hmac_second_block(PartyId::B, &in_b[0]).unwrap();
        let (out_a, out_b) = run_sha(
            &[st1_a[1]],
            &[blk_out_a],
            &[st1_b[1]],
            &[blk_out_b],
            &mut ca,
            &mut cb,
        );

        let mut got = [0u8; 32];
        for i in 0..32 {
            got[i] = out_a[0][i] ^ out_b[0][i];
        }
        assert_eq!(got, expected);
    }

    #[test]
    fn split_mx_x25519_share_clamping_preserves_multiple_of_8_and_cancels_torsion() {
        for _ in 0..100 {
            let share = SplitMxX25519Share::generate().unwrap();
            let raw = share.scalar.to_bytes();
            assert_eq!(
                raw[0] & 7,
                0,
                "X25519 share scalar must remain an exact multiple of 8 after Scalar::from_bytes_mod_order"
            );
            assert!(
                raw[31] <= 0x0f,
                "X25519 share scalar must stay strictly below 2^252 < l"
            );
            assert!(share.pub_edwards.is_torsion_free());
        }
        // Verify a pair of shares produces a valid torsion-free X25519 combined public key.
        let s1 = SplitMxX25519Share::generate().unwrap();
        let s2 = SplitMxX25519Share::generate().unwrap();
        let combined = SplitMxX25519Share::combine_to_x25519_public(
            &s1.edwards_public_bytes(),
            &s2.edwards_public_bytes(),
        )
        .unwrap();
        assert_ne!(combined, [0u8; 32]);
    }
}
