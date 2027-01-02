//! Interactive two-party MPC primitives for Split-MX TLS 1.3:
//! - RFC 8446 server CertificateVerify / HKDF label helpers
//! - Constant-time GF(2^128) batched Beaver GHASH tag verification
//! - 2PC RFC 7748 X25519 via Twisted Edwards additive shares + F_p MtA
//!
//! Every protocol here runs as two strictly separate party states (`PartyId::A`
//! on `mx-1` and `PartyId::B` on `mx-2`). Neither party ever learns the peer's
//! secret shares, the ECDHE shared secret, the TLS 1.3 application key, or
//! email plaintext.

use alloc::vec::Vec;

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::montgomery::MontgomeryPoint;
use curve25519_dalek::scalar::Scalar;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::split_mx_ot::{Fe25519, Gf128BeaverTripleShare};
use crate::{CoreError, fill_random};

/// Standard SHA-256 initial hash value (FIPS 180-4).
pub const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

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
// Per-Party GF(2^128) Beaver Triple Cursor (never shared between parties)
// ----------------------------------------------------------------------------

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
// Interactive Batched 2PC GHASH in GF(2^128) (O(log2(m)) RTTs)
// ----------------------------------------------------------------------------

fn xor16(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = a[i] ^ b[i];
    }
    out
}

/// Linear squaring in `GF(2^128)`: `(a ^ b)^2 == a^2 ^ b^2` (zero communication).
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
        let mut len = 1usize;
        let mut total = 0usize;
        while len < num_ghash_blocks {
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
        let p = self.powers.len();
        let high = m.min(2 * p - 1);
        let count = high - p;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::split_mx_ot::{
        BaseOtSender, IknpReceiver, IknpSender, assemble_gf128_beaver_triples,
        base_ot_receiver_respond, gf128_pack_choice_bits, mta_pack_choice_bits,
        ot_gf128_cross_receiver, ot_gf128_cross_sender, ot_mta_mod_p_receiver, ot_mta_mod_p_sender,
    };
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::aes::Aes128;
    use aes_gcm::aes::cipher::BlockCipherEncrypt;
    use aes_gcm::{Aes128Gcm, Nonce};
    use alloc::vec;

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
    fn interactive_2pc_x25519_matches_rfc7748_byte_for_byte() {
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
    }

    #[test]
    fn interactive_2pc_ghash_matches_standard_aes128_gcm_tag() {
        let mut key = [0u8; 16];
        let mut iv = [0u8; 12];
        fill_random(&mut key).unwrap();
        fill_random(&mut iv).unwrap();

        let aad = b"\x17\x03\x03\x00\x55";
        let plaintext =
            b"From: alice@gmail.com\r\nSubject: Split-MX 2PC\r\n\r\nGF128 GHASH check!\r\n.\r\n";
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

        // Compute H = AES_K(0^128) and J0 = AES_K(iv || 1) then XOR-split into shares.
        let aes = Aes128::new(&key.into());
        let mut h_blk = [0u8; 16].into();
        aes.encrypt_block(&mut h_blk);
        let mut j0_in = [0u8; 16];
        j0_in[..12].copy_from_slice(&iv);
        j0_in[12..16].copy_from_slice(&1u32.to_be_bytes());
        let mut j0_blk = j0_in.into();
        aes.encrypt_block(&mut j0_blk);

        let mut h_a = [0u8; 16];
        let mut j0_a = [0u8; 16];
        fill_random(&mut h_a).unwrap();
        fill_random(&mut j0_a).unwrap();
        let h_b = xor16(&h_a, h_blk.as_ref());
        let j0_b = xor16(&j0_a, j0_blk.as_ref());

        let ghash_blocks = GmwGhashTag::build_ghash_blocks(aad, ct).len();
        let (mut gca, mut gcb) = make_gf128_cursors(GmwGhashTag::triples_needed(ghash_blocks) + 2);
        let (mut ga, mut step_a) =
            GmwGhashTag::start(PartyId::A, h_a, j0_a, aad, ct, &mut gca).unwrap();
        let (mut gb, mut step_b) =
            GmwGhashTag::start(PartyId::B, h_b, j0_b, aad, ct, &mut gcb).unwrap();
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
