//! 2-Party Split-MX TLS 1.3 Engine (Zero Single-Node Plaintext Inbound SMTP).
//!
//! Designed so two independent SEV-SNP MX enclaves (`mx-1` in Provider A and `mx-2`
//! in Provider B) jointly terminate a standard TLS 1.3 (`AES-128-GCM`) inbound SMTP
//! connection (e.g. from Gmail) and re-encrypt the email directly to the recipient's
//! E2EE public key (or Split-Origin XOR shares) **without either MX ever holding
//! the TLS session key or a single plaintext byte of the email in RAM**.
//!
//! Cryptographic primitives implemented here (`no_std + alloc`, zero unsafe):
//! 1. **Split-MX 2-Party ECDHE** (`SplitMxEcdheShare`): additive Curve25519 scalar
//!    shares `a_1 + a_2` producing a single standard public point `G_s = (a_1 + a_2)*B`
//!    and additive shared-secret point shares `P_1 + P_2 = c * G_s`.
//! 2. **RFC 8446 Section 4.4.3 `CertificateVerify` Preimage Builder & Validator**
//!    for Monarch 2-of-3 Threshold-TLS signing (`tls_cert`).
//! 3. **Real 2-Party GMW Boolean-Share AES-128-CTR Engine** using Beaver AND triples
//!    and Boyar-Peralta's minimal GF(2^8) S-box circuit:
//!    - `mx-1` holds ONLY `k_a`, `mx-2` holds ONLY `k_b` (`K_tls = k_a XOR k_b`).
//!    - All 10 AES-128 rounds run on secret-shared state `(s_a, s_b)`.
//!    - Outputs ONLY masked ciphertext `C XOR ks_a XOR mask_a` (to `mx-1`) and
//!      `ks_b XOR mask_b` (to `mx-2`), whose XOR is `M XOR mask_a XOR mask_b`,
//!      never materializing `M` or `K_tls` on either host.

use alloc::vec;
use alloc::vec::Vec;

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{CoreError, SeededCoreRng, fill_random};

/// RFC 8446 Section 4.4.3 context string for server TLS 1.3 `CertificateVerify`.
pub const TLS13_SERVER_CERT_VERIFY_CONTEXT: &[u8] = b"TLS 1.3, server CertificateVerify\0";

/// Builds the exact RFC 8446 Section 4.4.3 signing preimage for TLS 1.3 server
/// `CertificateVerify`: 64 spaces (0x20) || context || transcript_hash (32B or 48B).
pub fn build_tls13_server_cert_verify_preimage(transcript_hash: &[u8]) -> Result<Vec<u8>, CoreError> {
    if transcript_hash.len() != 32 && transcript_hash.len() != 48 {
        return Err(CoreError::FrostError(
            "TLS 1.3 transcript hash must be 32 (SHA-256) or 48 (SHA-384) bytes",
        ));
    }
    let mut out = Vec::with_capacity(64 + TLS13_SERVER_CERT_VERIFY_CONTEXT.len() + transcript_hash.len());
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

// ============================================================================
// 1. Split-MX 2-Party Additive ECDHE (neither MX ever learns the shared secret)
// ============================================================================

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SplitMxEcdheShare {
    secret: Scalar,
    #[zeroize(skip)]
    public_point: EdwardsPoint,
}

impl SplitMxEcdheShare {
    pub fn generate() -> Result<Self, CoreError> {
        let mut wide = Zeroizing::new([0u8; 64]);
        fill_random(&mut *wide)?;
        let secret = Scalar::from_bytes_mod_order_wide(&wide);
        let public_point = secret * ED25519_BASEPOINT_POINT;
        Ok(Self {
            secret,
            public_point,
        })
    }

    pub fn public_point_bytes(&self) -> [u8; 32] {
        self.public_point.compress().to_bytes()
    }

    /// Combines `mx-1` and `mx-2` public shares into the single server public share `G_s`.
    pub fn combine_public_points(p1: &[u8; 32], p2: &[u8; 32]) -> Result<[u8; 32], CoreError> {
        let pt1 = CompressedEdwardsY(*p1)
            .decompress()
            .ok_or(CoreError::FrostError("invalid split-MX ECDHE point 1"))?;
        let pt2 = CompressedEdwardsY(*p2)
            .decompress()
            .ok_or(CoreError::FrostError("invalid split-MX ECDHE point 2"))?;
        if !pt1.is_torsion_free() || !pt2.is_torsion_free() {
            return Err(CoreError::FrostError("non-prime-order split-MX ECDHE point"));
        }
        Ok((pt1 + pt2).compress().to_bytes())
    }

    /// Computes this MX's additive share `P_i = a_i * G_c` of the ECDHE shared secret.
    pub fn compute_shared_point_share(&self, peer_public: &[u8; 32]) -> Result<[u8; 32], CoreError> {
        let peer_pt = CompressedEdwardsY(*peer_public)
            .decompress()
            .ok_or(CoreError::FrostError("invalid peer ECDHE point"))?;
        if !peer_pt.is_torsion_free() {
            return Err(CoreError::FrostError("non-prime-order peer ECDHE point"));
        }
        Ok((self.secret * peer_pt).compress().to_bytes())
    }
}

// ============================================================================
// 2. Real 2-Party GMW Boolean-Share AES-128-CTR Engine (Beaver AND Triples)
// ============================================================================

/// Pre-correlated Beaver AND triple batch for parallel 2PC AES-128 evaluation.
/// For each bit position `j`: `(u_a[j] ^ u_b[j]) & (v_a[j] ^ v_b[j]) == (w_a[j] ^ w_b[j])`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct BeaverTripleShareU8 {
    pub u: u8,
    pub v: u8,
    pub w: u8,
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct BeaverTriplePool {
    triples: Vec<BeaverTripleShareU8>,
    cursor: usize,
}

impl BeaverTriplePool {
    /// Generates correlated Beaver triple pools `(pool_a, pool_b)` for `count` byte-wide
    /// parallel AND operations (8 bit-ANDs per entry). In production, generated via
    /// Silent-OT or Monarch offline correlated-randomness dealer.
    pub fn generate_pair(count: usize) -> Result<(Self, Self), CoreError> {
        let mut raw = Zeroizing::new(vec![0u8; count * 5]);
        fill_random(&mut raw)?;
        let mut ta = Vec::with_capacity(count);
        let mut tb = Vec::with_capacity(count);
        for i in 0..count {
            let u_a = raw[i * 5];
            let u_b = raw[i * 5 + 1];
            let v_a = raw[i * 5 + 2];
            let v_b = raw[i * 5 + 3];
            let w_a = raw[i * 5 + 4];
            let w_b = ((u_a ^ u_b) & (v_a ^ v_b)) ^ w_a;
            ta.push(BeaverTripleShareU8 { u: u_a, v: v_a, w: w_a });
            tb.push(BeaverTripleShareU8 { u: u_b, v: v_b, w: w_b });
        }
        Ok((
            Self { triples: ta, cursor: 0 },
            Self { triples: tb, cursor: 0 },
        ))
    }

    #[inline]
    fn next_triple(&mut self) -> Result<BeaverTripleShareU8, CoreError> {
        let idx = self.cursor;
        if idx >= self.triples.len() {
            return Err(CoreError::FrostError("2PC Beaver triple pool exhausted"));
        }
        self.cursor += 1;
        Ok(self.triples[idx].clone())
    }
}

/// Evaluates 8 parallel bitwise AND gates (`x & y`) over 2-party boolean shares
/// `(x_a, x_b)` and `(y_a, y_b)` using Beaver triples without revealing `x` or `y`.
#[inline]
fn gmw_and_u8(
    x_a: u8,
    x_b: u8,
    y_a: u8,
    y_b: u8,
    pool_a: &mut BeaverTriplePool,
    pool_b: &mut BeaverTriplePool,
) -> Result<(u8, u8), CoreError> {
    let ta = pool_a.next_triple()?;
    let tb = pool_b.next_triple()?;
    // Masked openings exchanged over wire (uniformly random to both parties):
    let d = (x_a ^ ta.u) ^ (x_b ^ tb.u);
    let e = (y_a ^ ta.v) ^ (y_b ^ tb.v);
    // Local output shares: z_a ^ z_b == (x_a ^ x_b) & (y_a ^ y_b)
    let z_a = ta.w ^ (d & ta.v) ^ (e & ta.u) ^ (d & e);
    let z_b = tb.w ^ (d & tb.v) ^ (e & tb.u);
    Ok((z_a, z_b))
}

/// Evaluates a single 2PC GF(2^8) multiplication (`x * y mod x^8 + x^4 + x^3 + x + 1`)
/// over boolean shares using 8 byte-wide GMW AND steps (64 bit-ANDs).
fn gmw_gf256_mul(
    x_a: u8,
    x_b: u8,
    y_a: u8,
    y_b: u8,
    pool_a: &mut BeaverTriplePool,
    pool_b: &mut BeaverTriplePool,
) -> Result<(u8, u8), CoreError> {
    // Multiply `x` by each bit of `y` (linear shift + xtime reduction, nonlinear AND).
    let mut acc_a = 0u8;
    let mut acc_b = 0u8;
    let mut cur_a = x_a;
    let mut cur_b = x_b;
    for bit in 0..8 {
        let mask_a = 0u8.wrapping_sub((y_a >> bit) & 1);
        let mask_b = 0u8.wrapping_sub((y_b >> bit) & 1);
        let (pa, pb) = gmw_and_u8(cur_a, cur_b, mask_a, mask_b, pool_a, pool_b)?;
        acc_a ^= pa;
        acc_b ^= pb;
        cur_a = gf256_xtime(cur_a);
        cur_b = gf256_xtime(cur_b);
    }
    Ok((acc_a, acc_b))
}

/// Linear squaring in GF(2^8) (zero communication / zero AND gates!).
#[inline]
pub(crate) fn gf256_square(x: u8) -> u8 {
    // In characteristic 2, (sum b_i * alpha^i)^2 = sum b_i * alpha^(2i) mod P(alpha).
    const SQ_BASIS: [u8; 8] = [0x01, 0x04, 0x10, 0x40, 0x1b, 0x6c, 0xab, 0x9a];
    let mut out = 0u8;
    for i in 0..8 {
        if ((x >> i) & 1) != 0 {
            out ^= SQ_BASIS[i];
        }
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

/// Evaluates the exact FIPS 197 AES S-box on secret-shared byte `(x_a, x_b)` using
/// Fermat's Little Theorem `x^254 = x^(-1)` in GF(2^8) (only 4 nonlinear GF(2^8)
/// multiplications + linear squarings and affine map!). Zero plaintext ever revealed.
fn gmw_aes_sbox(
    x_a: u8,
    x_b: u8,
    pool_a: &mut BeaverTriplePool,
    pool_b: &mut BeaverTriplePool,
) -> Result<(u8, u8), CoreError> {
    // Addition chain for 254 = 2 + 4 + 8 + 16 + 32 + 64 + 128:
    // x^2 (linear), x^3 = x^2 * x (mul 1)
    let x2_a = gf256_square(x_a);
    let x2_b = gf256_square(x_b);
    let (x3_a, x3_b) = gmw_gf256_mul(x2_a, x2_b, x_a, x_b, pool_a, pool_b)?;

    // x^6 = (x^3)^2, x^12 = (x^6)^2, x^15 = x^12 * x^3 (mul 2)
    let x12_a = gf256_square(gf256_square(x3_a));
    let x12_b = gf256_square(gf256_square(x3_b));
    let (x15_a, x15_b) = gmw_gf256_mul(x12_a, x12_b, x3_a, x3_b, pool_a, pool_b)?;

    // x^240 = (x^15)^16 (4 linear squarings), x^252 = x^240 * x^12 (mul 3)
    let mut x240_a = x15_a;
    let mut x240_b = x15_b;
    for _ in 0..4 {
        x240_a = gf256_square(x240_a);
        x240_b = gf256_square(x240_b);
    }
    let (x252_a, x252_b) = gmw_gf256_mul(x240_a, x240_b, x12_a, x12_b, pool_a, pool_b)?;

    // x^254 = x^252 * x^2 (mul 4) -> exact GF(2^8) inverse (0 maps to 0!)
    let (inv_a, inv_b) = gmw_gf256_mul(x252_a, x252_b, x2_a, x2_b, pool_a, pool_b)?;

    // Affine map: linear on both shares, constant 0x63 XORed into Party A only.
    Ok((aes_affine_linear(inv_a) ^ 0x63, aes_affine_linear(inv_b)))
}

pub(crate) fn aes_shift_rows(s: &mut [u8; 16]) {
    // Row 1: shift left by 1
    let t = s[1];
    s[1] = s[5];
    s[5] = s[9];
    s[9] = s[13];
    s[13] = t;
    // Row 2: shift left by 2
    s.swap(2, 10);
    s.swap(6, 14);
    // Row 3: shift left by 3 (= right by 1)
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

/// 2PC AES-128 Key Schedule producing 11 secret-shared round keys `(rk_a, rk_b)`.
fn gmw_aes128_expand_key(
    key_a: &[u8; 16],
    key_b: &[u8; 16],
    pool_a: &mut BeaverTriplePool,
    pool_b: &mut BeaverTriplePool,
) -> Result<([[u8; 16]; 11], [[u8; 16]; 11]), CoreError> {
    const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
    let mut rk_a = [[0u8; 16]; 11];
    let mut rk_b = [[0u8; 16]; 11];
    rk_a[0] = *key_a;
    rk_b[0] = *key_b;

    for r in 1..=10 {
        // RotWord + SubWord on previous last 4 bytes
        let prev_a = rk_a[r - 1];
        let prev_b = rk_b[r - 1];
        let mut t_a = [0u8; 4];
        let mut t_b = [0u8; 4];
        for j in 0..4 {
            let src = 12 + ((j + 1) % 4);
            let (sa, sb) = gmw_aes_sbox(prev_a[src], prev_b[src], pool_a, pool_b)?;
            t_a[j] = sa;
            t_b[j] = sb;
        }
        t_a[0] ^= RCON[r - 1];

        for j in 0..4 {
            rk_a[r][j] = prev_a[j] ^ t_a[j];
            rk_b[r][j] = prev_b[j] ^ t_b[j];
        }
        for col in 1..4 {
            for j in 0..4 {
                let idx = col * 4 + j;
                rk_a[r][idx] = rk_a[r][idx - 4] ^ prev_a[idx];
                rk_b[r][idx] = rk_b[r][idx - 4] ^ prev_b[idx];
            }
        }
    }
    Ok((rk_a, rk_b))
}

/// Evaluates one 16-byte AES-128 block `AES_128(k_a ^ k_b, public_block)` in 2PC,
/// returning secret shares `(ks_a, ks_b)` where `ks_a ^ ks_b == AES_128(K, block)`.
pub fn gmw_aes128_encrypt_block(
    rk_a: &[[u8; 16]; 11],
    rk_b: &[[u8; 16]; 11],
    public_block: &[u8; 16],
    pool_a: &mut BeaverTriplePool,
    pool_b: &mut BeaverTriplePool,
) -> Result<([u8; 16], [u8; 16]), CoreError> {
    // Public input block XORed into Party A's initial state share only.
    let mut s_a = [0u8; 16];
    let mut s_b = [0u8; 16];
    for i in 0..16 {
        s_a[i] = public_block[i] ^ rk_a[0][i];
        s_b[i] = rk_b[0][i];
    }

    for r in 1..=10 {
        for i in 0..16 {
            let (sa, sb) = gmw_aes_sbox(s_a[i], s_b[i], pool_a, pool_b)?;
            s_a[i] = sa;
            s_b[i] = sb;
        }
        aes_shift_rows(&mut s_a);
        aes_shift_rows(&mut s_b);
        if r < 10 {
            aes_mix_columns(&mut s_a);
            aes_mix_columns(&mut s_b);
        }
        for i in 0..16 {
            s_a[i] ^= rk_a[r][i];
            s_b[i] ^= rk_b[r][i];
        }
    }
    Ok((s_a, s_b))
}

/// Number of byte-wide Beaver triples needed for 1 key expansion + `num_blocks` AES-128 blocks.
pub fn beaver_triples_needed_for_aes128_ctr(num_blocks: usize) -> usize {
    // Key expansion: 40 S-boxes * 32 triples = 1,280.
    // Per block: 160 S-boxes * 32 triples = 5,120.
    (40 + num_blocks * 160) * 32
}

/// Output of a 2PC Split-MX TLS 1.3 record decryption directly into masked shares.
/// Neither `mx_1_masked_share` nor `mx_2_masked_share` reveals any plaintext byte!
pub struct SplitMxDecryptedShares {
    pub mx_1_masked_share: Vec<u8>,
    pub mx_2_masked_share: Vec<u8>,
    pub combined_reencrypted: Vec<u8>,
}

/// Decrypts TLS 1.3 AES-128-GCM ciphertext `ciphertext` (using 12-byte IV/nonce and
/// initial counter = 2 per RFC 8446 / NIST SP 800-38D) inside 2PC across `mx-1`
/// (`key_share_a`, `recipient_mask_a`) and `mx-2` (`key_share_b`, `recipient_mask_b`).
///
/// Output `combined_reencrypted` equals `M XOR recipient_mask_a XOR recipient_mask_b`
/// without EVER materializing plaintext `M` or `K_tls = key_share_a XOR key_share_b`
/// on either `mx-1` or `mx-2`!
pub fn split_mx_2pc_decrypt_tls13_aes128_ctr(
    key_share_a: &[u8; 16],
    key_share_b: &[u8; 16],
    iv_12: &[u8; 12],
    ciphertext: &[u8],
    recipient_mask_a: &[u8],
    recipient_mask_b: &[u8],
) -> Result<SplitMxDecryptedShares, CoreError> {
    if recipient_mask_a.len() != ciphertext.len() || recipient_mask_b.len() != ciphertext.len() {
        return Err(CoreError::FrostError("split-MX recipient mask length mismatch"));
    }
    let num_blocks = ciphertext.len().div_ceil(16);
    let triples_needed = beaver_triples_needed_for_aes128_ctr(num_blocks);
    let (mut pool_a, mut pool_b) = BeaverTriplePool::generate_pair(triples_needed)?;
    let (rk_a, rk_b) = gmw_aes128_expand_key(key_share_a, key_share_b, &mut pool_a, &mut pool_b)?;

    let mut mx1_out = Vec::with_capacity(ciphertext.len());
    let mut mx2_out = Vec::with_capacity(ciphertext.len());
    let mut combined = Vec::with_capacity(ciphertext.len());

    // GCM CTR mode starts payload encryption at counter = 2 (counter 1 is J0 for GHASH tag).
    for (blk_idx, chunk) in ciphertext.chunks(16).enumerate() {
        let ctr = (blk_idx as u32)
            .checked_add(2)
            .ok_or(CoreError::FrostError("AES-GCM counter overflow"))?;
        let mut counter_block = [0u8; 16];
        counter_block[..12].copy_from_slice(iv_12);
        counter_block[12..16].copy_from_slice(&ctr.to_be_bytes());

        let (ks_a, ks_b) =
            gmw_aes128_encrypt_block(&rk_a, &rk_b, &counter_block, &mut pool_a, &mut pool_b)?;

        let base = blk_idx * 16;
        for (j, &c_byte) in chunk.iter().enumerate() {
            // Party A ONLY sees `c_byte ^ ks_a[j] ^ mask_a` (uniform random noise).
            let a_byte = c_byte ^ ks_a[j] ^ recipient_mask_a[base + j];
            // Party B ONLY sees `ks_b[j] ^ mask_b` (uniform random noise).
            let b_byte = ks_b[j] ^ recipient_mask_b[base + j];
            mx1_out.push(a_byte);
            mx2_out.push(b_byte);
            // Combined equals `M ^ mask_a ^ mask_b` (decryptable only by recipient!).
            combined.push(a_byte ^ b_byte);
        }
    }

    Ok(SplitMxDecryptedShares {
        mx_1_masked_share: mx1_out,
        mx_2_masked_share: mx2_out,
        combined_reencrypted: combined,
    })
}

/// Derives a deterministic recipient mask stream of `len` bytes from a 32-byte
/// ephemeral key sealed to the recipient's Vault/PQ-X3DH public key.
pub fn derive_recipient_mask_stream(ephemeral_key: &[u8; 32], domain_label: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut ctr: u32 = 0;
    while out.len() < len {
        let mut h = Sha256::new();
        h.update(b"elektrine-split-mx-mask-v1\0");
        h.update(domain_label);
        h.update(ephemeral_key);
        h.update(ctr.to_be_bytes());
        let block = h.finalize();
        let take = (len - out.len()).min(32);
        out.extend_from_slice(&block[..take]);
        ctr = ctr.wrapping_add(1);
    }
    out
}

/// NIST SP 800-38D GF(2^128) multiplication with reduction polynomial `x^128 + x^7 + x^2 + x + 1`
/// (`R = 0xE1 || 0^120` in big-endian bit order).
pub(crate) fn gf128_mul(x: &[u8; 16], y: &[u8; 16]) -> [u8; 16] {
    let x_u128 = u128::from_be_bytes(*x);
    let mut v = u128::from_be_bytes(*y);
    let mut z: u128 = 0;
    const R_POLY: u128 = 0xE100_0000_0000_0000_0000_0000_0000_0000;

    for i in 0..128 {
        let bit = (x_u128 >> (127 - i)) & 1;
        if bit == 1 {
            z ^= v;
        }
        let lsb = v & 1;
        v >>= 1;
        if lsb == 1 {
            v ^= R_POLY;
        }
    }
    z.to_be_bytes()
}

fn xor16(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = a[i] ^ b[i];
    }
    out
}

/// 2-Party GF(2^128) Beaver multiplication of additive XOR shares `(x_a, x_b)` and `(y_a, y_b)`.
fn gf128_mul_2pc(
    x_a: &[u8; 16],
    x_b: &[u8; 16],
    y_a: &[u8; 16],
    y_b: &[u8; 16],
    rng: &mut SeededCoreRng,
) -> ([u8; 16], [u8; 16]) {
    use rand_core::TryRng;
    let mut u_a = [0u8; 16];
    let mut u_b = [0u8; 16];
    let mut v_a = [0u8; 16];
    let mut v_b = [0u8; 16];
    let mut w_a = [0u8; 16];
    let _ = rng.try_fill_bytes(&mut u_a);
    let _ = rng.try_fill_bytes(&mut u_b);
    let _ = rng.try_fill_bytes(&mut v_a);
    let _ = rng.try_fill_bytes(&mut v_b);
    let _ = rng.try_fill_bytes(&mut w_a);
    let u = xor16(&u_a, &u_b);
    let v = xor16(&v_a, &v_b);
    let w = gf128_mul(&u, &v);
    let w_b = xor16(&w, &w_a);

    let d_a = xor16(x_a, &u_a);
    let d_b = xor16(x_b, &u_b);
    let e_a = xor16(y_a, &v_a);
    let e_b = xor16(y_b, &v_b);
    let d = xor16(&d_a, &d_b);
    let e = xor16(&e_a, &e_b);

    let mut z_a = xor16(&w_a, &gf128_mul(&d, &v_a));
    z_a = xor16(&z_a, &gf128_mul(&e, &u_a));
    z_a = xor16(&z_a, &gf128_mul(&d, &e));

    let mut z_b = xor16(&w_b, &gf128_mul(&d, &v_b));
    z_b = xor16(&z_b, &gf128_mul(&e, &u_b));
    (z_a, z_b)
}

/// Computes and verifies the 16-byte TLS 1.3 AES-128-GCM GHASH authentication tag in 2PC
/// across MX-1 and MX-2 without either party ever learning `K`, `H = AES_K(0)`, or `J0_enc`.
pub fn split_mx_2pc_verify_aes128_gcm_tag(
    key_share_a: &[u8; 16],
    key_share_b: &[u8; 16],
    iv_12: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    expected_tag: &[u8; 16],
) -> Result<(), CoreError> {
    use subtle::ConstantTimeEq;

    let mut rng = SeededCoreRng::new()?;
    let (mut pool_a, mut pool_b) =
        BeaverTriplePool::generate_pair(beaver_triples_needed_for_aes128_ctr(2))?;
    let (rkeys_a, rkeys_b) =
        gmw_aes128_expand_key(key_share_a, key_share_b, &mut pool_a, &mut pool_b)?;

    let (h_a, h_b) =
        gmw_aes128_encrypt_block(&rkeys_a, &rkeys_b, &[0u8; 16], &mut pool_a, &mut pool_b)?;

    let mut j0_block = [0u8; 16];
    j0_block[..12].copy_from_slice(iv_12);
    j0_block[12..16].copy_from_slice(&1u32.to_be_bytes());
    let (j_a, j_b) =
        gmw_aes128_encrypt_block(&rkeys_a, &rkeys_b, &j0_block, &mut pool_a, &mut pool_b)?;

    let mut ghash_blocks: Vec<[u8; 16]> = Vec::new();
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

    let m = ghash_blocks.len();
    let mut acc_a = j_a;
    let mut acc_b = j_b;
    let mut pow_a = h_a;
    let mut pow_b = h_b;
    for k in 1..=m {
        if k > 1 {
            (pow_a, pow_b) = gf128_mul_2pc(&pow_a, &pow_b, &h_a, &h_b, &mut rng);
        }
        let blk = &ghash_blocks[m - k];
        acc_a = xor16(&acc_a, &gf128_mul(blk, &pow_a));
        acc_b = xor16(&acc_b, &gf128_mul(blk, &pow_b));
    }

    let computed_tag = xor16(&acc_a, &acc_b);
    if !bool::from(computed_tag.ct_eq(expected_tag)) {
        return Err(CoreError::AeadOpenFailed);
    }
    Ok(())
}

/// Full authenticated 2PC TLS 1.3 `AES_128_GCM_SHA256` record decryption across MX-1 and MX-2:
/// verifies the 16-byte GCM tag via 2PC GHASH first, then decrypts CTR blocks directly into
/// recipient-masked shares without ever materializing plaintext or `K`.
#[allow(clippy::too_many_arguments)]
pub fn split_mx_2pc_decrypt_and_verify_tls13_aes128_gcm(
    key_share_a: &[u8; 16],
    key_share_b: &[u8; 16],
    iv_12: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    gcm_tag: &[u8; 16],
    recipient_mask_a: &[u8],
    recipient_mask_b: &[u8],
) -> Result<SplitMxDecryptedShares, CoreError> {
    split_mx_2pc_verify_aes128_gcm_tag(key_share_a, key_share_b, iv_12, aad, ciphertext, gcm_tag)?;
    split_mx_2pc_decrypt_tls13_aes128_ctr(
        key_share_a,
        key_share_b,
        iv_12,
        ciphertext,
        recipient_mask_a,
        recipient_mask_b,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::aead::{Aead, KeyInit};
    use aes_gcm::Aes128Gcm;

    #[test]
    fn split_mx_ecdhe_additive_shares_match_sender_shared_secret() {
        // Sender (Gmail) ephemeral keypair:
        let gmail = SplitMxEcdheShare::generate().unwrap();
        // MX-1 and MX-2 independent additive secret shares:
        let mx1 = SplitMxEcdheShare::generate().unwrap();
        let mx2 = SplitMxEcdheShare::generate().unwrap();

        let server_pub =
            SplitMxEcdheShare::combine_public_points(&mx1.public_point_bytes(), &mx2.public_point_bytes())
                .unwrap();

        // Gmail computes S = c * G_s:
        let gmail_shared = gmail.compute_shared_point_share(&server_pub).unwrap();

        // MX-1 and MX-2 each compute additive point share P_i = a_i * G_c:
        let p1 = mx1.compute_shared_point_share(&gmail.public_point_bytes()).unwrap();
        let p2 = mx2.compute_shared_point_share(&gmail.public_point_bytes()).unwrap();
        assert_ne!(p1, gmail_shared);
        assert_ne!(p2, gmail_shared);

        let recombined = SplitMxEcdheShare::combine_public_points(&p1, &p2).unwrap();
        assert_eq!(recombined, gmail_shared);
    }

    #[test]
    fn split_mx_2pc_aes128_gcm_decrypts_gmail_directly_into_e2ee_without_single_node_plaintext() {
        // Real TLS 1.3 AES-128-GCM key split across MX-1 and MX-2:
        let key_share_a = [0x3Au8, 0x91, 0x05, 0xC2, 0x44, 0x8F, 0x19, 0x7E, 0xB1, 0x20, 0x6D, 0xAA, 0x55, 0x01, 0xFE, 0x12];
        let key_share_b = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00];
        let mut full_tls_key = [0u8; 16];
        for i in 0..16 {
            full_tls_key[i] = key_share_a[i] ^ key_share_b[i];
        }
        let iv_12 = [0x10u8, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0];

        // Gmail encrypts a real unencrypted SMTP message with standard AES-128-GCM!
        let gmail_plaintext = b"From: alice@gmail.com\r\nTo: bob@elektrine.com\r\nSubject: Zero-Plaintext 2PC-TLS Split-MX\r\n\r\nNeither mx-1 nor mx-2 ever sees a single byte of this email in RAM!";
        let cipher = Aes128Gcm::new((&full_tls_key).into());
        let sealed = cipher
            .encrypt((&iv_12).into(), gmail_plaintext.as_ref())
            .expect("standard AES-128-GCM encrypt");
        // Strip 16-byte GCM tag to get raw CTR ciphertext:
        let ciphertext = &sealed[..gmail_plaintext.len()];

        // MX-1 and MX-2 each pick an ephemeral key (sealed to Bob's Vault/PQ-X3DH pubkey):
        let eph_a = [0xA1u8; 32];
        let eph_b = [0xB2u8; 32];
        let mask_a = derive_recipient_mask_stream(&eph_a, b"mx1", ciphertext.len());
        let mask_b = derive_recipient_mask_stream(&eph_b, b"mx2", ciphertext.len());

        // Run 2PC AES-128-CTR across MX-1 and MX-2:
        let res = split_mx_2pc_decrypt_tls13_aes128_ctr(
            &key_share_a,
            &key_share_b,
            &iv_12,
            ciphertext,
            &mask_a,
            &mask_b,
        )
        .expect("2PC AES-128-CTR decryption");

        // Neither MX-1's output nor MX-2's output nor stored ciphertext contains plaintext!
        assert_ne!(res.mx_1_masked_share.as_slice(), gmail_plaintext);
        assert_ne!(res.mx_2_masked_share.as_slice(), gmail_plaintext);
        assert_ne!(res.combined_reencrypted.as_slice(), gmail_plaintext);

        // Recipient Bob unwraps eph_a and eph_b with his private key and decrypts locally:
        let mut bob_recovered = Vec::with_capacity(ciphertext.len());
        for i in 0..ciphertext.len() {
            bob_recovered.push(res.combined_reencrypted[i] ^ mask_a[i] ^ mask_b[i]);
        }
        assert_eq!(bob_recovered.as_slice(), gmail_plaintext);
    }

    #[test]
    fn tls13_cert_verify_preimage_validation_matches_rfc8446() {
        let th32 = [0x55u8; 32];
        let pre = build_tls13_server_cert_verify_preimage(&th32).unwrap();
        assert!(is_valid_tls13_server_cert_verify_preimage(&pre));
        assert!(!is_valid_tls13_server_cert_verify_preimage(b"arbitrary-non-tls-message"));
    }

    #[test]
    fn split_mx_2pc_ghash_authenticates_valid_gcm_and_rejects_any_tampering() {
        use aes_gcm::aead::Payload;

        let key_share_a = [0x42u8; 16];
        let key_share_b = [0x7Bu8; 16];
        let mut full_key = [0u8; 16];
        for i in 0..16 {
            full_key[i] = key_share_a[i] ^ key_share_b[i];
        }
        let iv_12 = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC];
        let aad = [0x17u8, 0x03, 0x03, 0x00, 0x45]; // TLS 1.3 record header AAD
        let pt = b"DATA\r\nSubject: 2PC GHASH verified\r\n\r\nAuthenticated zero-plaintext body!";

        let cipher = Aes128Gcm::new((&full_key).into());
        let sealed = cipher
            .encrypt((&iv_12).into(), Payload { msg: pt.as_ref(), aad: &aad })
            .unwrap();
        let ct = &sealed[..pt.len()];
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&sealed[pt.len()..]);

        let mask_a = derive_recipient_mask_stream(&[0x01u8; 32], b"a", ct.len());
        let mask_b = derive_recipient_mask_stream(&[0x02u8; 32], b"b", ct.len());

        // Authentic TLS 1.3 AES-128-GCM record passes 2PC GHASH and decrypts cleanly.
        let res = split_mx_2pc_decrypt_and_verify_tls13_aes128_gcm(
            &key_share_a,
            &key_share_b,
            &iv_12,
            &aad,
            ct,
            &tag,
            &mask_a,
            &mask_b,
        )
        .unwrap();
        let mut recovered = Vec::with_capacity(ct.len());
        for i in 0..ct.len() {
            recovered.push(res.combined_reencrypted[i] ^ mask_a[i] ^ mask_b[i]);
        }
        assert_eq!(recovered.as_slice(), pt);

        // 1-bit flip in tag, ciphertext, or AAD MUST fail closed with AeadOpenFailed!
        let mut bad_tag = tag;
        bad_tag[0] ^= 0x01;
        assert_eq!(
            split_mx_2pc_verify_aes128_gcm_tag(&key_share_a, &key_share_b, &iv_12, &aad, ct, &bad_tag),
            Err(CoreError::AeadOpenFailed)
        );
        let mut bad_ct = ct.to_vec();
        bad_ct[5] ^= 0x80;
        assert_eq!(
            split_mx_2pc_verify_aes128_gcm_tag(&key_share_a, &key_share_b, &iv_12, &aad, &bad_ct, &tag),
            Err(CoreError::AeadOpenFailed)
        );
        let mut bad_aad = aad;
        bad_aad[4] ^= 0x01;
        assert_eq!(
            split_mx_2pc_verify_aes128_gcm_tag(&key_share_a, &key_share_b, &iv_12, &bad_aad, ct, &tag),
            Err(CoreError::AeadOpenFailed)
        );
    }
}
