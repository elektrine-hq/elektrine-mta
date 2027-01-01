//! Pure `no_std` 2-of-2 Threshold ECDSA on NIST P-256 (`secp256r1`) backed by
//! dealerless IKNP Oblivious Transfer Multiplicative-to-Additive (`MtA`) shares.
//!
//! Neither `mx-1` nor `mx-2` ever holds the full TLS certificate private key
//! `d = d_1 + d_2 mod n` or the full signing nonce `k = k_1 * k_2 mod n`.
//! Outputs standard ASN.1 DER signatures verified natively by `ring`, OpenSSL,
//! BoringSSL, and `rustls` (`SignatureScheme::ECDSA_NISTP256_SHA256`).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use blake3::Hasher as Blake3Hasher;
use chacha20poly1305::aead::{Aead as XChaChaAead, Payload as XChaChaPayload};
use chacha20poly1305::{KeyInit as XChaChaKeyInit, XChaCha20Poly1305};
use core::sync::atomic::{Ordering, compiler_fence};
use crypto_bigint::{Choice, CtEq, CtGt, CtSelect, NonZero, U256};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    CoreError, IknpReceiverBatch, IknpSenderBatch, PartyId, fill_random, zeroize_with_fence,
};

const P256_P: U256 =
    U256::from_be_hex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff");
const P256_N: U256 =
    U256::from_be_hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
const P256_N_HALF: U256 =
    U256::from_be_hex("7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8");
const P256_B: U256 =
    U256::from_be_hex("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b");
const P256_GX: U256 =
    U256::from_be_hex("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296");
const P256_GY: U256 =
    U256::from_be_hex("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5");

/// Prime field element in `F_p` for NIST P-256 (`secp256r1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct P256Field(U256);

impl P256Field {
    const ZERO: Self = Self(U256::ZERO);
    const ONE: Self = Self(U256::ONE);
    const THREE: Self = Self(U256::from_u8(3));
    const B: Self = Self(P256_B);

    fn from_be_bytes_canonical(bytes: &[u8; 32]) -> Result<Self, CoreError> {
        let v = U256::from_be_slice(bytes);
        if v >= P256_P {
            return Err(CoreError::FrostError("P-256 field coordinate >= p"));
        }
        Ok(Self(v))
    }

    fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(self.0.to_be_bytes().as_ref());
        out
    }

    fn is_zero(self) -> bool {
        self.0.ct_eq(&U256::ZERO).to_bool()
    }

    fn add(self, rhs: Self) -> Self {
        Self(self.0.add_mod(&rhs.0, &NonZero::new(P256_P).unwrap()))
    }

    fn sub(self, rhs: Self) -> Self {
        Self(self.0.sub_mod(&rhs.0, &NonZero::new(P256_P).unwrap()))
    }

    fn double(self) -> Self {
        self.add(self)
    }

    fn mul(self, rhs: Self) -> Self {
        let (lo, hi) = self.0.widening_mul(&rhs.0);
        Self(U256::rem_wide((lo, hi), &NonZero::new(P256_P).unwrap()))
    }

    fn square(self) -> Self {
        self.mul(self)
    }

    fn ct_select(a: Self, b: Self, choice: Choice) -> Self {
        Self(U256::ct_select(&a.0, &b.0, choice))
    }

    fn invert(self) -> Self {
        let exp = P256_P.wrapping_sub(&U256::from_u8(2));
        let exp_bytes = exp.to_le_bytes();
        let mut res = Self::ONE;
        let mut base = self;
        for byte in exp_bytes.as_ref() {
            for bit in 0..8 {
                let take = Choice::from_u8_lsb((byte >> bit) & 1);
                let prod = res.mul(base);
                res = Self::ct_select(res, prod, take);
                base = base.square();
            }
        }
        let is_zero = self.0.ct_eq(&U256::ZERO);
        Self::ct_select(res, Self::ZERO, is_zero)
    }
}

/// Scalar element in `Z_n` for NIST P-256 (`secp256r1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct P256Scalar(U256);

impl Zeroize for P256Scalar {
    fn zeroize(&mut self) {
        self.0.zeroize();
        compiler_fence(Ordering::SeqCst);
    }
}

impl P256Scalar {
    pub const ZERO: Self = Self(U256::ZERO);
    pub const ONE: Self = Self(U256::ONE);

    pub fn from_u64(v: u64) -> Self {
        Self(U256::from_u64(v))
    }

    pub fn from_be_bytes_mod_n(bytes: &[u8; 32]) -> Self {
        let v = U256::from_be_slice(bytes);
        Self(U256::rem_wide(
            (v, U256::ZERO),
            &NonZero::new(P256_N).unwrap(),
        ))
    }

    pub fn from_le_bytes_mod_n(bytes: &[u8; 32]) -> Self {
        let v = U256::from_le_slice(bytes);
        Self(U256::rem_wide(
            (v, U256::ZERO),
            &NonZero::new(P256_N).unwrap(),
        ))
    }

    pub fn from_be_bytes_nonzero(bytes: &[u8; 32]) -> Result<Self, CoreError> {
        let v = U256::from_be_slice(bytes);
        if v == U256::ZERO || v >= P256_N {
            return Err(CoreError::FrostError("P-256 scalar out of range 1..n"));
        }
        Ok(Self(v))
    }

    pub fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(self.0.to_be_bytes().as_ref());
        out
    }

    pub fn to_le_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(self.0.to_le_bytes().as_ref());
        out
    }

    pub fn is_zero(self) -> bool {
        self.0.ct_eq(&U256::ZERO).to_bool()
    }

    pub fn random_nonzero() -> Result<Self, CoreError> {
        let mut wide = Zeroizing::new([0u8; 64]);
        for _ in 0..16 {
            fill_random(&mut *wide)?;
            let lo = U256::from_le_slice(&wide[..32]);
            let hi = U256::from_le_slice(&wide[32..]);
            let v = U256::rem_wide((lo, hi), &NonZero::new(P256_N).unwrap());
            zeroize_with_fence(&mut *wide);
            if !v.ct_eq(&U256::ZERO).to_bool() {
                return Ok(Self(v));
            }
        }
        Err(CoreError::EntropyUnavailable)
    }

    #[allow(clippy::should_implement_trait)]
    pub fn add(self, rhs: Self) -> Self {
        Self(self.0.add_mod(&rhs.0, &NonZero::new(P256_N).unwrap()))
    }

    #[allow(clippy::should_implement_trait)]
    pub fn sub(self, rhs: Self) -> Self {
        Self(self.0.sub_mod(&rhs.0, &NonZero::new(P256_N).unwrap()))
    }

    #[allow(clippy::should_implement_trait)]
    pub fn neg(self) -> Self {
        Self::ZERO.sub(self)
    }

    #[allow(clippy::should_implement_trait)]
    pub fn mul(self, rhs: Self) -> Self {
        let (lo, hi) = self.0.widening_mul(&rhs.0);
        Self(U256::rem_wide((lo, hi), &NonZero::new(P256_N).unwrap()))
    }

    pub fn invert(self) -> Self {
        let exp = P256_N.wrapping_sub(&U256::from_u8(2));
        let exp_bytes = exp.to_le_bytes();
        let mut res = Self::ONE;
        let mut base = self;
        for byte in exp_bytes.as_ref() {
            for bit in 0..8 {
                let take = Choice::from_u8_lsb((byte >> bit) & 1);
                let prod = res.mul(base);
                res = Self(U256::ct_select(&res.0, &prod.0, take));
                base = base.mul(base);
            }
        }
        let is_zero = self.0.ct_eq(&U256::ZERO);
        Self(U256::ct_select(&res.0, &U256::ZERO, is_zero))
    }

    pub fn normalize_low_s(self) -> Self {
        let is_high = self.0.ct_gt(&P256_N_HALF);
        let negated = self.neg();
        Self(U256::ct_select(&self.0, &negated.0, is_high))
    }

    pub fn bit(&self, k: usize) -> u8 {
        let bytes = self.to_le_bytes();
        (bytes[k / 8] >> (k % 8)) & 1
    }
}

/// Homogeneous projective point `(X : Y : Z)` on NIST P-256 (`secp256r1`),
/// representing affine `(X / Z, Y / Z)` for `Z != 0` and identity `(0 : 1 : 0)`.
/// Uses Renes-Costello-Batina (2015) complete exception-free addition and doubling
/// formulas for `a = -3` so `add`, `double`, and `scalar_mul` execute identical
/// operations without secret-dependent branches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct P256Point {
    x: P256Field,
    y: P256Field,
    z: P256Field,
}

impl P256Point {
    pub const IDENTITY: Self = Self {
        x: P256Field::ZERO,
        y: P256Field::ONE,
        z: P256Field::ZERO,
    };

    pub const GENERATOR: Self = Self {
        x: P256Field(P256_GX),
        y: P256Field(P256_GY),
        z: P256Field::ONE,
    };

    pub fn is_identity(self) -> bool {
        self.z.is_zero()
    }

    pub fn from_uncompressed_bytes(bytes: &[u8; 65]) -> Result<Self, CoreError> {
        if bytes[0] != 0x04 {
            return Err(CoreError::FrostError(
                "expected uncompressed P-256 point 0x04",
            ));
        }
        let mut xb = [0u8; 32];
        let mut yb = [0u8; 32];
        xb.copy_from_slice(&bytes[1..33]);
        yb.copy_from_slice(&bytes[33..65]);
        let x = P256Field::from_be_bytes_canonical(&xb)?;
        let y = P256Field::from_be_bytes_canonical(&yb)?;
        // Verify curve equation y^2 == x^3 - 3x + b (mod p)
        let lhs = y.square();
        let rhs = x
            .square()
            .mul(x)
            .sub(P256Field::THREE.mul(x))
            .add(P256Field::B);
        if lhs != rhs {
            return Err(CoreError::FrostError("point is not on NIST P-256 curve"));
        }
        Ok(Self {
            x,
            y,
            z: P256Field::ONE,
        })
    }

    pub fn to_affine_xy(self) -> Result<([u8; 32], [u8; 32]), CoreError> {
        if self.is_identity() {
            return Err(CoreError::FrostError(
                "cannot encode P-256 point at infinity",
            ));
        }
        let z_inv = self.z.invert();
        let ax = self.x.mul(z_inv);
        let ay = self.y.mul(z_inv);
        Ok((ax.to_be_bytes(), ay.to_be_bytes()))
    }

    pub fn to_uncompressed_bytes(self) -> Result<[u8; 65], CoreError> {
        let (x, y) = self.to_affine_xy()?;
        let mut out = [0u8; 65];
        out[0] = 0x04;
        out[1..33].copy_from_slice(&x);
        out[33..65].copy_from_slice(&y);
        Ok(out)
    }

    /// Complete constant-time projective doubling for `a = -3` (Renes-Costello-Batina 2015).
    /// Handles identity and all curve points identically with zero branches.
    pub fn double(self) -> Self {
        let t0 = self.x.square();
        let t1 = self.y.square();
        let t2 = self.z.square();
        let t3 = self.x.mul(self.y).double();
        let t4 = self.y.mul(self.z).double();
        let xz2 = self.x.mul(self.z).double();

        let a_term = xz2.sub(P256Field::B.mul(t2));
        let a3 = a_term.double().add(a_term);
        let x3_mid = t1.add(a3);
        let z3_mid = t1.sub(a3);

        let t2_3 = t2.double().add(t2);
        let y3_base = P256Field::B.mul(xz2).sub(t2_3).sub(t0);
        let y3_3 = y3_base.double().add(y3_base);

        let t0_3 = t0.double().add(t0).sub(t2_3);

        let x3 = t3.mul(x3_mid).sub(t4.mul(y3_3));
        let y3 = x3_mid.mul(z3_mid).add(t0_3.mul(y3_3));
        let z3 = t4.mul(z3_mid).add(t3.mul(t0_3));
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Complete constant-time projective addition for `a = -3` (Renes-Costello-Batina 2015,
    /// Algorithm 4). Exception-free for all inputs including `P = O`, `Q = O`, `P = Q`,
    /// and `P = -Q` with zero secret-dependent branches.
    #[allow(clippy::should_implement_trait)]
    pub fn add(self, rhs: Self) -> Self {
        let t0 = self.x.mul(rhs.x);
        let t1 = self.y.mul(rhs.y);
        let t2 = self.z.mul(rhs.z);

        let t3 = self.x.add(self.y).mul(rhs.x.add(rhs.y)).sub(t0.add(t1));
        let t4 = self.y.add(self.z).mul(rhs.y.add(rhs.z)).sub(t1.add(t2));
        let y3 = self.x.add(self.z).mul(rhs.x.add(rhs.z)).sub(t0.add(t2));

        let z3 = P256Field::B.mul(t2);
        let x3 = y3.sub(z3);
        let z3 = x3.double();
        let x3 = x3.add(z3);
        let z3 = t1.sub(x3);
        let x3 = t1.add(x3);

        let y3 = P256Field::B.mul(y3);
        let t1 = t2.double();
        let t2 = t1.add(t2);
        let y3 = y3.sub(t2).sub(t0);
        let t1 = y3.double();
        let y3 = t1.add(y3);

        let t1 = t0.double();
        let t0 = t1.add(t0).sub(t2);

        let t1 = t4.mul(y3);
        let t2 = t0.mul(y3);
        let y3_out = x3.mul(z3).add(t2);
        let x3_out = t3.mul(x3).sub(t1);
        let z3_out = t4.mul(z3).add(t3.mul(t0));

        Self {
            x: x3_out,
            y: y3_out,
            z: z3_out,
        }
    }

    fn ct_select(a: Self, b: Self, choice: Choice) -> Self {
        Self {
            x: P256Field::ct_select(a.x, b.x, choice),
            y: P256Field::ct_select(a.y, b.y, choice),
            z: P256Field::ct_select(a.z, b.z, choice),
        }
    }

    pub fn scalar_mul(self, s: P256Scalar) -> Self {
        let mut acc = Self::IDENTITY;
        let mut base = self;
        for bit_idx in 0..256 {
            let take = Choice::from_u8_lsb(s.bit(bit_idx));
            let added = acc.add(base);
            acc = Self::ct_select(acc, added, take);
            base = base.double();
        }
        acc
    }

    pub fn mul_generator(s: P256Scalar) -> Self {
        Self::GENERATOR.scalar_mul(s)
    }
}

/// Verifies an ECDSA P-256 signature `(r, s)` over `msg_hash` against `pubkey`.
pub fn verify_p256_ecdsa_hash(
    pubkey: &[u8; 65],
    msg_hash: &[u8; 32],
    r_bytes: &[u8; 32],
    s_bytes: &[u8; 32],
) -> Result<(), CoreError> {
    let q = P256Point::from_uncompressed_bytes(pubkey)?;
    let r = P256Scalar::from_be_bytes_nonzero(r_bytes)?;
    let s = P256Scalar::from_be_bytes_nonzero(s_bytes)?;
    let z = P256Scalar::from_be_bytes_mod_n(msg_hash);
    let w = s.invert();
    let u1 = z.mul(w);
    let u2 = r.mul(w);
    let pt = P256Point::mul_generator(u1).add(q.scalar_mul(u2));
    if pt.is_identity() {
        return Err(CoreError::FrostError(
            "ECDSA verification point at infinity",
        ));
    }
    let (rx, _) = pt.to_affine_xy()?;
    let rx_mod_n = P256Scalar::from_be_bytes_mod_n(&rx);
    if rx_mod_n != r {
        return Err(CoreError::FrostError(
            "P-256 ECDSA signature verification failed",
        ));
    }
    Ok(())
}

/// Encodes `(r, s)` as canonical ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }`.
pub fn encode_p256_ecdsa_der(r: &[u8; 32], s: &[u8; 32]) -> Vec<u8> {
    fn encode_int(val: &[u8; 32]) -> Vec<u8> {
        let mut start = 0usize;
        while start < 31 && val[start] == 0 {
            start += 1;
        }
        let slice = &val[start..];
        let need_pad = (slice[0] & 0x80) != 0;
        let len = slice.len() + usize::from(need_pad);
        let mut out = Vec::with_capacity(2 + len);
        out.push(0x02);
        out.push(len as u8);
        if need_pad {
            out.push(0x00);
        }
        out.extend_from_slice(slice);
        out
    }
    let er = encode_int(r);
    let es = encode_int(s);
    let mut seq = Vec::with_capacity(2 + er.len() + es.len());
    seq.push(0x30);
    seq.push((er.len() + es.len()) as u8);
    seq.extend_from_slice(&er);
    seq.extend_from_slice(&es);
    seq
}

// ----------------------------------------------------------------------------
// Dealerless OT MtA modulo P-256 curve order n (256-bit)
// ----------------------------------------------------------------------------

/// Packs all 256 bits of each `P256Scalar` into IKNP choice bits (`elements.len() * 256` OTs).
pub fn mta_p256_pack_choice_bits(elements: &[P256Scalar]) -> Vec<u8> {
    let total_bits = elements.len() * 256;
    let mut out = vec![0u8; total_bits / 8];
    for (e_idx, y) in elements.iter().enumerate() {
        for k in 0..256 {
            let flat = e_idx * 256 + k;
            out[flat / 8] |= (y.bit(k) & 1) << (flat % 8);
        }
    }
    out
}

/// Sender side of `count` parallel `mod n` Multiplicative-to-Additive conversions:
/// `a_i + b_i == x_i * y_i (mod n)`.
pub fn ot_mta_p256_sender(
    x_inputs: &[P256Scalar],
    batch: &IknpSenderBatch,
) -> Result<(Vec<P256Scalar>, Vec<[u8; 32]>), CoreError> {
    let count = x_inputs.len();
    if batch.rows_q.len() != count * 256 {
        return Err(CoreError::FrostError(
            "OT MtA P-256 sender batch length mismatch",
        ));
    }
    let mut a_shares = Vec::with_capacity(count);
    let mut cts = Vec::with_capacity(count * 256);

    for (e_idx, &x) in x_inputs.iter().enumerate() {
        let mut sum_s = P256Scalar::ZERO;
        let mut pow_x = x;
        for k in 0..256 {
            let idx = e_idx * 256 + k;
            let (m0, m1) = batch.hash_pair_32(idx);
            let s_k = P256Scalar::from_le_bytes_mod_n(&m0);
            let t1 = s_k.add(pow_x).to_le_bytes();
            let mut ct = [0u8; 32];
            for j in 0..32 {
                ct[j] = m1[j] ^ t1[j];
            }
            cts.push(ct);
            sum_s = sum_s.add(s_k);
            pow_x = pow_x.add(pow_x);
        }
        a_shares.push(sum_s.neg());
    }

    Ok((a_shares, cts))
}

/// Receiver side of `count` parallel `mod n` MtAs.
pub fn ot_mta_p256_receiver(
    y_inputs: &[P256Scalar],
    cts: &[[u8; 32]],
    batch: &IknpReceiverBatch,
) -> Result<Vec<P256Scalar>, CoreError> {
    let count = y_inputs.len();
    if cts.len() != count * 256 || batch.rows_t.len() != count * 256 {
        return Err(CoreError::FrostError(
            "OT MtA P-256 receiver length mismatch",
        ));
    }
    let mut b_shares = Vec::with_capacity(count);

    for (e_idx, &y) in y_inputs.iter().enumerate() {
        let mut sum_t = P256Scalar::ZERO;
        for k in 0..256 {
            let idx = e_idx * 256 + k;
            let mr = batch.hash_chosen_32(idx);
            let mask = 0u8.wrapping_sub(y.bit(k) & 1);
            let mut chosen = [0u8; 32];
            for j in 0..32 {
                chosen[j] = mr[j] ^ (cts[idx][j] & mask);
            }
            let t_k = P256Scalar::from_le_bytes_mod_n(&chosen);
            sum_t = sum_t.add(t_k);
        }
        b_shares.push(sum_t);
    }

    Ok(b_shares)
}

// ----------------------------------------------------------------------------
// Maliciously-Secure DKLS18/19 Checked OT-MtA modulo P-256 curve order n
// ----------------------------------------------------------------------------

/// Total OT choice bits per scalar in DKLS18/19 gadget-blinded MtA:
/// 256 canonical bits of `y_masked = y - sum(r_k * g_k) mod n` + 256 random
/// Leftover-Hash-Lemma blinding bits `r_0..r_255` so even a selective-failure
/// abort reveals zero bits of the underlying secret scalar `y`.
pub const DKLS_MTA_GADGET_BITS: usize = 512;

/// Receiver's gadget-blinded choice encoding for `count` parallel DKLS18/19 MtAs.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DklsMtaChoiceEncoding {
    #[zeroize(skip)]
    pub count: usize,
    /// Packed LSB-first choice bits (`count * DKLS_MTA_GADGET_BITS / 8` bytes).
    pub choice_bits: Vec<u8>,
}

/// Sender's DKLS18/19 MtA ciphertexts + consistency check proof.
///
/// The sender commits to both the real MtA ciphertexts `cts` and a parallel
/// random check run `cts_hat` (for fresh blinding scalars `x_hat_i`), plus
/// elliptic-curve point commitments `x_hat_commit_pts[i] = x_hat_i * check_base_i`.
/// After Fiat-Shamir challenge `chi`, the sender opens:
/// - `x_tilde[i] = chi * x_i + x_hat_i (mod n)`
/// - `u_checks[idx] = chi * s_idx + s_hat_idx (mod n)`
///
/// The receiver verifies BOTH:
/// 1. Every OT index `idx`: `chi * t_idx + t_hat_idx == u_checks[idx] + b_idx * g_idx * x_tilde[i] (mod n)`
/// 2. Elliptic-curve consistency: `x_tilde[i] * check_base_i == chi * expected_x_pt_i + x_hat_commit_pts[i]`
///    before releasing any signature share, aborting immediately on any deviation.
#[derive(Clone, Debug)]
pub struct DklsMtaSenderProof {
    pub cts: Vec<[u8; 32]>,
    pub cts_hat: Vec<[u8; 32]>,
    pub x_hat_commit_pts: Vec<[u8; 65]>,
    pub x_tilde: Vec<[u8; 32]>,
    pub u_checks: Vec<[u8; 32]>,
}

const DKLS_PROOF_WIRE_VERSION: u8 = 1;

impl DklsMtaSenderProof {
    /// Canonical fixed-size binary wire length for `count` parallel DKLS18/19 MtAs.
    pub const fn encoded_len(count: usize) -> usize {
        2 + count * (65 + 32 + DKLS_MTA_GADGET_BITS * 96)
    }

    /// Serializes this DKLS18/19 sender proof into a compact canonical binary blob.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CoreError> {
        let count = self.x_tilde.len();
        let total_ots = count * DKLS_MTA_GADGET_BITS;
        if count == 0
            || count > 16
            || self.x_hat_commit_pts.len() != count
            || self.cts.len() != total_ots
            || self.cts_hat.len() != total_ots
            || self.u_checks.len() != total_ots
        {
            return Err(CoreError::FrostError(
                "malformed DKLS MtA sender proof dimensions",
            ));
        }
        let mut out = Vec::with_capacity(Self::encoded_len(count));
        out.push(DKLS_PROOF_WIRE_VERSION);
        out.push(count as u8);
        for pt in &self.x_hat_commit_pts {
            out.extend_from_slice(pt);
        }
        for xt in &self.x_tilde {
            out.extend_from_slice(xt);
        }
        for ct in &self.cts {
            out.extend_from_slice(ct);
        }
        for cth in &self.cts_hat {
            out.extend_from_slice(cth);
        }
        for u in &self.u_checks {
            out.extend_from_slice(u);
        }
        Ok(out)
    }

    /// Deserializes and strictly length-checks a canonical DKLS18/19 sender proof blob.
    pub fn from_bytes(bytes: &[u8], expected_count: usize) -> Result<Self, CoreError> {
        if expected_count == 0
            || expected_count > 16
            || bytes.len() != Self::encoded_len(expected_count)
        {
            return Err(CoreError::FrostError(
                "invalid DKLS MtA sender proof length",
            ));
        }
        if bytes[0] != DKLS_PROOF_WIRE_VERSION || usize::from(bytes[1]) != expected_count {
            return Err(CoreError::FrostError(
                "invalid DKLS MtA sender proof header",
            ));
        }
        let total_ots = expected_count * DKLS_MTA_GADGET_BITS;
        let mut off = 2usize;

        let mut x_hat_commit_pts = Vec::with_capacity(expected_count);
        for _ in 0..expected_count {
            let mut pt = [0u8; 65];
            pt.copy_from_slice(&bytes[off..off + 65]);
            off += 65;
            x_hat_commit_pts.push(pt);
        }

        let mut x_tilde = Vec::with_capacity(expected_count);
        for _ in 0..expected_count {
            let mut xt = [0u8; 32];
            xt.copy_from_slice(&bytes[off..off + 32]);
            off += 32;
            x_tilde.push(xt);
        }

        let mut cts = Vec::with_capacity(total_ots);
        for _ in 0..total_ots {
            let mut ct = [0u8; 32];
            ct.copy_from_slice(&bytes[off..off + 32]);
            off += 32;
            cts.push(ct);
        }

        let mut cts_hat = Vec::with_capacity(total_ots);
        for _ in 0..total_ots {
            let mut cth = [0u8; 32];
            cth.copy_from_slice(&bytes[off..off + 32]);
            off += 32;
            cts_hat.push(cth);
        }

        let mut u_checks = Vec::with_capacity(total_ots);
        for _ in 0..total_ots {
            let mut u = [0u8; 32];
            u.copy_from_slice(&bytes[off..off + 32]);
            off += 32;
            u_checks.push(u);
        }

        Ok(Self {
            cts,
            cts_hat,
            x_hat_commit_pts,
            x_tilde,
            u_checks,
        })
    }
}

fn dkls_gadget_weights(
    session_context: &[u8],
    elem_idx: usize,
) -> [P256Scalar; DKLS_MTA_GADGET_BITS] {
    let mut weights = [P256Scalar::ZERO; DKLS_MTA_GADGET_BITS];
    let mut pow2 = P256Scalar::ONE;
    for slot in weights.iter_mut().take(256) {
        *slot = pow2;
        pow2 = pow2.add(pow2);
    }
    let mut h = Blake3Hasher::new();
    h.update(b"elektrine-dkls19-gadget-v1\0");
    h.update(&(elem_idx as u64).to_le_bytes());
    h.update(session_context);
    let mut reader = h.finalize_xof();
    let mut wide = [0u8; 64];
    for slot in weights.iter_mut().skip(256) {
        reader.fill(&mut wide);
        let lo = U256::from_le_slice(&wide[..32]);
        let hi = U256::from_le_slice(&wide[32..]);
        *slot = P256Scalar(U256::rem_wide((lo, hi), &NonZero::new(P256_N).unwrap()));
    }
    weights
}

fn dkls_derive_ot_pair(pad: &[u8; 32], idx: usize) -> ([u8; 32], [u8; 32]) {
    let mut h0 = Blake3Hasher::new_keyed(pad);
    h0.update(b"elektrine-dkls19-ot-data-v1\0");
    h0.update(&(idx as u64).to_le_bytes());
    let d0: [u8; 32] = *h0.finalize().as_bytes();

    let mut h1 = Blake3Hasher::new_keyed(pad);
    h1.update(b"elektrine-dkls19-ot-check-v1\0");
    h1.update(&(idx as u64).to_le_bytes());
    let d1: [u8; 32] = *h1.finalize().as_bytes();

    (d0, d1)
}

fn dkls_fiat_shamir_chi(
    session_context: &[u8],
    cts: &[[u8; 32]],
    cts_hat: &[[u8; 32]],
    x_hat_commit_pts: &[[u8; 65]],
) -> P256Scalar {
    let mut h = Blake3Hasher::new();
    h.update(b"elektrine-dkls19-chi-v1\0");
    h.update(&(session_context.len() as u64).to_le_bytes());
    h.update(session_context);
    for c in cts {
        h.update(c);
    }
    for c in cts_hat {
        h.update(c);
    }
    for pt in x_hat_commit_pts {
        h.update(pt);
    }
    let mut wide = [0u8; 64];
    h.finalize_xof().fill(&mut wide);
    let lo = U256::from_le_slice(&wide[..32]);
    let hi = U256::from_le_slice(&wide[32..]);
    let v = U256::rem_wide((lo, hi), &NonZero::new(P256_N).unwrap());
    if v.ct_eq(&U256::ZERO).to_bool() {
        P256Scalar::ONE
    } else {
        P256Scalar(v)
    }
}

/// Encodes each receiver scalar `y_i` into a 512-bit gadget-blinded choice vector
/// `b_i = [bits(y_i - sum_{k=256..512} r_k * g_k mod n) || r_0..r_255]`.
pub fn dkls_mta_p256_prepare_choices(
    y_inputs: &[P256Scalar],
    session_context: &[u8],
) -> Result<DklsMtaChoiceEncoding, CoreError> {
    let count = y_inputs.len();
    let bytes_per_elem = DKLS_MTA_GADGET_BITS / 8;
    let mut choice_bits = vec![0u8; count * bytes_per_elem];
    let mut rand_pad = Zeroizing::new([0u8; 32]);

    for (e_idx, &y) in y_inputs.iter().enumerate() {
        let weights = dkls_gadget_weights(session_context, e_idx);
        fill_random(&mut *rand_pad)?;
        let mut r_sum = P256Scalar::ZERO;
        for k in 0..256 {
            let bit = (rand_pad[k / 8] >> (k % 8)) & 1;
            let choice = Choice::from_u8_lsb(bit);
            let added = r_sum.add(weights[256 + k]);
            r_sum = P256Scalar(U256::ct_select(&r_sum.0, &added.0, choice));
        }
        let y_masked = y.sub(r_sum);
        let y_le = Zeroizing::new(y_masked.to_le_bytes());
        let base = e_idx * bytes_per_elem;
        choice_bits[base..base + 32].copy_from_slice(&*y_le);
        choice_bits[base + 32..base + 64].copy_from_slice(&*rand_pad);
    }

    Ok(DklsMtaChoiceEncoding { count, choice_bits })
}

/// Maliciously-secure DKLS18/19 Sender side of `count` parallel `mod n` MtAs.
/// Requires `batch.rows_q.len() == x_inputs.len() * DKLS_MTA_GADGET_BITS` and
/// `check_bases.len() == x_inputs.len()`.
pub fn dkls_mta_p256_sender(
    x_inputs: &[P256Scalar],
    check_bases: &[P256Point],
    session_context: &[u8],
    batch: &IknpSenderBatch,
) -> Result<(Vec<P256Scalar>, DklsMtaSenderProof), CoreError> {
    let count = x_inputs.len();
    if check_bases.len() != count || batch.rows_q.len() != count * DKLS_MTA_GADGET_BITS {
        return Err(CoreError::FrostError(
            "DKLS MtA P-256 sender length mismatch",
        ));
    }

    let mut a_shares = Vec::with_capacity(count);
    let mut cts = Vec::with_capacity(count * DKLS_MTA_GADGET_BITS);
    let mut cts_hat = Vec::with_capacity(count * DKLS_MTA_GADGET_BITS);
    let mut x_hats = Vec::with_capacity(count);
    let mut x_hat_commit_pts = Vec::with_capacity(count);
    let mut s_vals = Vec::with_capacity(count * DKLS_MTA_GADGET_BITS);
    let mut s_hat_vals = Vec::with_capacity(count * DKLS_MTA_GADGET_BITS);

    for (e_idx, &x) in x_inputs.iter().enumerate() {
        let weights = dkls_gadget_weights(session_context, e_idx);
        let x_hat = P256Scalar::random_nonzero()?;
        let commit_pt = check_bases[e_idx]
            .scalar_mul(x_hat)
            .to_uncompressed_bytes()?;
        x_hats.push(x_hat);
        x_hat_commit_pts.push(commit_pt);

        let mut sum_s = P256Scalar::ZERO;
        for (k, &g_k) in weights.iter().enumerate() {
            let idx = e_idx * DKLS_MTA_GADGET_BITS + k;
            let (m0, m1) = batch.hash_pair_32(idx);
            let (d0, d0_hat) = dkls_derive_ot_pair(&m0, idx);
            let (d1, d1_hat) = dkls_derive_ot_pair(&m1, idx);

            let s_k = P256Scalar::from_le_bytes_mod_n(&d0);
            let s_hat_k = P256Scalar::from_le_bytes_mod_n(&d0_hat);
            let t1 = s_k.add(g_k.mul(x)).to_le_bytes();
            let t1_hat = s_hat_k.add(g_k.mul(x_hat)).to_le_bytes();

            let mut ct = [0u8; 32];
            let mut ct_hat = [0u8; 32];
            for j in 0..32 {
                ct[j] = d1[j] ^ t1[j];
                ct_hat[j] = d1_hat[j] ^ t1_hat[j];
            }
            cts.push(ct);
            cts_hat.push(ct_hat);
            s_vals.push(s_k);
            s_hat_vals.push(s_hat_k);
            sum_s = sum_s.add(s_k);
        }
        a_shares.push(sum_s.neg());
    }

    let chi = dkls_fiat_shamir_chi(session_context, &cts, &cts_hat, &x_hat_commit_pts);
    let mut x_tilde = Vec::with_capacity(count);
    for e_idx in 0..count {
        let xt = chi.mul(x_inputs[e_idx]).add(x_hats[e_idx]);
        x_tilde.push(xt.to_be_bytes());
        x_hats[e_idx].zeroize();
    }
    let mut u_checks = Vec::with_capacity(count * DKLS_MTA_GADGET_BITS);
    for idx in 0..(count * DKLS_MTA_GADGET_BITS) {
        let u_k = chi.mul(s_vals[idx]).add(s_hat_vals[idx]);
        u_checks.push(u_k.to_be_bytes());
        s_vals[idx].zeroize();
        s_hat_vals[idx].zeroize();
    }

    Ok((
        a_shares,
        DklsMtaSenderProof {
            cts,
            cts_hat,
            x_hat_commit_pts,
            x_tilde,
            u_checks,
        },
    ))
}

/// Maliciously-secure DKLS18/19 Receiver side of `count` parallel `mod n` MtAs.
/// Verifies BOTH the elliptic-curve input consistency proof (`x_tilde * base == chi * expected_pt + x_hat_pt`)
/// AND every per-OT algebraic consistency check (`chi * t_k + t_hat_k == u_k + b_k * g_k * x_tilde`),
/// aborting immediately on any mismatch so a malicious sender cannot extract `d`.
pub fn dkls_mta_p256_receiver(
    encoding: &DklsMtaChoiceEncoding,
    expected_x_pts: &[P256Point],
    check_bases: &[P256Point],
    session_context: &[u8],
    proof: &DklsMtaSenderProof,
    batch: &IknpReceiverBatch,
) -> Result<Vec<P256Scalar>, CoreError> {
    let count = encoding.count;
    let total_ots = count * DKLS_MTA_GADGET_BITS;
    if expected_x_pts.len() != count
        || check_bases.len() != count
        || encoding.choice_bits.len() != total_ots / 8
        || proof.cts.len() != total_ots
        || proof.cts_hat.len() != total_ots
        || proof.x_hat_commit_pts.len() != count
        || proof.x_tilde.len() != count
        || proof.u_checks.len() != total_ots
        || batch.rows_t.len() != total_ots
    {
        return Err(CoreError::FrostError(
            "DKLS MtA P-256 receiver length mismatch",
        ));
    }

    let chi = dkls_fiat_shamir_chi(
        session_context,
        &proof.cts,
        &proof.cts_hat,
        &proof.x_hat_commit_pts,
    );

    // 1. Verify EC consistency: x_tilde[i] * check_bases[i] == chi * expected_x_pts[i] + x_hat_commit_pts[i]
    let mut x_tilde_scalars = Vec::with_capacity(count);
    for e_idx in 0..count {
        let xt = P256Scalar::from_be_bytes_mod_n(&proof.x_tilde[e_idx]);
        let x_hat_pt = P256Point::from_uncompressed_bytes(&proof.x_hat_commit_pts[e_idx])?;
        let lhs = check_bases[e_idx].scalar_mul(xt);
        let rhs = expected_x_pts[e_idx].scalar_mul(chi).add(x_hat_pt);
        let lhs_b = lhs.to_uncompressed_bytes()?;
        let rhs_b = rhs.to_uncompressed_bytes()?;
        if !bool::from(lhs_b.ct_eq(&rhs_b)) {
            return Err(CoreError::FrostError(
                "DKLS MtA EC input consistency check failed",
            ));
        }
        x_tilde_scalars.push(xt);
    }

    // 2. Decrypt each OT and verify algebraic check chi * t_k + t_hat_k == u_k + b_k * g_k * x_tilde
    let mut b_shares = Vec::with_capacity(count);
    for (e_idx, &xt) in x_tilde_scalars.iter().enumerate() {
        let weights = dkls_gadget_weights(session_context, e_idx);
        let mut sum_t = P256Scalar::ZERO;
        for (k, &g_k) in weights.iter().enumerate() {
            let idx = e_idx * DKLS_MTA_GADGET_BITS + k;
            let bit = (encoding.choice_bits[idx / 8] >> (idx % 8)) & 1;
            let mask = 0u8.wrapping_sub(bit);

            let mr = batch.hash_chosen_32(idx);
            let (dr, dr_hat) = dkls_derive_ot_pair(&mr, idx);
            let mut chosen = [0u8; 32];
            let mut chosen_hat = [0u8; 32];
            for j in 0..32 {
                chosen[j] = dr[j] ^ (proof.cts[idx][j] & mask);
                chosen_hat[j] = dr_hat[j] ^ (proof.cts_hat[idx][j] & mask);
            }
            let t_k = P256Scalar::from_le_bytes_mod_n(&chosen);
            let t_hat_k = P256Scalar::from_le_bytes_mod_n(&chosen_hat);
            let u_k = P256Scalar::from_be_bytes_mod_n(&proof.u_checks[idx]);

            let lhs = chi.mul(t_k).add(t_hat_k);
            let bit_choice = Choice::from_u8_lsb(bit);
            let g_xt = g_k.mul(xt);
            let add_term = P256Scalar(U256::ct_select(&U256::ZERO, &g_xt.0, bit_choice));
            let rhs = u_k.add(add_term);
            if lhs != rhs {
                return Err(CoreError::FrostError(
                    "DKLS MtA sender consistency check failed (abort)",
                ));
            }
            sum_t = sum_t.add(t_k);
        }
        b_shares.push(sum_t);
    }

    Ok(b_shares)
}

/// Computes the exact DKLS18/19 EC verification bases and expected sender points
/// for 2-of-2 P-256 signing where Party A inputs `x_0 = k_1^-1 * (h + r * (d_1 + t))`
/// and `x_1 = k_1^-1` with public nonce `R_1 = k_1 * G` and key share `Q_1 = d_1 * G`:
/// - `x_0 * R_1 == h * G + r * (Q_1 + t * G)`
/// - `x_1 * R_1 == G`
pub fn dkls_p256_signing_check_points_with_tweak(
    r1_uncompressed: &[u8; 65],
    q1_uncompressed: &[u8; 65],
    r_be: &[u8; 32],
    msg_hash: &[u8; 32],
    tweak: Option<P256Scalar>,
) -> Result<([P256Point; 2], [P256Point; 2]), CoreError> {
    let r1 = P256Point::from_uncompressed_bytes(r1_uncompressed)?;
    let q1 = P256Point::from_uncompressed_bytes(q1_uncompressed)?;
    let q1_eff = match tweak {
        Some(t) => {
            let pt = q1.add(P256Point::mul_generator(t));
            if pt.is_identity() {
                return Err(CoreError::FrostError(
                    "degenerate tweaked peer public share in DKLS check",
                ));
            }
            pt
        }
        None => q1,
    };
    let r = P256Scalar::from_be_bytes_nonzero(r_be)?;
    let h = P256Scalar::from_be_bytes_mod_n(msg_hash);
    let expected_x0_pt = P256Point::mul_generator(h).add(q1_eff.scalar_mul(r));
    let expected_x1_pt = P256Point::GENERATOR;
    Ok(([r1, r1], [expected_x0_pt, expected_x1_pt]))
}

/// Computes the exact DKLS18/19 EC verification bases and expected sender points
/// for untweaked 2-of-2 P-256 signing.
pub fn dkls_p256_signing_check_points(
    r1_uncompressed: &[u8; 65],
    q1_uncompressed: &[u8; 65],
    r_be: &[u8; 32],
    msg_hash: &[u8; 32],
) -> Result<([P256Point; 2], [P256Point; 2]), CoreError> {
    dkls_p256_signing_check_points_with_tweak(r1_uncompressed, q1_uncompressed, r_be, msg_hash, None)
}

/// Computes the exact DKLS18/19 EC verification bases and expected sender points
/// for 1-RTT P-256 presignature generation where Party A inputs
/// `[k_1^-1, k_1^-1 * d_1, k_1^-1]` with `R_1 = k_1 * G` and `Q_1 = d_1 * G`:
/// - `x_0 * R_1 == G`
/// - `x_1 * R_1 == Q_1`
/// - `x_2 * R_1 == G`
pub fn dkls_p256_presign_check_points(
    r1_uncompressed: &[u8; 65],
    q1_uncompressed: &[u8; 65],
) -> Result<([P256Point; 3], [P256Point; 3]), CoreError> {
    let r1 = P256Point::from_uncompressed_bytes(r1_uncompressed)?;
    let q1 = P256Point::from_uncompressed_bytes(q1_uncompressed)?;
    Ok((
        [r1, r1, r1],
        [P256Point::GENERATOR, q1, P256Point::GENERATOR],
    ))
}

// ----------------------------------------------------------------------------
// 2-of-2 Threshold P-256 Key Share & Signing State Machine
// ----------------------------------------------------------------------------

/// Additive 2-of-2 P-256 private key share (`d = d_a + d_b mod n`, `Q = Q_a + Q_b`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct P256ThresholdKeyShare {
    #[zeroize(skip)]
    pub party: PartyId,
    secret_share: P256Scalar,
    #[zeroize(skip)]
    own_pubkey: [u8; 65],
    #[zeroize(skip)]
    peer_pubkey: [u8; 65],
    #[zeroize(skip)]
    group_pubkey: [u8; 65],
}

impl P256ThresholdKeyShare {
    /// Constructs a 2-of-2 share from this party's 32-byte big-endian scalar
    /// and the peer's 65-byte uncompressed P-256 public key share.
    pub fn from_share_and_peer_pubkey(
        party: PartyId,
        secret_share_be: &[u8; 32],
        peer_pubkey: &[u8; 65],
    ) -> Result<Self, CoreError> {
        let secret_share = P256Scalar::from_be_bytes_nonzero(secret_share_be)?;
        let own_pt = P256Point::mul_generator(secret_share);
        let peer_pt = P256Point::from_uncompressed_bytes(peer_pubkey)?;
        let group_pt = own_pt.add(peer_pt);
        if group_pt.is_identity() {
            return Err(CoreError::FrostError("degenerate P-256 group public key"));
        }
        Ok(Self {
            party,
            secret_share,
            own_pubkey: own_pt.to_uncompressed_bytes()?,
            peer_pubkey: *peer_pubkey,
            group_pubkey: group_pt.to_uncompressed_bytes()?,
        })
    }

    /// Constructs a 2-of-2 additive share directly from a Lagrange-weighted scalar
    /// and a known 65-byte uncompressed P-256 group public key (for 2-of-N Shamir quorums).
    pub fn from_additive_share_and_group_pubkey(
        party: PartyId,
        secret_share: P256Scalar,
        group_pubkey: [u8; 65],
    ) -> Result<Self, CoreError> {
        if secret_share.is_zero() {
            return Err(CoreError::FrostError("P-256 additive share cannot be zero"));
        }
        let group_pt = P256Point::from_uncompressed_bytes(&group_pubkey)?;
        let own_pt = P256Point::mul_generator(secret_share);
        let peer_pt = group_pt.add(P256Point::mul_generator(secret_share.neg()));
        if peer_pt.is_identity() {
            return Err(CoreError::FrostError("degenerate P-256 peer public key"));
        }
        Ok(Self {
            party,
            secret_share,
            own_pubkey: own_pt.to_uncompressed_bytes()?,
            peer_pubkey: peer_pt.to_uncompressed_bytes()?,
            group_pubkey,
        })
    }

    /// Generates an independent random secret share and its public point + Schnorr PoK
    /// for zero-dealer 2-of-2 P-256 key generation.
    #[allow(clippy::type_complexity)]
    pub fn generate_dkg_contribution()
    -> Result<(Zeroizing<[u8; 32]>, [u8; 65], [u8; 65], [u8; 32]), CoreError> {
        let mut d = P256Scalar::random_nonzero()?;
        let q_bytes = P256Point::mul_generator(d).to_uncompressed_bytes()?;
        let mut k = P256Scalar::random_nonzero()?;
        let r_bytes = P256Point::mul_generator(k).to_uncompressed_bytes()?;
        let c = schnorr_pok_challenge(&q_bytes, &r_bytes);
        let z = k.add(c.mul(d));
        let d_bytes = Zeroizing::new(d.to_be_bytes());
        d.zeroize();
        k.zeroize();
        Ok((d_bytes, q_bytes, r_bytes, z.to_be_bytes()))
    }

    pub fn verify_dkg_pok(
        peer_q: &[u8; 65],
        pok_r: &[u8; 65],
        pok_z: &[u8; 32],
    ) -> Result<(), CoreError> {
        let q_pt = P256Point::from_uncompressed_bytes(peer_q)?;
        let r_pt = P256Point::from_uncompressed_bytes(pok_r)?;
        let z = P256Scalar::from_be_bytes_nonzero(pok_z)?;
        let c = schnorr_pok_challenge(peer_q, pok_r);
        let lhs = P256Point::mul_generator(z);
        let rhs = r_pt.add(q_pt.scalar_mul(c));
        let lhs_b = lhs.to_uncompressed_bytes()?;
        let rhs_b = rhs.to_uncompressed_bytes()?;
        if !bool::from(lhs_b.ct_eq(&rhs_b)) {
            return Err(CoreError::FrostError("P-256 DKG Schnorr PoK failed"));
        }
        Ok(())
    }

    pub fn own_pubkey(&self) -> &[u8; 65] {
        &self.own_pubkey
    }

    pub fn peer_pubkey(&self) -> &[u8; 65] {
        &self.peer_pubkey
    }

    pub fn group_pubkey(&self) -> &[u8; 65] {
        &self.group_pubkey
    }

    pub fn secret_share_be(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.secret_share.to_be_bytes())
    }
}

fn schnorr_pok_challenge(q_bytes: &[u8; 65], r_bytes: &[u8; 65]) -> P256Scalar {
    let mut h = Sha256::new();
    h.update(b"elektrine-p256-dkg-pok-v1\0");
    h.update(q_bytes);
    h.update(r_bytes);
    let d: [u8; 32] = h.finalize().into();
    P256Scalar::from_be_bytes_mod_n(&d)
}

pub fn commit_p256_nonce_point(r1_uncompressed: &[u8; 65]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"elektrine-p256-r1-commit-v1\0");
    h.update(r1_uncompressed);
    h.finalize().into()
}

/// Move-only ephemeral signing nonce `k_i` for 2-of-2 threshold ECDSA.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct P256ThresholdNonce {
    k: P256Scalar,
    #[zeroize(skip)]
    pub pub_point: [u8; 65],
}

impl P256ThresholdNonce {
    pub fn generate() -> Result<Self, CoreError> {
        let k = P256Scalar::random_nonzero()?;
        let pub_point = P256Point::mul_generator(k).to_uncompressed_bytes()?;
        Ok(Self { k, pub_point })
    }

    /// Computes `R = k_i * R_peer`, extracts `r = R_x mod n`, and prepares the two
    /// local MtA inputs for party A (`[k1^-1 * h + r * k1^-1 * d1, k1^-1]`)
    /// or party B (`[k2^-1, r * k2^-1 * d2]`), consuming `self` so `k_i` can never be reused.
    pub fn prepare_mta_inputs(
        self,
        key: &P256ThresholdKeyShare,
        peer_r_point: &[u8; 65],
        msg_hash: &[u8; 32],
    ) -> Result<([u8; 32], [P256Scalar; 2]), CoreError> {
        self.prepare_mta_inputs_with_tweak(key, peer_r_point, msg_hash, None)
    }

    /// Same as `prepare_mta_inputs`, applying an optional additive public key tweak `t`
    /// (`d' = d + t mod n`, `Q' = Q + t * G`) on Party A's share so the resulting signature
    /// verifies under `Q' = Q_group + t * G`.
    pub fn prepare_mta_inputs_with_tweak(
        self,
        key: &P256ThresholdKeyShare,
        peer_r_point: &[u8; 65],
        msg_hash: &[u8; 32],
        tweak: Option<P256Scalar>,
    ) -> Result<([u8; 32], [P256Scalar; 2]), CoreError> {
        let peer_pt = P256Point::from_uncompressed_bytes(peer_r_point)?;
        let big_r = peer_pt.scalar_mul(self.k);
        if big_r.is_identity() {
            return Err(CoreError::FrostError(
                "degenerate P-256 signing nonce point",
            ));
        }
        let (rx_be, _) = big_r.to_affine_xy()?;
        let r = P256Scalar::from_be_bytes_mod_n(&rx_be);
        if r.is_zero() {
            return Err(CoreError::FrostError("degenerate zero ECDSA r"));
        }
        let phi = self.k.invert();
        let inputs = match key.party {
            PartyId::A => {
                let h = P256Scalar::from_be_bytes_mod_n(msg_hash);
                let d_a = match tweak {
                    Some(t) => key.secret_share.add(t),
                    None => key.secret_share,
                };
                let x0 = phi.mul(h).add(r.mul(phi).mul(d_a));
                let x1 = phi;
                [x0, x1]
            }
            PartyId::B => {
                let y0 = phi;
                let y1 = r.mul(phi).mul(key.secret_share);
                [y0, y1]
            }
        };
        Ok((r.to_be_bytes(), inputs))
    }

    /// Message-independent offline presignature MtA inputs (3 scalars, 768 OTs):
    ///
    /// - Party A (`x_in`): `[phi_a, phi_a * d_a, phi_a]`
    /// - Party B (`y_in`): `[phi_b, phi_b, phi_b * d_b]`
    ///
    /// After OT-MtA (`a_i + b_i = x_i * y_i mod n`):
    ///
    /// - `alpha_a = a_0`, `alpha_b = b_0` satisfy `alpha_a + alpha_b = k^-1`
    /// - `beta_a = a_1 + a_2`, `beta_b = b_1 + b_2` satisfy `beta_a + beta_b = k^-1 * d`
    ///
    /// Online 1-RTT signing for any `z = SHA256(msg)`: `s_i = alpha_i * z + r * beta_i mod n`.
    pub fn prepare_presign_mta_inputs(
        self,
        key: &P256ThresholdKeyShare,
        peer_r_point: &[u8; 65],
    ) -> Result<([u8; 32], [P256Scalar; 3]), CoreError> {
        let peer_pt = P256Point::from_uncompressed_bytes(peer_r_point)?;
        let big_r = peer_pt.scalar_mul(self.k);
        if big_r.is_identity() {
            return Err(CoreError::FrostError(
                "degenerate P-256 signing nonce point",
            ));
        }
        let (rx_be, _) = big_r.to_affine_xy()?;
        let r = P256Scalar::from_be_bytes_mod_n(&rx_be);
        if r.is_zero() {
            return Err(CoreError::FrostError("degenerate zero ECDSA r"));
        }
        let phi = self.k.invert();
        let inputs = match key.party {
            PartyId::A => [phi, phi.mul(key.secret_share), phi],
            PartyId::B => [phi, phi, phi.mul(key.secret_share)],
        };
        Ok((r.to_be_bytes(), inputs))
    }
}

/// Combines party A's local MtA sum `s_1` and party B's `s_2`, normalizes to low-`s`,
/// strictly verifies against `group_pubkey` and `msg_hash`, and returns ASN.1 DER bytes.
pub fn finalize_p256_threshold_signature(
    group_pubkey: &[u8; 65],
    msg_hash: &[u8; 32],
    r_be: &[u8; 32],
    s1: P256Scalar,
    s2: P256Scalar,
) -> Result<Vec<u8>, CoreError> {
    let s = s1.add(s2).normalize_low_s();
    if s.is_zero() {
        return Err(CoreError::FrostError("degenerate zero ECDSA s"));
    }
    let s_be = s.to_be_bytes();
    verify_p256_ecdsa_hash(group_pubkey, msg_hash, r_be, &s_be)?;
    Ok(encode_p256_ecdsa_der(r_be, &s_be))
}

/// Domain separation prefix for deterministic additive per-domain P-256 TLS key tweaking.
pub const CUSTOMER_TLS_TWEAK_DOMAIN_SEP: &[u8] = b"elektrine-customer-tls-tweak-v1\0";

/// Normalizes and validates a DNS hostname for customer Threshold-TLS key tweaking.
/// Accepts standard multi-label RFC 1123 hostnames (lowercase ASCII `[a-z0-9-]`,
/// no wildcards, no IPv4 literals, length 1..=253).
pub fn normalize_and_validate_tweak_domain(raw: &str) -> Result<String, CoreError> {
    let norm = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if norm.is_empty() || norm.len() > 253 || !norm.contains('.') {
        return Err(CoreError::FrostError("invalid customer TLS tweak_domain"));
    }
    let mut label_count = 0usize;
    let mut last_label = "";
    for label in norm.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(CoreError::FrostError("invalid customer TLS tweak_domain"));
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-'
            || bytes[bytes.len() - 1] == b'-'
            || !bytes
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return Err(CoreError::FrostError("invalid customer TLS tweak_domain"));
        }
        label_count += 1;
        last_label = label;
    }
    if label_count < 2 || last_label.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CoreError::FrostError("invalid customer TLS tweak_domain"));
    }
    Ok(norm)
}

/// Returns `true` iff `raw` is a valid customer Threshold-TLS tweak hostname.
pub fn is_valid_tweak_domain(raw: &str) -> bool {
    normalize_and_validate_tweak_domain(raw).is_ok()
}

/// Deterministically derives a non-zero additive P-256 scalar tweak `t` in `1..n` for a
/// customer domain and rotation epoch:
/// `t = SHA-256("elektrine-customer-tls-tweak-v1\0" || lowercase_trimmed_domain || "\0" || epoch_u64_be) mod n`
/// with a counter-suffix retry loop if the reduction ever yields 0.
pub fn derive_customer_tls_tweak(domain: &str, epoch: u64) -> P256Scalar {
    let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let epoch_be = epoch.to_be_bytes();
    let mut h = Sha256::new();
    h.update(CUSTOMER_TLS_TWEAK_DOMAIN_SEP);
    h.update(norm.as_bytes());
    h.update(b"\0");
    h.update(epoch_be);
    let digest: [u8; 32] = h.finalize().into();
    let t = P256Scalar::from_be_bytes_mod_n(&digest);
    if !t.is_zero() {
        return t;
    }
    let mut counter: u32 = 1;
    loop {
        let mut h2 = Sha256::new();
        h2.update(CUSTOMER_TLS_TWEAK_DOMAIN_SEP);
        h2.update(norm.as_bytes());
        h2.update(b"\0");
        h2.update(epoch_be);
        h2.update(b"\0");
        h2.update(counter.to_be_bytes());
        let d2: [u8; 32] = h2.finalize().into();
        let t2 = P256Scalar::from_be_bytes_mod_n(&d2);
        if !t2.is_zero() {
            return t2;
        }
        counter = counter.wrapping_add(1);
    }
}

/// Computes the additively tweaked uncompressed 65-byte SEC1 P-256 public key
/// `Q_domain = Q_group + tweak * G`.
pub fn tweak_p256_pubkey_uncompressed(
    group_pubkey: &[u8; 65],
    tweak: &P256Scalar,
) -> Result<[u8; 65], CoreError> {
    let q_group = P256Point::from_uncompressed_bytes(group_pubkey)?;
    let q_domain = q_group.add(P256Point::mul_generator(*tweak));
    if q_domain.is_identity() {
        return Err(CoreError::FrostError("degenerate tweaked P-256 public key"));
    }
    q_domain.to_uncompressed_bytes()
}

/// Computes `Q_domain = Q_group + tweak * G` from a 65-byte uncompressed SEC1 public key slice.
pub fn tweak_p256_pubkey(
    group_pubkey_sec1: &[u8],
    tweak: &P256Scalar,
) -> Result<Vec<u8>, CoreError> {
    let arr: [u8; 65] = group_pubkey_sec1.try_into().map_err(|_| {
        CoreError::FrostError("expected 65-byte uncompressed SEC1 P-256 public key")
    })?;
    Ok(tweak_p256_pubkey_uncompressed(&arr, tweak)?.to_vec())
}

// ----------------------------------------------------------------------------
// 2-of-N Shamir P-256 Key Shares (converts any 2-node quorum to 2-of-2 additive)
// ----------------------------------------------------------------------------

/// Shamir `2-of-N` P-256 private key share stored strictly in RAM on a Monarch node.
/// Any pair `{i, j}` multiplies its Shamir share by the Lagrange coefficient
/// `lambda_i = j / (j - i) mod n` to obtain a fresh 2-of-2 additive pair
/// `d_A + d_B = d mod n` for interactive OT-MtA ECDSA signing.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct P256ShamirKeyShare {
    #[zeroize(skip)]
    pub node_id: u16,
    #[zeroize(skip)]
    pub threshold: u16,
    #[zeroize(skip)]
    pub max_signers: u16,
    secret_share: P256Scalar,
    #[zeroize(skip)]
    group_pubkey: [u8; 65],
}

impl P256ShamirKeyShare {
    pub fn from_bytes(
        node_id: u16,
        threshold: u16,
        max_signers: u16,
        share_be: &[u8; 32],
        group_pubkey: &[u8; 65],
    ) -> Result<Self, CoreError> {
        if threshold != 2
            || !(2..=16).contains(&max_signers)
            || node_id < 1
            || node_id > max_signers
        {
            return Err(CoreError::FrostError(
                "invalid P-256 Shamir parameters (requires t=2, 2<=n<=16)",
            ));
        }
        let secret_share = P256Scalar::from_be_bytes_nonzero(share_be)?;
        let _ = P256Point::from_uncompressed_bytes(group_pubkey)?;
        Ok(Self {
            node_id,
            threshold,
            max_signers,
            secret_share,
            group_pubkey: *group_pubkey,
        })
    }

    pub fn signing_share_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.secret_share.to_be_bytes())
    }

    pub fn verifying_share_bytes(&self) -> Result<[u8; 65], CoreError> {
        P256Point::mul_generator(self.secret_share).to_uncompressed_bytes()
    }

    pub fn group_pubkey(&self) -> &[u8; 65] {
        &self.group_pubkey
    }

    /// Computes Lagrange coefficient `lambda_self = peer / (peer - self) mod n`
    /// for a 2-of-N signing quorum `{self.node_id, peer_node_id}`.
    pub fn lagrange_coeff_for_pair(self_id: u16, peer_id: u16) -> Result<P256Scalar, CoreError> {
        if self_id == 0 || peer_id == 0 || self_id == peer_id {
            return Err(CoreError::FrostError("invalid P-256 signer pair IDs"));
        }
        let x_i = P256Scalar::from_u64(u64::from(self_id));
        let x_j = P256Scalar::from_u64(u64::from(peer_id));
        let denom = x_j.sub(x_i);
        if denom.is_zero() {
            return Err(CoreError::FrostError("zero Lagrange denominator"));
        }
        Ok(x_j.mul(denom.invert()))
    }

    /// Converts this 2-of-N Shamir share into a 2-of-2 additive share for signing
    /// with `peer_node_id`.
    pub fn to_additive_2of2(
        &self,
        party: PartyId,
        peer_node_id: u16,
    ) -> Result<P256ThresholdKeyShare, CoreError> {
        if peer_node_id < 1 || peer_node_id > self.max_signers || peer_node_id == self.node_id {
            return Err(CoreError::FrostError(
                "invalid P-256 peer_node_id for quorum",
            ));
        }
        let lambda = Self::lagrange_coeff_for_pair(self.node_id, peer_node_id)?;
        let weighted = self.secret_share.mul(lambda);
        P256ThresholdKeyShare::from_additive_share_and_group_pubkey(
            party,
            weighted,
            self.group_pubkey,
        )
    }
}

/// Generates a fresh 2-of-N Shamir P-256 key ceremony (`f(x) = d + a_1 * x mod n`),
/// immediately zeroizing the polynomial coefficients before returning the shares.
pub fn p256_shamir_keygen_dealer(
    threshold: u16,
    max_signers: u16,
) -> Result<Vec<P256ShamirKeyShare>, CoreError> {
    if threshold != 2 || !(2..=16).contains(&max_signers) {
        return Err(CoreError::FrostError(
            "P-256 Shamir keygen requires threshold=2 and 2<=n<=16",
        ));
    }
    let mut d = P256Scalar::random_nonzero()?;
    let mut a1 = P256Scalar::random_nonzero()?;
    let group_pubkey = P256Point::mul_generator(d).to_uncompressed_bytes()?;
    let mut shares = Vec::with_capacity(usize::from(max_signers));
    for id in 1..=max_signers {
        let x = P256Scalar::from_u64(u64::from(id));
        let s_i = d.add(a1.mul(x));
        if s_i.is_zero() {
            d.zeroize();
            a1.zeroize();
            return Err(CoreError::FrostError("degenerate zero Shamir P-256 share"));
        }
        shares.push(P256ShamirKeyShare {
            node_id: id,
            threshold,
            max_signers,
            secret_share: s_i,
            group_pubkey,
        });
    }
    d.zeroize();
    a1.zeroize();
    Ok(shares)
}

// ----------------------------------------------------------------------------
// 2-of-N Threshold P-256 ECIES (Blind Control Plane origin sealing)
// ----------------------------------------------------------------------------

pub const BLIND_ORIGIN_HKDF_SALT: &[u8] = b"elektrine-blind-origin-salt-v1";
pub const BLIND_ORIGIN_AAD_PREFIX: &[u8] = b"elektrine-blind-origin-v1\0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlindOriginSealOutput {
    pub epk_uncompressed: [u8; 65],
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

impl P256ShamirKeyShare {
    /// Computes this node's Lagrange-weighted partial ECDH point
    /// `D_self = (lambda_self * s_self) * R` for a 2-of-N threshold ECIES decryption.
    pub fn ecdh_partial_share(
        &self,
        peer_node_id: u16,
        epk_uncompressed: &[u8; 65],
    ) -> Result<[u8; 65], CoreError> {
        if peer_node_id < 1 || peer_node_id > self.max_signers || peer_node_id == self.node_id {
            return Err(CoreError::FrostError(
                "invalid P-256 peer_node_id for threshold ECDH",
            ));
        }
        let epk_point = P256Point::from_uncompressed_bytes(epk_uncompressed)?;
        let lambda = Self::lagrange_coeff_for_pair(self.node_id, peer_node_id)?;
        let mut weighted = self.secret_share.mul(lambda);
        let partial = epk_point.scalar_mul(weighted);
        weighted.zeroize();
        partial.to_uncompressed_bytes()
    }

    /// Applies verified Feldman VSS zero-polynomial deltas (`g_m(0) = 0`) for
    /// Proactive Secret Sharing (PSS), rotating this node's Shamir share while
    /// keeping the group public key and underlying secret `d` invariant.
    pub fn apply_pss_deltas(
        &self,
        deltas_and_commitments: &[([u8; 32], [u8; 65])],
    ) -> Result<Self, CoreError> {
        if deltas_and_commitments.is_empty() {
            return Err(CoreError::FrostError("empty P-256 PSS delta set"));
        }
        let mut acc = self.secret_share;
        for (delta_be, commitment) in deltas_and_commitments {
            p256_pss_verify_delta(self.node_id, delta_be, commitment)?;
            let mut delta_scalar = P256Scalar::from_be_bytes_mod_n(delta_be);
            acc = acc.add(delta_scalar);
            delta_scalar.zeroize();
        }
        if acc.is_zero() {
            acc.zeroize();
            return Err(CoreError::FrostError("degenerate zero P-256 share after PSS"));
        }
        Ok(Self {
            node_id: self.node_id,
            threshold: self.threshold,
            max_signers: self.max_signers,
            secret_share: acc,
            group_pubkey: self.group_pubkey,
        })
    }

    /// Computes a blinded Lagrange recovery partial for a freshly rebooted peer
    /// `target_node_id` using two live peers `{self.node_id, other_live_id}`:
    /// `partial = L_{self -> target} * s_self + blind_delta mod n`.
    /// When the two live peers supply opposite blinds (`+b` and `-b`), the
    /// recovering node sums the two partials to obtain `f(target_node_id)`
    /// without learning either live peer's share or reconstructing `d`.
    pub fn pss_recovery_partial(
        &self,
        other_live_id: u16,
        target_node_id: u16,
        blind_scalar_be: &[u8; 32],
        add_blind: bool,
    ) -> Result<Zeroizing<[u8; 32]>, CoreError> {
        if other_live_id < 1
            || other_live_id > self.max_signers
            || target_node_id < 1
            || target_node_id > self.max_signers
            || other_live_id == self.node_id
            || target_node_id == self.node_id
            || target_node_id == other_live_id
        {
            return Err(CoreError::FrostError("invalid P-256 PSS recovery node IDs"));
        }
        let x_i = P256Scalar::from_u64(u64::from(self.node_id));
        let x_j = P256Scalar::from_u64(u64::from(other_live_id));
        let x_k = P256Scalar::from_u64(u64::from(target_node_id));
        let num = x_k.sub(x_j);
        let denom = x_i.sub(x_j);
        if denom.is_zero() {
            return Err(CoreError::FrostError("zero Lagrange denominator in PSS recovery"));
        }
        let lambda_at_k = num.mul(denom.invert());
        let mut weighted = self.secret_share.mul(lambda_at_k);
        let mut blind = P256Scalar::from_be_bytes_mod_n(blind_scalar_be);
        let mut masked = if add_blind {
            weighted.add(blind)
        } else {
            weighted.sub(blind)
        };
        let out = Zeroizing::new(masked.to_be_bytes());
        weighted.zeroize();
        blind.zeroize();
        masked.zeroize();
        Ok(out)
    }
}

/// Combines two 2-of-N partial P-256 ECDH points `D_a + D_b = d * R` and returns
/// the 32-byte big-endian X-coordinate matching WebCrypto ECDH `deriveBits`.
pub fn p256_ecdh_combine_partial_shares(
    share_a: &[u8; 65],
    share_b: &[u8; 65],
) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    let pt_a = P256Point::from_uncompressed_bytes(share_a)?;
    let pt_b = P256Point::from_uncompressed_bytes(share_b)?;
    let sum = pt_a.add(pt_b);
    let mut uncompressed = Zeroizing::new(sum.to_uncompressed_bytes()?);
    let mut x_coord = Zeroizing::new([0u8; 32]);
    x_coord.copy_from_slice(&uncompressed[1..33]);
    zeroize_with_fence(&mut *uncompressed);
    Ok(x_coord)
}

pub fn derive_blind_origin_aead_key(shared_x: &[u8; 32], host: &str) -> Zeroizing<[u8; 32]> {
    let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let mut info = Vec::with_capacity(BLIND_ORIGIN_AAD_PREFIX.len() + norm.len());
    info.extend_from_slice(BLIND_ORIGIN_AAD_PREFIX);
    info.extend_from_slice(norm.as_bytes());
    let hk = hkdf::Hkdf::<Sha256>::new(Some(BLIND_ORIGIN_HKDF_SALT), shared_x);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(&info, &mut *key)
        .expect("HKDF-SHA256 32-byte expand cannot fail");
    key
}

/// Seals a customer origin payload to Monarch's 2-of-N P-256 group public key using
/// standard P-256 ECDH + HKDF-SHA256 + AES-256-GCM (WebCrypto-compatible).
pub fn seal_blind_origin_p256(
    group_pubkey: &[u8; 65],
    host: &str,
    plaintext: &[u8],
) -> Result<BlindOriginSealOutput, CoreError> {
    use aes_gcm::aead::{Aead as AesAead, Payload as AesPayload};
    use aes_gcm::{Aes256Gcm, KeyInit as AesKeyInit};

    let q_point = P256Point::from_uncompressed_bytes(group_pubkey)?;
    let mut r = P256Scalar::random_nonzero()?;
    let epk_uncompressed = P256Point::mul_generator(r).to_uncompressed_bytes()?;
    let shared_point = q_point.scalar_mul(r);
    r.zeroize();
    let mut shared_uncompressed = Zeroizing::new(shared_point.to_uncompressed_bytes()?);
    let mut shared_x = Zeroizing::new([0u8; 32]);
    shared_x.copy_from_slice(&shared_uncompressed[1..33]);
    zeroize_with_fence(&mut *shared_uncompressed);

    let aead_key = derive_blind_origin_aead_key(&shared_x, host);
    zeroize_with_fence(&mut *shared_x);

    let mut nonce = [0u8; 12];
    fill_random(&mut nonce)?;
    let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let mut aad = Vec::with_capacity(BLIND_ORIGIN_AAD_PREFIX.len() + norm.len());
    aad.extend_from_slice(BLIND_ORIGIN_AAD_PREFIX);
    aad.extend_from_slice(norm.as_bytes());

    let cipher = Aes256Gcm::new((&*aead_key).into());
    let ciphertext = cipher
        .encrypt(
            (&nonce).into(),
            AesPayload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CoreError::AeadSealFailed)?;

    Ok(BlindOriginSealOutput {
        epk_uncompressed,
        nonce,
        ciphertext,
    })
}

/// Opens a sealed blind-origin envelope using the threshold-reconstructed ECDH X-coordinate.
pub fn open_blind_origin_p256(
    shared_x: &[u8; 32],
    host: &str,
    nonce: &[u8; 12],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    use aes_gcm::aead::{Aead as AesAead, Payload as AesPayload};
    use aes_gcm::{Aes256Gcm, KeyInit as AesKeyInit};

    let aead_key = derive_blind_origin_aead_key(shared_x, host);
    let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let mut aad = Vec::with_capacity(BLIND_ORIGIN_AAD_PREFIX.len() + norm.len());
    aad.extend_from_slice(BLIND_ORIGIN_AAD_PREFIX);
    aad.extend_from_slice(norm.as_bytes());

    let cipher = Aes256Gcm::new((&*aead_key).into());
    let plain = cipher
        .decrypt(
            nonce.into(),
            AesPayload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| CoreError::AeadOpenFailed)?;
    Ok(Zeroizing::new(plain))
}

// ----------------------------------------------------------------------------
// Proactive Secret Sharing (PSS) for 2-of-N P-256 Shamir shares
// ----------------------------------------------------------------------------

pub struct P256PssContribution {
    pub sender_node_id: u16,
    pub max_signers: u16,
    /// Feldman VSS commitment `C_i = a_i * G` for zero-constant polynomial `g_i(x) = a_i * x`.
    pub commitment: [u8; 65],
    /// Evaluated deltas `(receiver_node_id, g_i(receiver_node_id) mod n)`.
    pub deltas: Vec<(u16, Zeroizing<[u8; 32]>)>,
}

/// Generates one node's zero-constant degree-1 PSS refresh polynomial `g(x) = 0 + a * x mod n`.
pub fn p256_pss_generate_contribution(
    sender_node_id: u16,
    max_signers: u16,
) -> Result<P256PssContribution, CoreError> {
    if !(2..=16).contains(&max_signers) || sender_node_id < 1 || sender_node_id > max_signers {
        return Err(CoreError::FrostError("invalid P-256 PSS parameters"));
    }
    let mut a = P256Scalar::random_nonzero()?;
    let commitment = P256Point::mul_generator(a).to_uncompressed_bytes()?;
    let mut deltas = Vec::with_capacity(usize::from(max_signers));
    for recv_id in 1..=max_signers {
        let x = P256Scalar::from_u64(u64::from(recv_id));
        let mut delta = a.mul(x);
        deltas.push((recv_id, Zeroizing::new(delta.to_be_bytes())));
        delta.zeroize();
    }
    a.zeroize();
    Ok(P256PssContribution {
        sender_node_id,
        max_signers,
        commitment,
        deltas,
    })
}

/// Verifies Feldman VSS equation `delta * G == receiver_node_id * C` proving
/// `g(0) == 0` and `delta == g(receiver_node_id)`.
pub fn p256_pss_verify_delta(
    receiver_node_id: u16,
    delta_be: &[u8; 32],
    commitment_uncompressed: &[u8; 65],
) -> Result<(), CoreError> {
    if receiver_node_id == 0 {
        return Err(CoreError::FrostError("invalid P-256 PSS receiver_node_id"));
    }
    let delta = P256Scalar::from_be_bytes_nonzero(delta_be)?;
    let comm_pt = P256Point::from_uncompressed_bytes(commitment_uncompressed)?;
    let lhs = P256Point::mul_generator(delta).to_uncompressed_bytes()?;
    let rhs = comm_pt
        .scalar_mul(P256Scalar::from_u64(u64::from(receiver_node_id)))
        .to_uncompressed_bytes()?;
    if lhs != rhs {
        return Err(CoreError::FrostError(
            "P-256 PSS Feldman VSS verification failed",
        ));
    }
    Ok(())
}

/// Combines two blinded recovery partials from two live peers to reconstruct
/// the recovering node's current-epoch Shamir share.
pub fn p256_pss_combine_recovery_partials(
    target_node_id: u16,
    threshold: u16,
    max_signers: u16,
    group_pubkey: &[u8; 65],
    partial_a_be: &[u8; 32],
    partial_b_be: &[u8; 32],
) -> Result<P256ShamirKeyShare, CoreError> {
    let mut pa = P256Scalar::from_be_bytes_mod_n(partial_a_be);
    let mut pb = P256Scalar::from_be_bytes_mod_n(partial_b_be);
    let mut sum = pa.add(pb);
    pa.zeroize();
    pb.zeroize();
    let mut share_be = Zeroizing::new(sum.to_be_bytes());
    sum.zeroize();
    let res = P256ShamirKeyShare::from_bytes(
        target_node_id,
        threshold,
        max_signers,
        &share_be,
        group_pubkey,
    );
    zeroize_with_fence(&mut *share_be);
    res
}

/// Verifies that a recovered 2-of-N P-256 Shamir share `s_target = f(target_node_id)`
/// is cryptographically consistent with BOTH live helpers' verifying shares
/// `Y_a = s_a * G`, `Y_b = s_b * G` AND the pinned `group_pubkey = f(0) * G`:
/// 1. `L_{a->0} * Y_a + L_{b->0} * Y_b == group_pubkey`
/// 2. `L_{a->target} * Y_a + L_{b->target} * Y_b == s_target * G`
pub fn p256_pss_verify_recovered_share(
    recovered: &P256ShamirKeyShare,
    helper_a_id: u16,
    helper_a_verifying_share: &[u8; 65],
    helper_b_id: u16,
    helper_b_verifying_share: &[u8; 65],
) -> Result<(), CoreError> {
    let target_id = recovered.node_id;
    let max_signers = recovered.max_signers;
    if helper_a_id < 1
        || helper_a_id > max_signers
        || helper_b_id < 1
        || helper_b_id > max_signers
        || helper_a_id == helper_b_id
        || helper_a_id == target_id
        || helper_b_id == target_id
    {
        return Err(CoreError::FrostError(
            "invalid helper IDs in P-256 PSS recovery verification",
        ));
    }

    let ya = P256Point::from_uncompressed_bytes(helper_a_verifying_share)?;
    let yb = P256Point::from_uncompressed_bytes(helper_b_verifying_share)?;

    // Check 1: Lagrange interpolation at x = 0 must equal group_pubkey.
    let la0 = P256ShamirKeyShare::lagrange_coeff_for_pair(helper_a_id, helper_b_id)?;
    let lb0 = P256ShamirKeyShare::lagrange_coeff_for_pair(helper_b_id, helper_a_id)?;
    let interp_group = ya
        .scalar_mul(la0)
        .add(yb.scalar_mul(lb0))
        .to_uncompressed_bytes()?;
    if !bool::from(interp_group.ct_eq(recovered.group_pubkey())) {
        return Err(CoreError::FrostError(
            "P-256 PSS recovery helpers inconsistent with group_pubkey",
        ));
    }

    // Check 2: Lagrange interpolation at x = target_id must equal recovered verifying share.
    let xa = P256Scalar::from_u64(u64::from(helper_a_id));
    let xb = P256Scalar::from_u64(u64::from(helper_b_id));
    let xt = P256Scalar::from_u64(u64::from(target_id));
    let lat = xt.sub(xb).mul(xa.sub(xb).invert());
    let lbt = xt.sub(xa).mul(xb.sub(xa).invert());
    let expected_target_pt = ya
        .scalar_mul(lat)
        .add(yb.scalar_mul(lbt))
        .to_uncompressed_bytes()?;
    let actual_target_pt = recovered.verifying_share_bytes()?;
    if !bool::from(expected_target_pt.ct_eq(&actual_target_pt)) {
        return Err(CoreError::FrostError(
            "P-256 PSS recovered share failed Feldman consistency check",
        ));
    }
    Ok(())
}

// ----------------------------------------------------------------------------
// End-to-End Encrypted PSS Transport (X25519 + HKDF-SHA256 + XChaCha20-Poly1305)
// ----------------------------------------------------------------------------

/// Length of an X25519 PSS transport public key (32 bytes).
pub const PSS_TRANSPORT_PK_LEN: usize = 32;

/// Length of a sealed 32-byte PSS scalar (`24-byte nonce || 32-byte ct || 16-byte tag`).
pub const PSS_SEALED_SCALAR_LEN: usize = 24 + 32 + 16;

/// Node-scoped X25519 transport keypair used to encrypt PSS refresh deltas and
/// recovery partials end-to-end between Monarch nodes so the coordinator never
/// sees plaintext deltas or recovery partials.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PssTransportKeypair {
    secret: [u8; 32],
    #[zeroize(skip)]
    public: [u8; PSS_TRANSPORT_PK_LEN],
}

impl PssTransportKeypair {
    pub fn generate() -> Result<Self, CoreError> {
        let mut raw = Zeroizing::new([0u8; 32]);
        fill_random(&mut *raw)?;
        let sk = X25519Secret::from(*raw);
        let pk = X25519PublicKey::from(&sk).to_bytes();
        zeroize_with_fence(&mut *raw);
        Ok(Self {
            secret: sk.to_bytes(),
            public: pk,
        })
    }

    pub fn public_key_bytes(&self) -> [u8; PSS_TRANSPORT_PK_LEN] {
        self.public
    }

    fn diffie_hellman_nonzero(
        &self,
        peer_pk: &[u8; PSS_TRANSPORT_PK_LEN],
    ) -> Result<Zeroizing<[u8; 32]>, CoreError> {
        let sk = X25519Secret::from(self.secret);
        let shared = Zeroizing::new(
            sk.diffie_hellman(&X25519PublicKey::from(*peer_pk))
                .to_bytes(),
        );
        if bool::from((*shared).ct_eq(&[0u8; 32])) {
            return Err(CoreError::FrostError(
                "low-order X25519 peer public key in PSS transport",
            ));
        }
        Ok(shared)
    }
}

#[allow(clippy::too_many_arguments)]
fn derive_pss_transport_aead_key_and_aad(
    shared_secret: &[u8; 32],
    domain: &str,
    key_id: &str,
    epoch: u64,
    from_node_id: u16,
    to_node_id: u16,
    sender_pk: &[u8; 32],
    recipient_pk: &[u8; 32],
    session_id: Option<&str>,
) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>), CoreError> {
    if let Some(sid) = session_id {
        if sid.is_empty() || sid.len() > 128 || sid.as_bytes().contains(&0) {
            return Err(CoreError::FrostError("invalid PSS transport session_id"));
        }
    }
    let sid_extra = session_id.map_or(0, |s| s.len() + 5);
    let mut info = Vec::with_capacity(112 + domain.len() + key_id.len() + sid_extra);
    if session_id.is_some() {
        info.extend_from_slice(b"elektrine-pss-transport-key-v2\0");
    } else {
        info.extend_from_slice(b"elektrine-pss-transport-key-v1\0");
    }
    info.extend_from_slice(domain.as_bytes());
    info.push(0);
    info.extend_from_slice(key_id.as_bytes());
    info.push(0);
    info.extend_from_slice(&epoch.to_be_bytes());
    info.extend_from_slice(&from_node_id.to_be_bytes());
    info.extend_from_slice(&to_node_id.to_be_bytes());
    info.extend_from_slice(sender_pk);
    info.extend_from_slice(recipient_pk);
    if let Some(sid) = session_id {
        info.extend_from_slice(&(sid.len() as u32).to_be_bytes());
        info.extend_from_slice(sid.as_bytes());
    }

    let salt: &[u8] = if session_id.is_some() {
        b"elektrine-pss-transport-v2"
    } else {
        b"elektrine-pss-transport-v1"
    };
    let hk = Hkdf::<Sha256>::new(Some(salt), shared_secret);
    let mut aead_key = Zeroizing::new([0u8; 32]);
    hk.expand(&info, &mut *aead_key)
        .map_err(|_| CoreError::FrostError("PSS transport HKDF expand failed"))?;

    let mut aad = Vec::with_capacity(112 + domain.len() + key_id.len() + sid_extra);
    if session_id.is_some() {
        aad.extend_from_slice(b"elektrine-pss-transport-aad-v2\0");
    } else {
        aad.extend_from_slice(b"elektrine-pss-transport-aad-v1\0");
    }
    aad.extend_from_slice(domain.as_bytes());
    aad.push(0);
    aad.extend_from_slice(key_id.as_bytes());
    aad.push(0);
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad.extend_from_slice(&from_node_id.to_be_bytes());
    aad.extend_from_slice(&to_node_id.to_be_bytes());
    aad.extend_from_slice(sender_pk);
    aad.extend_from_slice(recipient_pk);
    if let Some(sid) = session_id {
        aad.extend_from_slice(&(sid.len() as u32).to_be_bytes());
        aad.extend_from_slice(sid.as_bytes());
    }

    Ok((aead_key, aad))
}

#[allow(clippy::too_many_arguments)]
fn pss_seal_scalar_inner(
    sender_kp: &PssTransportKeypair,
    recipient_pk: &[u8; PSS_TRANSPORT_PK_LEN],
    domain: &str,
    key_id: &str,
    epoch: u64,
    from_node_id: u16,
    to_node_id: u16,
    session_id: Option<&str>,
    scalar_bytes: &[u8; 32],
) -> Result<[u8; PSS_SEALED_SCALAR_LEN], CoreError> {
    let shared = sender_kp.diffie_hellman_nonzero(recipient_pk)?;
    let (aead_key, aad) = derive_pss_transport_aead_key_and_aad(
        &shared,
        domain,
        key_id,
        epoch,
        from_node_id,
        to_node_id,
        &sender_kp.public,
        recipient_pk,
        session_id,
    )?;

    let mut nonce = [0u8; 24];
    fill_random(&mut nonce)?;
    let cipher = XChaCha20Poly1305::new((&*aead_key).into());
    let ct = cipher
        .encrypt(
            (&nonce).into(),
            XChaChaPayload {
                msg: scalar_bytes,
                aad: &aad,
            },
        )
        .map_err(|_| CoreError::AeadSealFailed)?;
    if ct.len() != 48 {
        return Err(CoreError::AeadSealFailed);
    }
    let mut out = [0u8; PSS_SEALED_SCALAR_LEN];
    out[..24].copy_from_slice(&nonce);
    out[24..].copy_from_slice(&ct);
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn pss_open_scalar_inner(
    recipient_kp: &PssTransportKeypair,
    sender_pk: &[u8; PSS_TRANSPORT_PK_LEN],
    domain: &str,
    key_id: &str,
    epoch: u64,
    from_node_id: u16,
    to_node_id: u16,
    session_id: Option<&str>,
    sealed: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    if sealed.len() != PSS_SEALED_SCALAR_LEN {
        return Err(CoreError::AeadOpenFailed);
    }
    let shared = recipient_kp.diffie_hellman_nonzero(sender_pk)?;
    let (aead_key, aad) = derive_pss_transport_aead_key_and_aad(
        &shared,
        domain,
        key_id,
        epoch,
        from_node_id,
        to_node_id,
        sender_pk,
        &recipient_kp.public,
        session_id,
    )?;

    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&sealed[..24]);
    let cipher = XChaCha20Poly1305::new((&*aead_key).into());
    let plain = Zeroizing::new(
        cipher
            .decrypt(
                (&nonce).into(),
                XChaChaPayload {
                    msg: &sealed[24..],
                    aad: &aad,
                },
            )
            .map_err(|_| CoreError::AeadOpenFailed)?,
    );
    if plain.len() != 32 {
        return Err(CoreError::AeadOpenFailed);
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&plain);
    Ok(out)
}

/// Seals a 32-byte PSS scalar (refresh delta or recovery partial) end-to-end using
/// X25519 + HKDF-SHA256 + XChaCha20-Poly1305 with domain-separated AAD binding
/// `(domain, key_id, epoch, from_node_id, to_node_id, sender_pk, recipient_pk)`.
#[allow(clippy::too_many_arguments)]
pub fn pss_seal_scalar(
    sender_kp: &PssTransportKeypair,
    recipient_pk: &[u8; PSS_TRANSPORT_PK_LEN],
    domain: &str,
    key_id: &str,
    epoch: u64,
    from_node_id: u16,
    to_node_id: u16,
    scalar_bytes: &[u8; 32],
) -> Result<[u8; PSS_SEALED_SCALAR_LEN], CoreError> {
    pss_seal_scalar_inner(
        sender_kp,
        recipient_pk,
        domain,
        key_id,
        epoch,
        from_node_id,
        to_node_id,
        None,
        scalar_bytes,
    )
}

/// Decrypts a 32-byte PSS scalar sealed with `pss_seal_scalar`.
#[allow(clippy::too_many_arguments)]
pub fn pss_open_scalar(
    recipient_kp: &PssTransportKeypair,
    sender_pk: &[u8; PSS_TRANSPORT_PK_LEN],
    domain: &str,
    key_id: &str,
    epoch: u64,
    from_node_id: u16,
    to_node_id: u16,
    sealed: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    pss_open_scalar_inner(
        recipient_kp,
        sender_pk,
        domain,
        key_id,
        epoch,
        from_node_id,
        to_node_id,
        None,
        sealed,
    )
}

/// Seals a 32-byte PSS scalar bound to an explicit single-use `session_id` (such as
/// `recovery_id`) in both HKDF key derivation info and XChaCha20-Poly1305 AEAD AAD so
/// ciphertexts from distinct recovery sessions in the same epoch cannot be mixed or replayed.
#[allow(clippy::too_many_arguments)]
pub fn pss_seal_scalar_with_session(
    sender_kp: &PssTransportKeypair,
    recipient_pk: &[u8; PSS_TRANSPORT_PK_LEN],
    domain: &str,
    key_id: &str,
    epoch: u64,
    from_node_id: u16,
    to_node_id: u16,
    session_id: &str,
    scalar_bytes: &[u8; 32],
) -> Result<[u8; PSS_SEALED_SCALAR_LEN], CoreError> {
    pss_seal_scalar_inner(
        sender_kp,
        recipient_pk,
        domain,
        key_id,
        epoch,
        from_node_id,
        to_node_id,
        Some(session_id),
        scalar_bytes,
    )
}

/// Decrypts a 32-byte PSS scalar sealed with `pss_seal_scalar_with_session`.
#[allow(clippy::too_many_arguments)]
pub fn pss_open_scalar_with_session(
    recipient_kp: &PssTransportKeypair,
    sender_pk: &[u8; PSS_TRANSPORT_PK_LEN],
    domain: &str,
    key_id: &str,
    epoch: u64,
    from_node_id: u16,
    to_node_id: u16,
    session_id: &str,
    sealed: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    pss_open_scalar_inner(
        recipient_kp,
        sender_pk,
        domain,
        key_id,
        epoch,
        from_node_id,
        to_node_id,
        Some(session_id),
        sealed,
    )
}

/// Derives a symmetric pairwise recovery blinding scalar between two live Monarch
/// helpers via X25519 ECDH + HKDF-SHA256 so the coordinator never chooses or sees
/// the blinding scalar. Returns `(blind_be, add_blind)` where the lower `node_id`
/// adds `+blind` and the higher `node_id` subtracts `-blind` so the blind cancels
/// exactly upon summing the decrypted partials at `target_node_id`.
#[allow(clippy::too_many_arguments)]
pub fn pss_derive_pairwise_recovery_blind(
    own_kp: &PssTransportKeypair,
    other_helper_pk: &[u8; PSS_TRANSPORT_PK_LEN],
    key_id: &str,
    epoch: u64,
    target_node_id: u16,
    own_node_id: u16,
    other_node_id: u16,
    recovery_id: &str,
) -> Result<(Zeroizing<[u8; 32]>, bool), CoreError> {
    if own_node_id == 0
        || other_node_id == 0
        || target_node_id == 0
        || own_node_id == other_node_id
        || own_node_id == target_node_id
        || other_node_id == target_node_id
        || recovery_id.is_empty()
        || recovery_id.len() > 128
    {
        return Err(CoreError::FrostError(
            "invalid parameters for pairwise PSS recovery blind",
        ));
    }

    let shared = own_kp.diffie_hellman_nonzero(other_helper_pk)?;
    let add_blind = own_node_id < other_node_id;
    let (min_id, min_pk, max_id, max_pk) = if add_blind {
        (own_node_id, &own_kp.public, other_node_id, other_helper_pk)
    } else {
        (other_node_id, other_helper_pk, own_node_id, &own_kp.public)
    };

    let mut info = Vec::with_capacity(128 + key_id.len() + recovery_id.len());
    info.extend_from_slice(b"elektrine-pss-recover-blind-v1\0");
    info.extend_from_slice(key_id.as_bytes());
    info.push(0);
    info.extend_from_slice(&epoch.to_be_bytes());
    info.extend_from_slice(&target_node_id.to_be_bytes());
    info.extend_from_slice(&min_id.to_be_bytes());
    info.extend_from_slice(&max_id.to_be_bytes());
    info.extend_from_slice(min_pk);
    info.extend_from_slice(max_pk);
    info.extend_from_slice(recovery_id.as_bytes());

    let hk = Hkdf::<Sha256>::new(Some(b"elektrine-pss-recover-v1"), &*shared);
    let mut wide = Zeroizing::new([0u8; 64]);
    hk.expand(&info, &mut *wide)
        .map_err(|_| CoreError::FrostError("PSS recovery blind HKDF expand failed"))?;
    let lo = U256::from_le_slice(&wide[..32]);
    let hi = U256::from_le_slice(&wide[32..]);
    let v = U256::rem_wide((lo, hi), &NonZero::new(P256_N).unwrap());
    let scalar = if v.ct_eq(&U256::ZERO).to_bool() {
        P256Scalar::ONE
    } else {
        P256Scalar(v)
    };
    Ok((Zeroizing::new(scalar.to_be_bytes()), add_blind))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BaseOtSender, IknpReceiver, IknpSender, base_ot_receiver_respond};

    fn setup_iknp() -> (IknpSender, IknpReceiver) {
        let (base_s, s_bytes) = BaseOtSender::start().unwrap();
        let mut delta = [0u8; 16];
        fill_random(&mut delta).unwrap();
        let (base_r_keys, r_pts) = base_ot_receiver_respond(&s_bytes, delta).unwrap();
        let base_s_keys = base_s.finish(&r_pts).unwrap();
        (
            IknpSender::from_base_receiver(base_r_keys),
            IknpReceiver::from_base_sender(base_s_keys),
        )
    }

    #[test]
    fn dealerless_2of2_p256_ecdsa_produces_valid_der_signature() {
        let (da, qa, ra, za) = P256ThresholdKeyShare::generate_dkg_contribution().unwrap();
        let (db, qb, rb, zb) = P256ThresholdKeyShare::generate_dkg_contribution().unwrap();
        P256ThresholdKeyShare::verify_dkg_pok(&qa, &ra, &za).unwrap();
        P256ThresholdKeyShare::verify_dkg_pok(&qb, &rb, &zb).unwrap();

        let key_a =
            P256ThresholdKeyShare::from_share_and_peer_pubkey(PartyId::A, &da, &qb).unwrap();
        let key_b =
            P256ThresholdKeyShare::from_share_and_peer_pubkey(PartyId::B, &db, &qa).unwrap();
        assert_eq!(key_a.group_pubkey(), key_b.group_pubkey());

        let msg_hash: [u8; 32] = Sha256::digest(b"TLS 1.3, server CertificateVerify test").into();
        let nonce_a = P256ThresholdNonce::generate().unwrap();
        let nonce_b = P256ThresholdNonce::generate().unwrap();
        let r1 = nonce_a.pub_point;
        let r2 = nonce_b.pub_point;
        let c1 = commit_p256_nonce_point(&r1);
        assert_eq!(commit_p256_nonce_point(&r1), c1);

        let (r_a, x_in) = nonce_a.prepare_mta_inputs(&key_a, &r2, &msg_hash).unwrap();
        let (r_b, y_in) = nonce_b.prepare_mta_inputs(&key_b, &r1, &msg_hash).unwrap();
        assert_eq!(r_a, r_b);

        let (mut iknp_s, mut iknp_r) = setup_iknp();
        let choices = mta_p256_pack_choice_bits(&y_in);
        let (mat, r_batch) = iknp_r.extend(&choices, 512).unwrap();
        let s_batch = iknp_s.process_matrix(&mat).unwrap();
        let (alpha, cts) = ot_mta_p256_sender(&x_in, &s_batch).unwrap();
        let beta = ot_mta_p256_receiver(&y_in, &cts, &r_batch).unwrap();

        let s1 = alpha[0].add(alpha[1]);
        let s2 = beta[0].add(beta[1]);
        let der_sig =
            finalize_p256_threshold_signature(key_a.group_pubkey(), &msg_hash, &r_a, s1, s2)
                .unwrap();
        assert_eq!(der_sig[0], 0x30);
    }

    #[test]
    fn shamir_2of3_p256_every_pair_produces_valid_der_signature() {
        let shares = p256_shamir_keygen_dealer(2, 3).unwrap();
        assert_eq!(shares.len(), 3);
        let group_pk = *shares[0].group_pubkey();
        let msg_hash: [u8; 32] = Sha256::digest(b"TLS 1.3, server CertificateVerify 2-of-3").into();

        for &(idx_a, idx_b) in &[(0usize, 1usize), (0, 2), (1, 2)] {
            let sa = &shares[idx_a];
            let sb = &shares[idx_b];
            let key_a = sa.to_additive_2of2(PartyId::A, sb.node_id).unwrap();
            let key_b = sb.to_additive_2of2(PartyId::B, sa.node_id).unwrap();
            assert_eq!(key_a.group_pubkey(), &group_pk);
            assert_eq!(key_b.group_pubkey(), &group_pk);

            let nonce_a = P256ThresholdNonce::generate().unwrap();
            let nonce_b = P256ThresholdNonce::generate().unwrap();
            let r1 = nonce_a.pub_point;
            let r2 = nonce_b.pub_point;

            let (r_a, x_in) = nonce_a.prepare_mta_inputs(&key_a, &r2, &msg_hash).unwrap();
            let (r_b, y_in) = nonce_b.prepare_mta_inputs(&key_b, &r1, &msg_hash).unwrap();
            assert_eq!(r_a, r_b);

            let (mut iknp_s, mut iknp_r) = setup_iknp();
            let choices = mta_p256_pack_choice_bits(&y_in);
            let (mat, r_batch) = iknp_r.extend(&choices, 512).unwrap();
            let s_batch = iknp_s.process_matrix(&mat).unwrap();
            let (alpha, cts) = ot_mta_p256_sender(&x_in, &s_batch).unwrap();
            let beta = ot_mta_p256_receiver(&y_in, &cts, &r_batch).unwrap();

            let s1 = alpha[0].add(alpha[1]);
            let s2 = beta[0].add(beta[1]);
            let der_sig =
                finalize_p256_threshold_signature(&group_pk, &msg_hash, &r_a, s1, s2).unwrap();
            assert_eq!(der_sig[0], 0x30);
        }
    }

    #[test]
    fn complete_projective_p256_handles_all_edge_cases() {
        let g = P256Point::GENERATOR;
        let id = P256Point::IDENTITY;

        // O + O = O, 2*O = O
        assert!(id.add(id).is_identity());
        assert!(id.double().is_identity());

        // O + G = G, G + O = G
        assert_eq!(
            id.add(g).to_uncompressed_bytes().unwrap(),
            g.to_uncompressed_bytes().unwrap()
        );
        assert_eq!(
            g.add(id).to_uncompressed_bytes().unwrap(),
            g.to_uncompressed_bytes().unwrap()
        );

        // G + G = 2G = scalar_mul(2)
        let g2_add = g.add(g).to_uncompressed_bytes().unwrap();
        let g2_dbl = g.double().to_uncompressed_bytes().unwrap();
        let g2_mul = P256Point::mul_generator(P256Scalar::from_u64(2))
            .to_uncompressed_bytes()
            .unwrap();
        assert_eq!(g2_add, g2_dbl);
        assert_eq!(g2_add, g2_mul);

        // G + (-G) = O
        let neg_g = P256Point::mul_generator(P256Scalar::ONE.neg());
        assert!(g.add(neg_g).is_identity());

        // 0*G = O, 1*G = G, (n-1)*G + G = O
        assert!(P256Point::mul_generator(P256Scalar::ZERO).is_identity());
        assert_eq!(
            P256Point::mul_generator(P256Scalar::ONE)
                .to_uncompressed_bytes()
                .unwrap(),
            g.to_uncompressed_bytes().unwrap()
        );
        // Scalar with many trailing zeros exercises repeated IDENTITY + base before first set bit.
        let mut trailing_zero_scalar_be = [0u8; 32];
        trailing_zero_scalar_be[0] = 0x80; // 2^255
        let s_tz = P256Scalar::from_be_bytes_mod_n(&trailing_zero_scalar_be);
        let p_tz = P256Point::mul_generator(s_tz);
        let p_tz_neg = P256Point::mul_generator(s_tz.neg());
        assert!(p_tz.add(p_tz_neg).is_identity());
    }

    #[test]
    fn p256_scalar_zeroize_clears_secret_value() {
        let mut s = P256Scalar::random_nonzero().unwrap();
        assert!(!s.is_zero());
        s.zeroize();
        assert!(s.is_zero());
        assert_eq!(s.to_be_bytes(), [0u8; 32]);
    }

    #[test]
    fn dkls19_checked_mta_2of2_ecdsa_succeeds_and_aborts_on_malicious_sender() {
        let (da, qa, ra, za) = P256ThresholdKeyShare::generate_dkg_contribution().unwrap();
        let (db, qb, rb, zb) = P256ThresholdKeyShare::generate_dkg_contribution().unwrap();
        P256ThresholdKeyShare::verify_dkg_pok(&qa, &ra, &za).unwrap();
        P256ThresholdKeyShare::verify_dkg_pok(&qb, &rb, &zb).unwrap();

        let key_a =
            P256ThresholdKeyShare::from_share_and_peer_pubkey(PartyId::A, &da, &qb).unwrap();
        let key_b =
            P256ThresholdKeyShare::from_share_and_peer_pubkey(PartyId::B, &db, &qa).unwrap();
        let msg_hash: [u8; 32] = Sha256::digest(b"DKLS19 maliciously-secure ECDSA test").into();

        let nonce_a = P256ThresholdNonce::generate().unwrap();
        let nonce_b = P256ThresholdNonce::generate().unwrap();
        let r1 = nonce_a.pub_point;
        let r2 = nonce_b.pub_point;

        let (r_a, x_in) = nonce_a.prepare_mta_inputs(&key_a, &r2, &msg_hash).unwrap();
        let (r_b, y_in) = nonce_b.prepare_mta_inputs(&key_b, &r1, &msg_hash).unwrap();
        assert_eq!(r_a, r_b);

        let session_ctx = b"dkls19-test-session-1";
        let (check_bases, expected_x_pts) =
            dkls_p256_signing_check_points(&r1, &qa, &r_a, &msg_hash).unwrap();

        let (mut iknp_s, mut iknp_r) = setup_iknp();
        let enc = dkls_mta_p256_prepare_choices(&y_in, session_ctx).unwrap();
        let (mat, r_batch) = iknp_r
            .extend(&enc.choice_bits, y_in.len() * DKLS_MTA_GADGET_BITS)
            .unwrap();
        let s_batch = iknp_s.process_matrix(&mat).unwrap();

        let (alpha, proof) =
            dkls_mta_p256_sender(&x_in, &check_bases, session_ctx, &s_batch).unwrap();
        let beta = dkls_mta_p256_receiver(
            &enc,
            &expected_x_pts,
            &check_bases,
            session_ctx,
            &proof,
            &r_batch,
        )
        .unwrap();

        let der = finalize_p256_threshold_signature(
            key_a.group_pubkey(),
            &msg_hash,
            &r_a,
            alpha[0].add(alpha[1]),
            beta[0].add(beta[1]),
        )
        .unwrap();
        assert_eq!(der[0], 0x30);

        // Attack 1: Malicious sender tampers with an MtA ciphertext (selective-failure probe)
        // -> must abort on consistency check (find a 1-bit index so receiver opens ct).
        let mut tampered_ct = proof.clone();
        let mut flipped_idx = 0usize;
        for idx in 0..(y_in.len() * DKLS_MTA_GADGET_BITS) {
            if ((enc.choice_bits[idx / 8] >> (idx % 8)) & 1) == 1 {
                flipped_idx = idx;
                break;
            }
        }
        tampered_ct.cts[flipped_idx][0] ^= 0x01;
        assert!(
            dkls_mta_p256_receiver(
                &enc,
                &expected_x_pts,
                &check_bases,
                session_ctx,
                &tampered_ct,
                &r_batch,
            )
            .is_err()
        );

        // Attack 2: Malicious sender substitutes a bogus x_0 not consistent with (R1, Q1, h, r)
        // -> must abort via EC input consistency check!
        let (mut iknp_s2, mut iknp_r2) = setup_iknp();
        let enc2 = dkls_mta_p256_prepare_choices(&y_in, session_ctx).unwrap();
        let (mat2, r_batch2) = iknp_r2
            .extend(&enc2.choice_bits, y_in.len() * DKLS_MTA_GADGET_BITS)
            .unwrap();
        let s_batch2 = iknp_s2.process_matrix(&mat2).unwrap();
        let bogus_x_in = [x_in[0].add(P256Scalar::ONE), x_in[1]];
        let (_alpha_bad, proof_bad) =
            dkls_mta_p256_sender(&bogus_x_in, &check_bases, session_ctx, &s_batch2).unwrap();
        assert!(
            dkls_mta_p256_receiver(
                &enc2,
                &expected_x_pts,
                &check_bases,
                session_ctx,
                &proof_bad,
                &r_batch2,
            )
            .is_err()
        );
    }

    #[test]
    fn customer_tls_tweak_derivation_pubkey_math_and_domain_validation() {
        assert_eq!(
            normalize_and_validate_tweak_domain("  Example.COM. ").unwrap(),
            "example.com"
        );
        assert_eq!(
            normalize_and_validate_tweak_domain("sub-1.example.co.uk").unwrap(),
            "sub-1.example.co.uk"
        );
        for bad in [
            "",
            "localhost",
            "*.example.com",
            "-bad.example.com",
            "bad-.example.com",
            "192.0.2.1",
            "foo..bar.com",
            "bad_underscore.example.com",
            "bad space.example.com",
        ] {
            assert!(!is_valid_tweak_domain(bad), "expected invalid: {bad}");
        }

        let t1 = derive_customer_tls_tweak("example.com", 1);
        let t1_norm = derive_customer_tls_tweak("  EXAMPLE.COM. ", 1);
        let t2 = derive_customer_tls_tweak("other.example", 1);
        let t1_e2 = derive_customer_tls_tweak("example.com", 2);
        assert!(!t1.is_zero());
        assert_eq!(t1, t1_norm);
        assert_ne!(t1, t2);
        assert_ne!(t1, t1_e2);

        // Verify Q_group + t * G == (d + t) * G
        let d = P256Scalar::from_u64(0x1234_5678_9abc_def0);
        let q_group = P256Point::mul_generator(d).to_uncompressed_bytes().unwrap();
        let q_tweaked = tweak_p256_pubkey(&q_group, &t1).unwrap();
        let q_expected = P256Point::mul_generator(d.add(t1))
            .to_uncompressed_bytes()
            .unwrap();
        assert_eq!(q_tweaked.as_slice(), &q_expected);

        // Known-answer test vector shared with Elixir Elektrine.DNS.ThresholdCerts:
        // Q_group = G (d = 1), domain = "example.com", epoch = 1.
        let g_uncompressed = P256Point::GENERATOR.to_uncompressed_bytes().unwrap();
        let kat_t = derive_customer_tls_tweak("example.com", 1);
        assert_eq!(
            kat_t.to_be_bytes(),
            [
                0x9a, 0xca, 0x47, 0x10, 0xda, 0xa2, 0xa8, 0x4b, 0x82, 0x21, 0x95, 0xa5, 0x8f, 0x40,
                0x91, 0x80, 0x3e, 0x41, 0x6d, 0x27, 0x52, 0x65, 0xf0, 0xeb, 0xa3, 0xdd, 0xa5, 0x63,
                0x0e, 0xf1, 0x21, 0x8f,
            ]
        );
        let kat_q = tweak_p256_pubkey(&g_uncompressed, &kat_t).unwrap();
        assert_eq!(
            kat_q.as_slice(),
            &[
                0x04, 0xf6, 0xdf, 0x61, 0x7f, 0x6c, 0x62, 0x20, 0x93, 0x71, 0xc8, 0x3f, 0x79, 0xad,
                0x7b, 0x78, 0xa7, 0xd3, 0x77, 0xd1, 0x33, 0xa7, 0x44, 0x73, 0xad, 0x98, 0x26, 0x1e,
                0x42, 0xa8, 0x83, 0x15, 0xe6, 0x02, 0x4f, 0x2d, 0x9b, 0xee, 0x81, 0x4d, 0x6b, 0x91,
                0x38, 0x00, 0x1f, 0x1a, 0xe3, 0xf1, 0x8e, 0x80, 0x3c, 0x24, 0xcc, 0xb8, 0xd5, 0x13,
                0x8e, 0x5c, 0x2c, 0xf1, 0xd2, 0x73, 0x6f, 0xdc, 0xfd,
            ]
        );

        let q_other = tweak_p256_pubkey(&q_group, &t2).unwrap();
        assert_ne!(q_tweaked, q_other);
        assert_ne!(q_tweaked.as_slice(), &q_group);
        assert!(tweak_p256_pubkey(&[0x04; 33], &t1).is_err());
    }

    #[test]
    fn shamir_2of3_tweaked_online_and_presign_verify_only_under_tweaked_pubkey() {
        let shares = p256_shamir_keygen_dealer(2, 3).unwrap();
        let group_pk = *shares[0].group_pubkey();
        let t_alice = derive_customer_tls_tweak("alice.example", 1);
        let t_bob = derive_customer_tls_tweak("bob.example", 1);
        let pk_alice = tweak_p256_pubkey_uncompressed(&group_pk, &t_alice).unwrap();
        let pk_bob = tweak_p256_pubkey_uncompressed(&group_pk, &t_bob).unwrap();
        let msg_hash: [u8; 32] = Sha256::digest(b"tweaked TLS 1.3 CertificateVerify").into();

        // 1. Interactive 5-round path with tweak
        let key_a = shares[0]
            .to_additive_2of2(PartyId::A, shares[2].node_id)
            .unwrap();
        let key_b = shares[2]
            .to_additive_2of2(PartyId::B, shares[0].node_id)
            .unwrap();
        let nonce_a = P256ThresholdNonce::generate().unwrap();
        let nonce_b = P256ThresholdNonce::generate().unwrap();
        let r1 = nonce_a.pub_point;
        let r2 = nonce_b.pub_point;
        let (r_a, x_in) = nonce_a
            .prepare_mta_inputs_with_tweak(&key_a, &r2, &msg_hash, Some(t_alice))
            .unwrap();
        let (r_b, y_in) = nonce_b
            .prepare_mta_inputs_with_tweak(&key_b, &r1, &msg_hash, Some(t_alice))
            .unwrap();
        assert_eq!(r_a, r_b);

        let (mut iknp_s, mut iknp_r) = setup_iknp();
        let choices = mta_p256_pack_choice_bits(&y_in);
        let (mat, r_batch) = iknp_r.extend(&choices, 512).unwrap();
        let s_batch = iknp_s.process_matrix(&mat).unwrap();
        let (alpha, cts) = ot_mta_p256_sender(&x_in, &s_batch).unwrap();
        let beta = ot_mta_p256_receiver(&y_in, &cts, &r_batch).unwrap();
        let s1 = alpha[0].add(alpha[1]);
        let s2 = beta[0].add(beta[1]);

        let der = finalize_p256_threshold_signature(&pk_alice, &msg_hash, &r_a, s1, s2).unwrap();
        assert_eq!(der[0], 0x30);
        // Must NOT verify under untweaked group pubkey or another domain's tweaked pubkey!
        assert!(finalize_p256_threshold_signature(&group_pk, &msg_hash, &r_a, s1, s2).is_err());
        assert!(finalize_p256_threshold_signature(&pk_bob, &msg_hash, &r_a, s1, s2).is_err());

        // 2. Warm presignature path (computed WITHOUT knowing domain) reused for bob.example!
        let p_nonce_a = P256ThresholdNonce::generate().unwrap();
        let p_nonce_b = P256ThresholdNonce::generate().unwrap();
        let pr1 = p_nonce_a.pub_point;
        let pr2 = p_nonce_b.pub_point;
        let (pr_a, px_in) = p_nonce_a.prepare_presign_mta_inputs(&key_a, &pr2).unwrap();
        let (pr_b, py_in) = p_nonce_b.prepare_presign_mta_inputs(&key_b, &pr1).unwrap();
        assert_eq!(pr_a, pr_b);

        let (mut iknp_sp, mut iknp_rp) = setup_iknp();
        let p_choices = mta_p256_pack_choice_bits(&py_in);
        let (p_mat, p_rbatch) = iknp_rp.extend(&p_choices, 768).unwrap();
        let p_sbatch = iknp_sp.process_matrix(&p_mat).unwrap();
        let (pa, p_cts) = ot_mta_p256_sender(&px_in, &p_sbatch).unwrap();
        let pb = ot_mta_p256_receiver(&py_in, &p_cts, &p_rbatch).unwrap();
        let alpha_a = pa[0];
        let beta_a = pa[1].add(pa[2]);
        let alpha_b = pb[0];
        let beta_b = pb[1].add(pb[2]);

        let r_sc = P256Scalar::from_be_bytes_mod_n(&pr_a);
        let z_eff = P256Scalar::from_be_bytes_mod_n(&msg_hash).add(r_sc.mul(t_bob));
        let ps1 = alpha_a.mul(z_eff).add(r_sc.mul(beta_a));
        let ps2 = alpha_b.mul(z_eff).add(r_sc.mul(beta_b));
        let p_der = finalize_p256_threshold_signature(&pk_bob, &msg_hash, &pr_a, ps1, ps2).unwrap();
        assert_eq!(p_der[0], 0x30);
        assert!(finalize_p256_threshold_signature(&group_pk, &msg_hash, &pr_a, ps1, ps2).is_err());
        assert!(finalize_p256_threshold_signature(&pk_alice, &msg_hash, &pr_a, ps1, ps2).is_err());
    }

    #[test]
    fn blind_origin_p256_threshold_ecies_roundtrips_across_all_2of3_pairs() {
        let shares = p256_shamir_keygen_dealer(2, 3).unwrap();
        let group_pk = *shares[0].group_pubkey();
        let secret_json = br#"{"origin_host":"203.0.113.42","origin_port":443,"origin_auth_secret":"supersecret0123456"}"#;
        let sealed = seal_blind_origin_p256(&group_pk, "shop.example", secret_json).unwrap();

        for (i, j) in [(0usize, 1usize), (0, 2), (1, 2)] {
            let d_a = shares[i]
                .ecdh_partial_share(shares[j].node_id, &sealed.epk_uncompressed)
                .unwrap();
            let d_b = shares[j]
                .ecdh_partial_share(shares[i].node_id, &sealed.epk_uncompressed)
                .unwrap();
            let shared_x = p256_ecdh_combine_partial_shares(&d_a, &d_b).unwrap();
            let opened = open_blind_origin_p256(
                &shared_x,
                "SHOP.EXAMPLE.",
                &sealed.nonce,
                &sealed.ciphertext,
            )
            .unwrap();
            assert_eq!(&*opened, secret_json);

            // Wrong host AAD must fail closed.
            assert!(
                open_blind_origin_p256(&shared_x, "evil.example", &sealed.nonce, &sealed.ciphertext)
                    .is_err()
            );
        }
    }

    #[test]
    fn p256_pss_rotates_shares_invalidates_cross_epoch_and_recovers_wiped_node() {
        let old_shares = p256_shamir_keygen_dealer(2, 3).unwrap();
        let group_pk = *old_shares[0].group_pubkey();

        // Generate 3 independent zero-constant contributions (one per Monarch node).
        let c1 = p256_pss_generate_contribution(1, 3).unwrap();
        let c2 = p256_pss_generate_contribution(2, 3).unwrap();
        let c3 = p256_pss_generate_contribution(3, 3).unwrap();

        let mut new_shares = Vec::new();
        for (idx, old_share) in old_shares.iter().enumerate().take(3) {
            let deltas = vec![
                (*c1.deltas[idx].1, c1.commitment),
                (*c2.deltas[idx].1, c2.commitment),
                (*c3.deltas[idx].1, c3.commitment),
            ];
            let rotated = old_share.apply_pss_deltas(&deltas).unwrap();
            assert_eq!(rotated.group_pubkey(), &group_pk);
            assert_ne!(&*rotated.signing_share_bytes(), &*old_share.signing_share_bytes());
            new_shares.push(rotated);
        }

        // Tampered delta fails Feldman VSS check.
        let mut bad_delta = *c1.deltas[0].1;
        bad_delta[31] ^= 0x01;
        assert!(old_shares[0].apply_pss_deltas(&[(bad_delta, c1.commitment)]).is_err());

        // New-epoch shares decrypt a sealed envelope cleanly.
        let sealed = seal_blind_origin_p256(&group_pk, "pss.example", b"hello-pss").unwrap();
        let d1_new = new_shares[0]
            .ecdh_partial_share(3, &sealed.epk_uncompressed)
            .unwrap();
        let d3_new = new_shares[2]
            .ecdh_partial_share(1, &sealed.epk_uncompressed)
            .unwrap();
        let x_new = p256_ecdh_combine_partial_shares(&d1_new, &d3_new).unwrap();
        let opened = open_blind_origin_p256(&x_new, "pss.example", &sealed.nonce, &sealed.ciphertext)
            .unwrap();
        assert_eq!(&*opened, b"hello-pss");

        // Mixing an old-epoch share (node 1) with a new-epoch share (node 3) produces garbage!
        let d1_old = old_shares[0]
            .ecdh_partial_share(3, &sealed.epk_uncompressed)
            .unwrap();
        let x_mixed = p256_ecdh_combine_partial_shares(&d1_old, &d3_new).unwrap();
        assert!(
            open_blind_origin_p256(&x_mixed, "pss.example", &sealed.nonce, &sealed.ciphertext)
                .is_err()
        );

        // Blinded distributed share recovery: live nodes 1 & 2 recover wiped node 3's current share.
        let mut blind = [0u8; 32];
        fill_random(&mut blind).unwrap();
        let p1 = new_shares[0]
            .pss_recovery_partial(2, 3, &blind, true)
            .unwrap();
        let p2 = new_shares[1]
            .pss_recovery_partial(1, 3, &blind, false)
            .unwrap();
        let recovered_3 =
            p256_pss_combine_recovery_partials(3, 2, 3, &group_pk, &p1, &p2).unwrap();
        assert_eq!(
            &*recovered_3.signing_share_bytes(),
            &*new_shares[2].signing_share_bytes()
        );
        let y1 = new_shares[0].verifying_share_bytes().unwrap();
        let y2 = new_shares[1].verifying_share_bytes().unwrap();
        p256_pss_verify_recovered_share(&recovered_3, 1, &y1, 2, &y2).unwrap();
    }

    #[test]
    fn dkls19_tweaked_signing_and_presign_proof_roundtrip_and_encrypted_pss_recovery() {
        let shares = p256_shamir_keygen_dealer(2, 3).unwrap();
        let group_pk = *shares[0].group_pubkey();
        let key_a = shares[0].to_additive_2of2(PartyId::A, 2).unwrap();
        let key_b = shares[1].to_additive_2of2(PartyId::B, 1).unwrap();
        let tweak = derive_customer_tls_tweak("dkls.example", 1);
        let pk_tweaked = tweak_p256_pubkey_uncompressed(&group_pk, &tweak).unwrap();
        let msg_hash: [u8; 32] = Sha256::digest(b"dkls19 tweaked signing").into();

        // 1. Tweaked online DKLS19 signing + wire proof encode/decode.
        let na = P256ThresholdNonce::generate().unwrap();
        let nb = P256ThresholdNonce::generate().unwrap();
        let r1 = na.pub_point;
        let r2 = nb.pub_point;
        let (ra, x_in) = na
            .prepare_mta_inputs_with_tweak(&key_a, &r2, &msg_hash, Some(tweak))
            .unwrap();
        let (rb, y_in) = nb
            .prepare_mta_inputs_with_tweak(&key_b, &r1, &msg_hash, Some(tweak))
            .unwrap();
        assert_eq!(ra, rb);
        let ctx = b"dkls19-tweaked-ctx";
        let (check_bases, expected_x_pts) = dkls_p256_signing_check_points_with_tweak(
            &r1,
            key_b.peer_pubkey(),
            &rb,
            &msg_hash,
            Some(tweak),
        )
        .unwrap();
        let (mut iknp_s, mut iknp_r) = setup_iknp();
        let enc = dkls_mta_p256_prepare_choices(&y_in, ctx).unwrap();
        let (mat, r_batch) = iknp_r
            .extend(&enc.choice_bits, 2 * DKLS_MTA_GADGET_BITS)
            .unwrap();
        let s_batch = iknp_s.process_matrix(&mat).unwrap();
        let (alpha, proof) = dkls_mta_p256_sender(&x_in, &check_bases, ctx, &s_batch).unwrap();
        let proof_bytes = proof.to_bytes().unwrap();
        let decoded = DklsMtaSenderProof::from_bytes(&proof_bytes, 2).unwrap();
        let beta = dkls_mta_p256_receiver(
            &enc,
            &expected_x_pts,
            &check_bases,
            ctx,
            &decoded,
            &r_batch,
        )
        .unwrap();
        let der = finalize_p256_threshold_signature(
            &pk_tweaked,
            &msg_hash,
            &ra,
            alpha[0].add(alpha[1]),
            beta[0].add(beta[1]),
        )
        .unwrap();
        assert_eq!(der[0], 0x30);

        // Wrong msg_hash on Party B check points must fail closed.
        let wrong_hash: [u8; 32] = Sha256::digest(b"evil forged msg").into();
        let (cb_wrong, exp_wrong) = dkls_p256_signing_check_points_with_tweak(
            &r1,
            key_b.peer_pubkey(),
            &rb,
            &wrong_hash,
            Some(tweak),
        )
        .unwrap();
        assert!(
            dkls_mta_p256_receiver(&enc, &exp_wrong, &cb_wrong, ctx, &decoded, &r_batch).is_err()
        );

        // 2. DKLS19 presignature (3 scalars, 1536 OTs) + wire proof roundtrip.
        let pna = P256ThresholdNonce::generate().unwrap();
        let pnb = P256ThresholdNonce::generate().unwrap();
        let pr1 = pna.pub_point;
        let pr2 = pnb.pub_point;
        let (pra, px_in) = pna.prepare_presign_mta_inputs(&key_a, &pr2).unwrap();
        let (prb, py_in) = pnb.prepare_presign_mta_inputs(&key_b, &pr1).unwrap();
        assert_eq!(pra, prb);
        let pctx = b"dkls19-presign-ctx";
        let (p_bases, p_expected) =
            dkls_p256_presign_check_points(&pr1, key_b.peer_pubkey()).unwrap();
        let (mut p_iknp_s, mut p_iknp_r) = setup_iknp();
        let p_enc = dkls_mta_p256_prepare_choices(&py_in, pctx).unwrap();
        let (p_mat, p_rbatch) = p_iknp_r
            .extend(&p_enc.choice_bits, 3 * DKLS_MTA_GADGET_BITS)
            .unwrap();
        let p_sbatch = p_iknp_s.process_matrix(&p_mat).unwrap();
        let (pa, p_proof) = dkls_mta_p256_sender(&px_in, &p_bases, pctx, &p_sbatch).unwrap();
        let p_bytes = p_proof.to_bytes().unwrap();
        let p_decoded = DklsMtaSenderProof::from_bytes(&p_bytes, 3).unwrap();
        let pb = dkls_mta_p256_receiver(
            &p_enc,
            &p_expected,
            &p_bases,
            pctx,
            &p_decoded,
            &p_rbatch,
        )
        .unwrap();
        let r_sc = P256Scalar::from_be_bytes_mod_n(&pra);
        let z = P256Scalar::from_be_bytes_mod_n(&msg_hash);
        let ps1 = pa[0].mul(z).add(r_sc.mul(pa[1].add(pa[2])));
        let ps2 = pb[0].mul(z).add(r_sc.mul(pb[1].add(pb[2])));
        let p_der = finalize_p256_threshold_signature(&group_pk, &msg_hash, &pra, ps1, ps2).unwrap();
        assert_eq!(p_der[0], 0x30);

        // 3. End-to-end encrypted PSS transport & pairwise-blinded recovery.
        let kp1 = PssTransportKeypair::generate().unwrap();
        let kp2 = PssTransportKeypair::generate().unwrap();
        let kp3 = PssTransportKeypair::generate().unwrap();
        let (b1, add1) = pss_derive_pairwise_recovery_blind(
            &kp1,
            &kp2.public_key_bytes(),
            "tls_p256",
            1,
            3,
            1,
            2,
            "rec-1",
        )
        .unwrap();
        let (b2, add2) = pss_derive_pairwise_recovery_blind(
            &kp2,
            &kp1.public_key_bytes(),
            "tls_p256",
            1,
            3,
            2,
            1,
            "rec-1",
        )
        .unwrap();
        assert_eq!(&*b1, &*b2);
        assert!(add1 && !add2);

        let p1 = shares[0].pss_recovery_partial(2, 3, &b1, add1).unwrap();
        let p2 = shares[1].pss_recovery_partial(1, 3, &b2, add2).unwrap();
        let s1 = pss_seal_scalar(&kp1, &kp3.public_key_bytes(), "p256_recover", "tls_p256", 1, 1, 3, &p1).unwrap();
        let s2 = pss_seal_scalar(&kp2, &kp3.public_key_bytes(), "p256_recover", "tls_p256", 1, 2, 3, &p2).unwrap();
        // Wrong AAD epoch or wrong recipient must fail closed.
        assert!(pss_open_scalar(&kp3, &kp1.public_key_bytes(), "p256_recover", "tls_p256", 2, 1, 3, &s1).is_err());
        assert!(pss_open_scalar(&kp2, &kp1.public_key_bytes(), "p256_recover", "tls_p256", 1, 1, 3, &s1).is_err());
        let o1 = pss_open_scalar(&kp3, &kp1.public_key_bytes(), "p256_recover", "tls_p256", 1, 1, 3, &s1).unwrap();
        let o2 = pss_open_scalar(&kp3, &kp2.public_key_bytes(), "p256_recover", "tls_p256", 1, 2, 3, &s2).unwrap();
        let rec3 = p256_pss_combine_recovery_partials(3, 2, 3, &group_pk, &o1, &o2).unwrap();
        p256_pss_verify_recovered_share(
            &rec3,
            1,
            &shares[0].verifying_share_bytes().unwrap(),
            2,
            &shares[1].verifying_share_bytes().unwrap(),
        )
        .unwrap();
        assert_eq!(&*rec3.signing_share_bytes(), &*shares[2].signing_share_bytes());

        // Session-bound sealing binds recovery_id into both HKDF key and AEAD AAD.
        let s1_bound = pss_seal_scalar_with_session(
            &kp1,
            &kp3.public_key_bytes(),
            "p256_pss_recover",
            "tls_p256",
            1,
            1,
            3,
            "rec-session-a",
            &p1,
        )
        .unwrap();
        // Mismatched session_id or opening via sessionless API MUST fail closed.
        assert!(
            pss_open_scalar_with_session(
                &kp3,
                &kp1.public_key_bytes(),
                "p256_pss_recover",
                "tls_p256",
                1,
                1,
                3,
                "rec-session-b",
                &s1_bound,
            )
            .is_err()
        );
        assert!(
            pss_open_scalar(
                &kp3,
                &kp1.public_key_bytes(),
                "p256_pss_recover",
                "tls_p256",
                1,
                1,
                3,
                &s1_bound,
            )
            .is_err()
        );
        let o1_bound = pss_open_scalar_with_session(
            &kp3,
            &kp1.public_key_bytes(),
            "p256_pss_recover",
            "tls_p256",
            1,
            1,
            3,
            "rec-session-a",
            &s1_bound,
        )
        .unwrap();
        assert_eq!(&*o1_bound, &*p1);
    }
}
