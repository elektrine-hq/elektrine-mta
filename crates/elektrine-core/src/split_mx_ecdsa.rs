//! Pure `no_std` 2-of-2 Threshold ECDSA on NIST P-256 (`secp256r1`) backed by
//! dealerless IKNP Oblivious Transfer Multiplicative-to-Additive (`MtA`) shares.
//!
//! Neither `mx-1` nor `mx-2` ever holds the full TLS certificate private key
//! `d = d_1 + d_2 mod n` or the full signing nonce `k = k_1 * k_2 mod n`.
//! Outputs standard ASN.1 DER signatures verified natively by `ring`, OpenSSL,
//! BoringSSL, and `rustls` (`SignatureScheme::ECDSA_NISTP256_SHA256`).

use alloc::vec;
use alloc::vec::Vec;
use crypto_bigint::{NonZero, U256};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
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
        self.0 == U256::ZERO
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

    fn invert(self) -> Self {
        if self.is_zero() {
            return Self::ZERO;
        }
        let exp = P256_P.wrapping_sub(&U256::from_u8(2));
        let exp_bytes = exp.to_le_bytes();
        let mut res = Self::ONE;
        let mut base = self;
        for byte in exp_bytes.as_ref() {
            for bit in 0..8 {
                if ((byte >> bit) & 1) == 1 {
                    res = res.mul(base);
                }
                base = base.square();
            }
        }
        res
    }
}

/// Scalar element in `Z_n` for NIST P-256 (`secp256r1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct P256Scalar(U256);

impl Zeroize for P256Scalar {
    fn zeroize(&mut self) {
        self.0 = U256::ZERO;
    }
}

impl P256Scalar {
    pub const ZERO: Self = Self(U256::ZERO);
    pub const ONE: Self = Self(U256::ONE);

    pub fn from_u64(v: u64) -> Self {
        Self(U256::from_u64(v))
    }

    pub fn from_be_bytes_mod_n(bytes: &[u8; 32]) -> Self {
        let mut v = U256::from_be_slice(bytes);
        while v >= P256_N {
            v = v.wrapping_sub(&P256_N);
        }
        Self(v)
    }

    pub fn from_le_bytes_mod_n(bytes: &[u8; 32]) -> Self {
        let mut v = U256::from_le_slice(bytes);
        while v >= P256_N {
            v = v.wrapping_sub(&P256_N);
        }
        Self(v)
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
        self.0 == U256::ZERO
    }

    pub fn random_nonzero() -> Result<Self, CoreError> {
        let mut wide = Zeroizing::new([0u8; 64]);
        for _ in 0..16 {
            fill_random(&mut *wide)?;
            let lo = U256::from_le_slice(&wide[..32]);
            let hi = U256::from_le_slice(&wide[32..]);
            let v = U256::rem_wide((lo, hi), &NonZero::new(P256_N).unwrap());
            zeroize_with_fence(&mut *wide);
            if v != U256::ZERO {
                return Ok(Self(v));
            }
        }
        Err(CoreError::EntropyUnavailable)
    }

    pub fn add(self, rhs: Self) -> Self {
        Self(self.0.add_mod(&rhs.0, &NonZero::new(P256_N).unwrap()))
    }

    pub fn sub(self, rhs: Self) -> Self {
        Self(self.0.sub_mod(&rhs.0, &NonZero::new(P256_N).unwrap()))
    }

    pub fn neg(self) -> Self {
        if self.is_zero() {
            Self::ZERO
        } else {
            Self(P256_N.wrapping_sub(&self.0))
        }
    }

    pub fn mul(self, rhs: Self) -> Self {
        let (lo, hi) = self.0.widening_mul(&rhs.0);
        Self(U256::rem_wide((lo, hi), &NonZero::new(P256_N).unwrap()))
    }

    pub fn invert(self) -> Self {
        if self.is_zero() {
            return Self::ZERO;
        }
        let exp = P256_N.wrapping_sub(&U256::from_u8(2));
        let exp_bytes = exp.to_le_bytes();
        let mut res = Self::ONE;
        let mut base = self;
        for byte in exp_bytes.as_ref() {
            for bit in 0..8 {
                if ((byte >> bit) & 1) == 1 {
                    res = res.mul(base);
                }
                base = base.mul(base);
            }
        }
        res
    }

    pub fn normalize_low_s(self) -> Self {
        if self.0 > P256_N_HALF {
            self.neg()
        } else {
            self
        }
    }

    pub fn bit(&self, k: usize) -> u8 {
        let bytes = self.to_le_bytes();
        (bytes[k / 8] >> (k % 8)) & 1
    }
}

/// Jacobian projective point on NIST P-256 (`secp256r1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct P256Point {
    x: P256Field,
    y: P256Field,
    z: P256Field,
}

impl P256Point {
    pub const IDENTITY: Self = Self {
        x: P256Field::ONE,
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
            return Err(CoreError::FrostError("expected uncompressed P-256 point 0x04"));
        }
        let mut xb = [0u8; 32];
        let mut yb = [0u8; 32];
        xb.copy_from_slice(&bytes[1..33]);
        yb.copy_from_slice(&bytes[33..65]);
        let x = P256Field::from_be_bytes_canonical(&xb)?;
        let y = P256Field::from_be_bytes_canonical(&yb)?;
        // Verify curve equation y^2 == x^3 - 3x + b (mod p)
        let lhs = y.square();
        let rhs = x.square().mul(x).sub(P256Field::THREE.mul(x)).add(P256Field::B);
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
            return Err(CoreError::FrostError("cannot encode P-256 point at infinity"));
        }
        let z_inv = self.z.invert();
        let z_inv2 = z_inv.square();
        let z_inv3 = z_inv2.mul(z_inv);
        let ax = self.x.mul(z_inv2);
        let ay = self.y.mul(z_inv3);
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

    pub fn double(self) -> Self {
        if self.is_identity() || self.y.is_zero() {
            return Self::IDENTITY;
        }
        // Standard a = -3 Jacobian doubling
        let delta = self.z.square();
        let gamma = self.y.square();
        let beta = self.x.mul(gamma);
        let alpha = P256Field::THREE.mul(self.x.sub(delta).mul(self.x.add(delta)));
        let four_beta = beta.double().double();
        let x3 = alpha.square().sub(four_beta.double());
        let eight_gamma2 = gamma.square().double().double().double();
        let y3 = alpha.mul(four_beta.sub(x3)).sub(eight_gamma2);
        let z3 = self.y.add(self.z).square().sub(gamma).sub(delta);
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    pub fn add(self, rhs: Self) -> Self {
        if self.is_identity() {
            return rhs;
        }
        if rhs.is_identity() {
            return self;
        }
        let z1z1 = self.z.square();
        let z2z2 = rhs.z.square();
        let u1 = self.x.mul(z2z2);
        let u2 = rhs.x.mul(z1z1);
        let s1 = self.y.mul(rhs.z).mul(z2z2);
        let s2 = rhs.y.mul(self.z).mul(z1z1);
        let h = u2.sub(u1);
        let r = s2.sub(s1);
        if h.is_zero() {
            if r.is_zero() {
                return self.double();
            }
            return Self::IDENTITY;
        }
        let hh = h.square();
        let hhh = h.mul(hh);
        let v = u1.mul(hh);
        let x3 = r.square().sub(hhh).sub(v.double());
        let y3 = r.mul(v.sub(x3)).sub(s1.mul(hhh));
        let z3 = self.z.mul(rhs.z).mul(h);
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    pub fn scalar_mul(self, s: P256Scalar) -> Self {
        let mut acc = Self::IDENTITY;
        let mut base = self;
        for bit_idx in 0..256 {
            if s.bit(bit_idx) == 1 {
                acc = acc.add(base);
            }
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
        return Err(CoreError::FrostError("ECDSA verification point at infinity"));
    }
    let (rx, _) = pt.to_affine_xy()?;
    let rx_mod_n = P256Scalar::from_be_bytes_mod_n(&rx);
    if rx_mod_n != r {
        return Err(CoreError::FrostError("P-256 ECDSA signature verification failed"));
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
            if y.bit(k) == 1 {
                let flat = e_idx * 256 + k;
                out[flat / 8] |= 1u8 << (flat % 8);
            }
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
        return Err(CoreError::FrostError("OT MtA P-256 sender batch length mismatch"));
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
        return Err(CoreError::FrostError("OT MtA P-256 receiver length mismatch"));
    }
    let mut b_shares = Vec::with_capacity(count);

    for (e_idx, &y) in y_inputs.iter().enumerate() {
        let mut sum_t = P256Scalar::ZERO;
        for k in 0..256 {
            let idx = e_idx * 256 + k;
            let mr = batch.hash_chosen_32(idx);
            let t_k = if y.bit(k) == 1 {
                let mut plain = [0u8; 32];
                for j in 0..32 {
                    plain[j] = mr[j] ^ cts[idx][j];
                }
                P256Scalar::from_le_bytes_mod_n(&plain)
            } else {
                P256Scalar::from_le_bytes_mod_n(&mr)
            };
            sum_t = sum_t.add(t_k);
        }
        b_shares.push(sum_t);
    }

    Ok(b_shares)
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
    pub fn generate_dkg_contribution() -> Result<(Zeroizing<[u8; 32]>, [u8; 65], [u8; 65], [u8; 32]), CoreError> {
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
        let peer_pt = P256Point::from_uncompressed_bytes(peer_r_point)?;
        let big_r = peer_pt.scalar_mul(self.k);
        if big_r.is_identity() {
            return Err(CoreError::FrostError("degenerate P-256 signing nonce point"));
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
                let x0 = phi.mul(h).add(r.mul(phi).mul(key.secret_share));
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
    /// - Party A (`x_in`): `[phi_a, phi_a * d_a, phi_a]`
    /// - Party B (`y_in`): `[phi_b, phi_b, phi_b * d_b]`
    /// After OT-MtA (`a_i + b_i = x_i * y_i mod n`):
    /// - `alpha_a = a_0`, `alpha_b = b_0` satisfy `alpha_a + alpha_b = k^-1`
    /// - `beta_a = a_1 + a_2`, `beta_b = b_1 + b_2` satisfy `beta_a + beta_b = k^-1 * d`
    /// Online 1-RTT signing for any `z = SHA256(msg)`: `s_i = alpha_i * z + r * beta_i mod n`.
    pub fn prepare_presign_mta_inputs(
        self,
        key: &P256ThresholdKeyShare,
        peer_r_point: &[u8; 65],
    ) -> Result<([u8; 32], [P256Scalar; 3]), CoreError> {
        let peer_pt = P256Point::from_uncompressed_bytes(peer_r_point)?;
        let big_r = peer_pt.scalar_mul(self.k);
        if big_r.is_identity() {
            return Err(CoreError::FrostError("degenerate P-256 signing nonce point"));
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
        if threshold != 2 || max_signers < 2 || max_signers > 16 || node_id < 1 || node_id > max_signers {
            return Err(CoreError::FrostError("invalid P-256 Shamir parameters (requires t=2, 2<=n<=16)"));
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
            return Err(CoreError::FrostError("invalid P-256 peer_node_id for quorum"));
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
    if threshold != 2 || max_signers < 2 || max_signers > 16 {
        return Err(CoreError::FrostError("P-256 Shamir keygen requires threshold=2 and 2<=n<=16"));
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

        let key_a = P256ThresholdKeyShare::from_share_and_peer_pubkey(PartyId::A, &da, &qb).unwrap();
        let key_b = P256ThresholdKeyShare::from_share_and_peer_pubkey(PartyId::B, &db, &qa).unwrap();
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
}
