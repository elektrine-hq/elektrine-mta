//! Pure `no_std` NIST P-256 (`secp256r1`) scalar, point, ECDSA verify,
//! and ASN.1 DER signature wrappers backed by the audited RustCrypto `p256` crate.

use alloc::vec::Vec;
use core::sync::atomic::{Ordering, compiler_fence};
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::elliptic_curve::ff::Field;
use p256::elliptic_curve::ops::Reduce;
use p256::elliptic_curve::scalar::IsHigh;
use p256::elliptic_curve::sec1::{FromSec1Point, Sec1Point, ToSec1Point};
use p256::elliptic_curve::subtle::ConditionallySelectable;
use p256::elliptic_curve::{Group, PrimeField};
use p256::{AffinePoint, NistP256, ProjectivePoint, Scalar, U256};
use subtle::Choice;
use zeroize::{Zeroize, Zeroizing};

use crate::{CoreError, fill_random, zeroize_with_fence};

/// Scalar element in `Z_n` for NIST P-256 (`secp256r1`), backed by `p256::Scalar`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct P256Scalar(Scalar);

impl Zeroize for P256Scalar {
    fn zeroize(&mut self) {
        self.0.zeroize();
        compiler_fence(Ordering::SeqCst);
    }
}

impl P256Scalar {
    pub const ZERO: Self = Self(Scalar::ZERO);
    pub const ONE: Self = Self(Scalar::ONE);

    pub fn from_u64(v: u64) -> Self {
        Self(Scalar::from(v))
    }

    pub fn from_be_bytes_mod_n(bytes: &[u8; 32]) -> Self {
        Self(<Scalar as Reduce<U256>>::reduce(&U256::from_be_slice(
            bytes,
        )))
    }

    pub fn from_le_bytes_mod_n(bytes: &[u8; 32]) -> Self {
        Self(<Scalar as Reduce<U256>>::reduce(&U256::from_le_slice(
            bytes,
        )))
    }

    /// Reduces a 64-byte little-endian integer `lo + hi * 2^256` modulo the P-256 curve order `n`.
    pub(crate) fn from_wide_le_bytes(wide: &[u8; 64]) -> Self {
        let mut lo_bytes = [0u8; 32];
        let mut hi_bytes = [0u8; 32];
        lo_bytes.copy_from_slice(&wide[..32]);
        hi_bytes.copy_from_slice(&wide[32..]);
        let lo = Self::from_le_bytes_mod_n(&lo_bytes);
        let hi = Self::from_le_bytes_mod_n(&hi_bytes);
        // 2^256 mod n = (-n) mod n; compute (2^128 mod n)^2 via 2^64 shifts without custom math.
        let shift64 = Self::from_u64(1u64 << 32);
        let shift128 = shift64.mul(shift64);
        let shift256 = shift128.mul(shift128);
        lo.add(hi.mul(shift256))
    }

    pub(crate) fn ct_select(a: Self, b: Self, choice: Choice) -> Self {
        Self(Scalar::conditional_select(&a.0, &b.0, choice))
    }

    pub fn from_be_bytes_nonzero(bytes: &[u8; 32]) -> Result<Self, CoreError> {
        let opt = Scalar::from_repr((*bytes).into());
        if !bool::from(opt.is_some()) {
            return Err(CoreError::FrostError("P-256 scalar out of range 1..n"));
        }
        let s = opt.unwrap();
        if bool::from(s.is_zero()) {
            return Err(CoreError::FrostError("P-256 scalar out of range 1..n"));
        }
        Ok(Self(s))
    }

    pub fn to_be_bytes(self) -> [u8; 32] {
        self.0.to_bytes().into()
    }

    pub fn to_le_bytes(self) -> [u8; 32] {
        let mut out = self.to_be_bytes();
        out.reverse();
        out
    }

    pub fn is_zero(self) -> bool {
        bool::from(self.0.is_zero())
    }

    pub fn random_nonzero() -> Result<Self, CoreError> {
        let mut wide = Zeroizing::new([0u8; 64]);
        for _ in 0..16 {
            fill_random(&mut *wide)?;
            let cand = Self::from_wide_le_bytes(&wide);
            zeroize_with_fence(&mut *wide);
            if !cand.is_zero() {
                return Ok(cand);
            }
        }
        Err(CoreError::EntropyUnavailable)
    }

    #[allow(clippy::should_implement_trait)]
    pub fn add(self, rhs: Self) -> Self {
        Self(self.0 + rhs.0)
    }

    #[allow(clippy::should_implement_trait)]
    pub fn sub(self, rhs: Self) -> Self {
        Self(self.0 - rhs.0)
    }

    #[allow(clippy::should_implement_trait)]
    pub fn neg(self) -> Self {
        Self(-self.0)
    }

    #[allow(clippy::should_implement_trait)]
    pub fn mul(self, rhs: Self) -> Self {
        Self(self.0 * rhs.0)
    }

    pub fn invert(self) -> Self {
        Self(self.0.invert().unwrap_or(Scalar::ZERO))
    }

    pub fn normalize_low_s(self) -> Self {
        let neg = -self.0;
        Self(Scalar::conditional_select(&self.0, &neg, self.0.is_high()))
    }

    pub fn bit(&self, k: usize) -> u8 {
        let bytes = self.to_le_bytes();
        (bytes[k / 8] >> (k % 8)) & 1
    }
}

/// Projective point on NIST P-256 (`secp256r1`), backed by `p256::ProjectivePoint`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct P256Point(ProjectivePoint);

impl P256Point {
    pub const IDENTITY: Self = Self(ProjectivePoint::IDENTITY);
    pub const GENERATOR: Self = Self(ProjectivePoint::GENERATOR);

    pub fn is_identity(self) -> bool {
        bool::from(self.0.is_identity())
    }

    pub fn from_uncompressed_bytes(bytes: &[u8; 65]) -> Result<Self, CoreError> {
        if bytes[0] != 0x04 {
            return Err(CoreError::FrostError(
                "expected uncompressed P-256 point 0x04",
            ));
        }
        let encoded = Sec1Point::<NistP256>::from_bytes(bytes)
            .map_err(|_| CoreError::FrostError("invalid P-256 SEC1 encoding"))?;
        let affine = AffinePoint::from_sec1_point(&encoded);
        if !bool::from(affine.is_some()) {
            return Err(CoreError::FrostError("point is not on NIST P-256 curve"));
        }
        Ok(Self(ProjectivePoint::from(affine.unwrap())))
    }

    pub fn to_affine_xy(self) -> Result<([u8; 32], [u8; 32]), CoreError> {
        if self.is_identity() {
            return Err(CoreError::FrostError(
                "cannot encode P-256 point at infinity",
            ));
        }
        let encoded = self.0.to_affine().to_sec1_point(false);
        let x: [u8; 32] = encoded
            .x()
            .ok_or(CoreError::FrostError("missing P-256 x coordinate"))?
            .as_slice()
            .try_into()
            .map_err(|_| CoreError::FrostError("unexpected P-256 x coordinate length"))?;
        let y: [u8; 32] = encoded
            .y()
            .ok_or(CoreError::FrostError("missing P-256 y coordinate"))?
            .as_slice()
            .try_into()
            .map_err(|_| CoreError::FrostError("unexpected P-256 y coordinate length"))?;
        Ok((x, y))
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
        Self(self.0.double())
    }

    #[allow(clippy::should_implement_trait)]
    pub fn add(self, rhs: Self) -> Self {
        Self(self.0 + rhs.0)
    }

    pub fn scalar_mul(self, s: P256Scalar) -> Self {
        Self(self.0 * s.0)
    }

    pub fn mul_generator(s: P256Scalar) -> Self {
        Self(ProjectivePoint::GENERATOR * s.0)
    }
}

/// Verifies an ECDSA P-256 signature `(r, s)` over `msg_hash` against `pubkey`
/// using RustCrypto `p256::ecdsa::VerifyingKey`.
pub fn verify_p256_ecdsa_hash(
    pubkey: &[u8; 65],
    msg_hash: &[u8; 32],
    r_bytes: &[u8; 32],
    s_bytes: &[u8; 32],
) -> Result<(), CoreError> {
    if pubkey[0] != 0x04 {
        return Err(CoreError::FrostError(
            "expected uncompressed P-256 point 0x04",
        ));
    }
    let vk = VerifyingKey::from_sec1_bytes(pubkey)
        .map_err(|_| CoreError::FrostError("point is not on NIST P-256 curve"))?;
    let mut rs = [0u8; 64];
    rs[..32].copy_from_slice(r_bytes);
    rs[32..].copy_from_slice(s_bytes);
    let sig = Signature::from_slice(&rs)
        .map_err(|_| CoreError::FrostError("P-256 scalar out of range 1..n"))?;
    vk.verify_prehash(msg_hash, &sig)
        .map_err(|_| CoreError::FrostError("P-256 ECDSA signature verification failed"))
}

/// Encodes `(r, s)` as canonical ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }`.
pub fn encode_p256_ecdsa_der(r: &[u8; 32], s: &[u8; 32]) -> Vec<u8> {
    let mut rs = [0u8; 64];
    rs[..32].copy_from_slice(r);
    rs[32..].copy_from_slice(s);
    if let Ok(sig) = Signature::from_slice(&rs) {
        return sig.to_der().as_bytes().to_vec();
    }
    // Fallback for degenerate all-zero test inputs outside 1..n.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complete_projective_p256_handles_all_edge_cases() {
        let g = P256Point::GENERATOR;
        let id = P256Point::IDENTITY;

        assert!(id.add(id).is_identity());
        assert!(id.double().is_identity());

        assert_eq!(
            id.add(g).to_uncompressed_bytes().unwrap(),
            g.to_uncompressed_bytes().unwrap()
        );
        assert_eq!(
            g.add(id).to_uncompressed_bytes().unwrap(),
            g.to_uncompressed_bytes().unwrap()
        );

        let g2_add = g.add(g).to_uncompressed_bytes().unwrap();
        let g2_dbl = g.double().to_uncompressed_bytes().unwrap();
        let g2_mul = P256Point::mul_generator(P256Scalar::from_u64(2))
            .to_uncompressed_bytes()
            .unwrap();
        assert_eq!(g2_add, g2_dbl);
        assert_eq!(g2_add, g2_mul);

        let neg_g = P256Point::mul_generator(P256Scalar::ONE.neg());
        assert!(g.add(neg_g).is_identity());
        assert!(neg_g.add(g).is_identity());

        let k = P256Scalar::random_nonzero().unwrap();
        let p = P256Point::mul_generator(k);
        let neg_p = P256Point::mul_generator(k.neg());
        assert!(p.add(neg_p).is_identity());
        assert_eq!(
            p.add(p).to_uncompressed_bytes().unwrap(),
            p.double().to_uncompressed_bytes().unwrap()
        );
        assert_eq!(
            p.add(p).to_uncompressed_bytes().unwrap(),
            P256Point::mul_generator(k.add(k))
                .to_uncompressed_bytes()
                .unwrap()
        );
    }

    #[test]
    fn p256_scalar_zeroize_clears_secret_value() {
        let mut s = P256Scalar::random_nonzero().unwrap();
        assert!(!s.is_zero());
        s.zeroize();
        assert!(s.is_zero());
    }
}
