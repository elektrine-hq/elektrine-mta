use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use data_encoding::HEXLOWER;
use hkdf::Hkdf;
use sha2::{Digest, Sha256, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{CoreError, zeroize_with_fence};

pub const R255_ELEMENT_LEN: usize = 32;
pub const R255_ELEMENT_HEX_LEN: usize = 64;
pub const R255_SCALAR_LEN: usize = 32;
pub const R255_SCALAR_HEX_LEN: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct R255DleqProof {
    pub c_le: [u8; 32],
    pub s_le: [u8; 32],
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct RistrettoOracleNodeKey {
    scalar_k: Scalar,
    #[zeroize(skip)]
    node_id: u16,
    #[zeroize(skip)]
    threshold: u16,
    #[zeroize(skip)]
    public_key_bytes: [u8; R255_ELEMENT_LEN],
    #[zeroize(skip)]
    canary_hex: String,
}

impl fmt::Debug for RistrettoOracleNodeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RistrettoOracleNodeKey")
            .field("node_id", &self.node_id)
            .field("threshold", &self.threshold)
            .field("canary_hex", &self.canary_hex)
            .field("scalar_k", &"[REDACTED-R255]")
            .finish()
    }
}

pub fn compute_r255_pubkey_canary_hex(public_key_bytes: &[u8; R255_ELEMENT_LEN]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"elektrine-monarch-r255-canary-v2:");
    hasher.update(public_key_bytes);
    let digest = hasher.finalize();
    HEXLOWER.encode(&digest[..8])
}

pub fn r255_hash_to_point(domain_tag: &str, canonical_input: &[u8]) -> RistrettoPoint {
    let mut hasher = Sha512::new();
    hasher.update(b"elektrine:monarch:r255:h1:v2:");
    hasher.update(domain_tag.as_bytes());
    hasher.update(b":");
    hasher.update(canonical_input);
    let digest: [u8; 64] = hasher.finalize().into();
    RistrettoPoint::from_uniform_bytes(&digest)
}

pub fn r255_scalar_from_hkdf(salt: &[u8], seed: &[u8], info: &[u8]) -> Scalar {
    let hk = Hkdf::<Sha256>::new(Some(salt), seed);
    let mut okm64 = Zeroizing::new([0u8; 64]);
    hk.expand(info, &mut *okm64)
        .expect("64-byte HKDF-SHA256 expansion is always valid");
    let s = Scalar::from_bytes_mod_order_wide(&okm64);
    zeroize_with_fence(&mut *okm64);
    if s == Scalar::ZERO { Scalar::ONE } else { s }
}

pub fn parse_r255_point(bytes: &[u8; R255_ELEMENT_LEN]) -> Result<RistrettoPoint, CoreError> {
    if *bytes == [0u8; R255_ELEMENT_LEN] {
        return Err(CoreError::InvalidVoprfElement);
    }
    let pt = CompressedRistretto(*bytes)
        .decompress()
        .ok_or(CoreError::InvalidVoprfElement)?;
    if pt == RistrettoPoint::default() {
        return Err(CoreError::InvalidVoprfElement);
    }
    Ok(pt)
}

pub fn parse_r255_scalar_le(bytes: &[u8; R255_SCALAR_LEN]) -> Result<Scalar, CoreError> {
    let s: Option<Scalar> = Scalar::from_canonical_bytes(*bytes).into();
    let scalar = s.ok_or(CoreError::InvalidVoprfScalar)?;
    if scalar == Scalar::ZERO {
        return Err(CoreError::InvalidVoprfScalar);
    }
    Ok(scalar)
}

pub fn sample_nonzero_r255_scalar() -> Result<Zeroizing<[u8; R255_SCALAR_LEN]>, CoreError> {
    let mut wide = Zeroizing::new([0u8; 64]);
    getrandom::fill(&mut *wide).map_err(|_| CoreError::EntropyUnavailable)?;
    let mut s = Scalar::from_bytes_mod_order_wide(&wide);
    zeroize_with_fence(&mut *wide);
    if s == Scalar::ZERO {
        s = Scalar::ONE;
    }
    let out = Zeroizing::new(s.to_bytes());
    zeroize_with_fence(&mut s);
    Ok(out)
}

/// Client-side Ristretto255 OPRF blind: computes `B = r * H(domain_tag, canonical_input)`
/// and returns `(compressed_B, zeroizing_scalar_r_le)`.
pub fn r255_client_blind_input(
    domain_tag: &str,
    canonical_input: &[u8],
) -> Result<([u8; R255_ELEMENT_LEN], Zeroizing<[u8; R255_SCALAR_LEN]>), CoreError> {
    let point = r255_hash_to_point(domain_tag, canonical_input);
    let blind_le = sample_nonzero_r255_scalar()?;
    let mut blind = parse_r255_scalar_le(&blind_le)?;
    let blinded = (point * blind).compress().to_bytes();
    zeroize_with_fence(&mut blind);
    if blinded == [0u8; R255_ELEMENT_LEN] {
        return Err(CoreError::InvalidVoprfElement);
    }
    Ok((blinded, blind_le))
}

/// Client-side Ristretto255 OPRF unblind: computes `C = r^{-1} * Z` from an oracle-evaluated
/// point `Z = k * B = k * r * H(x)` and the original blinding scalar `r`.
pub fn r255_client_unblind_point(
    evaluated_bytes: &[u8; R255_ELEMENT_LEN],
    blind_scalar_le: &[u8; R255_SCALAR_LEN],
) -> Result<[u8; R255_ELEMENT_LEN], CoreError> {
    let eval_pt = parse_r255_point(evaluated_bytes)?;
    let mut blind = parse_r255_scalar_le(blind_scalar_le)?;
    let mut inv = blind.invert();
    zeroize_with_fence(&mut blind);
    let unblinded = (eval_pt * inv).compress().to_bytes();
    zeroize_with_fence(&mut inv);
    if unblinded == [0u8; R255_ELEMENT_LEN] {
        return Err(CoreError::InvalidVoprfElement);
    }
    Ok(unblinded)
}

impl RistrettoOracleNodeKey {
    pub fn from_secret_seed(seed: &[u8], node_id: u16) -> Self {
        let info = format!("elektrine-monarch-r255-scalar-v2:{node_id}");
        let scalar_k =
            r255_scalar_from_hkdf(b"elektrine-monarch-r255-salt-v2", seed, info.as_bytes());
        Self::from_validated_scalar(scalar_k, node_id, 2)
    }

    pub fn from_raw_scalar_le(
        scalar_le: &[u8; R255_SCALAR_LEN],
        node_id: u16,
    ) -> Result<Self, CoreError> {
        Self::from_raw_scalar_le_with_threshold(scalar_le, node_id, 2)
    }

    pub fn from_raw_scalar_le_with_threshold(
        scalar_le: &[u8; R255_SCALAR_LEN],
        node_id: u16,
        threshold: u16,
    ) -> Result<Self, CoreError> {
        if !(2..=16).contains(&threshold) {
            return Err(CoreError::ShamirSplitError);
        }
        let scalar_k = parse_r255_scalar_le(scalar_le)?;
        Ok(Self::from_validated_scalar(scalar_k, node_id, threshold))
    }

    fn from_validated_scalar(scalar_k: Scalar, node_id: u16, threshold: u16) -> Self {
        let pk = RISTRETTO_BASEPOINT_POINT * scalar_k;
        let public_key_bytes = pk.compress().to_bytes();
        let canary_hex = compute_r255_pubkey_canary_hex(&public_key_bytes);
        Self {
            scalar_k,
            node_id,
            threshold: threshold.clamp(2, 16),
            public_key_bytes,
            canary_hex,
        }
    }

    pub fn with_threshold(mut self, threshold: u16) -> Result<Self, CoreError> {
        if !(2..=16).contains(&threshold) {
            return Err(CoreError::ShamirSplitError);
        }
        self.threshold = threshold;
        Ok(self)
    }

    pub fn node_id(&self) -> u16 {
        self.node_id
    }

    pub fn threshold(&self) -> u16 {
        self.threshold
    }

    pub fn public_key_bytes(&self) -> &[u8; R255_ELEMENT_LEN] {
        &self.public_key_bytes
    }

    pub fn canary_hex(&self) -> &str {
        &self.canary_hex
    }

    pub fn to_scalar_le_zeroizing(&self) -> Zeroizing<[u8; R255_SCALAR_LEN]> {
        Zeroizing::new(self.scalar_k.to_bytes())
    }

    /// Applies verified Feldman VSS zero-constant PSS delta shares to refresh this
    /// node's Shamir share in RAM without changing the threshold group secret `K`.
    /// Strictly enforces polynomial degree `commitments.len() == self.threshold - 1`.
    pub fn apply_pss_deltas(
        &self,
        contributions: &[([u8; R255_SCALAR_LEN], Vec<[u8; R255_ELEMENT_LEN]>)],
    ) -> Result<Self, CoreError> {
        self.apply_pss_deltas_for_threshold(self.threshold, contributions)
    }

    /// Applies verified Feldman VSS zero-constant PSS delta shares after verifying
    /// `expected_threshold == self.threshold` and `commitments.len() == expected_threshold - 1`.
    pub fn apply_pss_deltas_for_threshold(
        &self,
        expected_threshold: u16,
        contributions: &[([u8; R255_SCALAR_LEN], Vec<[u8; R255_ELEMENT_LEN]>)],
    ) -> Result<Self, CoreError> {
        if !(2..=16).contains(&expected_threshold) || expected_threshold != self.threshold {
            return Err(CoreError::ShamirSplitError);
        }
        if contributions.is_empty() || contributions.len() > 16 {
            return Err(CoreError::InvalidVoprfScalar);
        }
        let mut total_delta = Scalar::ZERO;
        for (delta_le, commitments) in contributions {
            r255_verify_pss_delta_for_threshold(
                self.node_id,
                expected_threshold,
                delta_le,
                commitments,
            )?;
            let d = parse_r255_scalar_le_allow_zero(delta_le)?;
            total_delta += d;
        }
        let new_scalar = self.scalar_k + total_delta;
        zeroize_with_fence(&mut total_delta);
        if new_scalar == Scalar::ZERO {
            return Err(CoreError::InvalidVoprfScalar);
        }
        Ok(Self::from_validated_scalar(
            new_scalar,
            self.node_id,
            self.threshold,
        ))
    }

    pub fn evaluate(
        &self,
        blinded_bytes: &[u8; R255_ELEMENT_LEN],
    ) -> Result<[u8; R255_ELEMENT_LEN], CoreError> {
        let b = parse_r255_point(blinded_bytes)?;
        let z = b * self.scalar_k;
        let z_bytes = z.compress().to_bytes();
        if z_bytes == [0u8; R255_ELEMENT_LEN] {
            return Err(CoreError::InvalidVoprfElement);
        }
        Ok(z_bytes)
    }

    pub fn evaluate_batch_with_dleq(
        &self,
        blinded_batch: &[[u8; R255_ELEMENT_LEN]],
    ) -> Result<(Vec<[u8; R255_ELEMENT_LEN]>, R255DleqProof), CoreError> {
        if blinded_batch.is_empty() {
            return Err(CoreError::InvalidVoprfElement);
        }

        let mut b_pts = Vec::with_capacity(blinded_batch.len());
        let mut z_pts = Vec::with_capacity(blinded_batch.len());
        let mut z_bytes_list = Vec::with_capacity(blinded_batch.len());

        for raw_b in blinded_batch {
            let b_pt = parse_r255_point(raw_b)?;
            let z_pt = b_pt * self.scalar_k;
            let z_bytes = z_pt.compress().to_bytes();
            if z_bytes == [0u8; R255_ELEMENT_LEN] {
                return Err(CoreError::InvalidVoprfElement);
            }
            b_pts.push(b_pt);
            z_pts.push(z_pt);
            z_bytes_list.push(z_bytes);
        }

        let (m_pt, z_comp_pt) = compute_r255_dleq_composites(
            &self.public_key_bytes,
            blinded_batch,
            &b_pts,
            &z_bytes_list,
            &z_pts,
        );

        let mut t_bytes = sample_nonzero_r255_scalar()?;
        let mut t = parse_r255_scalar_le(&t_bytes)?;
        zeroize_with_fence(&mut *t_bytes);

        let t2 = RISTRETTO_BASEPOINT_POINT * t;
        let t3 = m_pt * t;
        let c = compute_r255_dleq_challenge(
            &self.public_key_bytes,
            &m_pt.compress().to_bytes(),
            &z_comp_pt.compress().to_bytes(),
            &t2.compress().to_bytes(),
            &t3.compress().to_bytes(),
        );
        let mut s = t + c * self.scalar_k;
        zeroize_with_fence(&mut t);

        let proof = R255DleqProof {
            c_le: c.to_bytes(),
            s_le: s.to_bytes(),
        };
        zeroize_with_fence(&mut s);

        Ok((z_bytes_list, proof))
    }
}

fn compute_r255_dleq_composites(
    y_bytes: &[u8; R255_ELEMENT_LEN],
    b_bytes: &[[u8; R255_ELEMENT_LEN]],
    b_pts: &[RistrettoPoint],
    z_bytes: &[[u8; R255_ELEMENT_LEN]],
    z_pts: &[RistrettoPoint],
) -> (RistrettoPoint, RistrettoPoint) {
    let mut seed_hasher = Sha512::new();
    seed_hasher.update(b"elektrine-monarch-r255-dleq-seed-v2:");
    seed_hasher.update(y_bytes);
    seed_hasher.update((b_bytes.len() as u32).to_be_bytes());
    for (b_raw, z_raw) in b_bytes.iter().zip(z_bytes.iter()) {
        seed_hasher.update(b_raw);
        seed_hasher.update(z_raw);
    }
    let seed: [u8; 64] = seed_hasher.finalize().into();

    let mut m_acc = RistrettoPoint::default();
    let mut z_acc = RistrettoPoint::default();
    for idx in 0..b_pts.len() {
        let mut hasher = Sha512::new();
        hasher.update(b"elektrine-monarch-r255-dleq-d-v3:");
        hasher.update(seed);
        hasher.update((idx as u32).to_be_bytes());
        hasher.update(b_bytes[idx]);
        hasher.update(z_bytes[idx]);
        let wide: [u8; 64] = hasher.finalize().into();
        let d_raw = Scalar::from_bytes_mod_order_wide(&wide);
        let d = if d_raw == Scalar::ZERO {
            Scalar::ONE
        } else {
            d_raw
        };
        m_acc += b_pts[idx] * d;
        z_acc += z_pts[idx] * d;
    }
    (m_acc, z_acc)
}

fn compute_r255_dleq_challenge(
    y_bytes: &[u8; R255_ELEMENT_LEN],
    m_bytes: &[u8; R255_ELEMENT_LEN],
    z_bytes: &[u8; R255_ELEMENT_LEN],
    t2_bytes: &[u8; R255_ELEMENT_LEN],
    t3_bytes: &[u8; R255_ELEMENT_LEN],
) -> Scalar {
    let g_bytes = RISTRETTO_BASEPOINT_POINT.compress().to_bytes();
    let mut hasher = Sha512::new();
    hasher.update(b"elektrine-monarch-r255-dleq-c-v2:");
    hasher.update(g_bytes);
    hasher.update(y_bytes);
    hasher.update(m_bytes);
    hasher.update(z_bytes);
    hasher.update(t2_bytes);
    hasher.update(t3_bytes);
    let wide: [u8; 64] = hasher.finalize().into();
    let c = Scalar::from_bytes_mod_order_wide(&wide);
    if c == Scalar::ZERO { Scalar::ONE } else { c }
}

pub fn r255_verify_dleq_batch(
    y_bytes: &[u8; R255_ELEMENT_LEN],
    blinded_batch: &[[u8; R255_ELEMENT_LEN]],
    evaluated_batch: &[[u8; R255_ELEMENT_LEN]],
    proof: &R255DleqProof,
) -> Result<(), CoreError> {
    if blinded_batch.is_empty() || blinded_batch.len() != evaluated_batch.len() {
        return Err(CoreError::InvalidVoprfElement);
    }
    let y_pt = parse_r255_point(y_bytes)?;
    let c = parse_r255_scalar_le(&proof.c_le)?;
    let s = parse_r255_scalar_le(&proof.s_le)?;

    let mut b_pts = Vec::with_capacity(blinded_batch.len());
    let mut z_pts = Vec::with_capacity(evaluated_batch.len());
    for (raw_b, raw_z) in blinded_batch.iter().zip(evaluated_batch.iter()) {
        b_pts.push(parse_r255_point(raw_b)?);
        z_pts.push(parse_r255_point(raw_z)?);
    }

    let (m_pt, z_comp_pt) =
        compute_r255_dleq_composites(y_bytes, blinded_batch, &b_pts, evaluated_batch, &z_pts);
    if m_pt == RistrettoPoint::default() || z_comp_pt == RistrettoPoint::default() {
        return Err(CoreError::InvalidVoprfElement);
    }
    let t2 = RISTRETTO_BASEPOINT_POINT * s - y_pt * c;
    let t3 = m_pt * s - z_comp_pt * c;
    let expected_c = compute_r255_dleq_challenge(
        y_bytes,
        &m_pt.compress().to_bytes(),
        &z_comp_pt.compress().to_bytes(),
        &t2.compress().to_bytes(),
        &t3.compress().to_bytes(),
    );
    if expected_c == c {
        Ok(())
    } else {
        Err(CoreError::InvalidVoprfElement)
    }
}

pub type R255ScalarShare = (u16, Zeroizing<[u8; R255_SCALAR_LEN]>);

pub fn r255_shamir_split_scalar(
    secret_k_le: &[u8; R255_SCALAR_LEN],
    threshold: usize,
    node_ids: &[u16],
) -> Result<Vec<R255ScalarShare>, CoreError> {
    if threshold == 0 || node_ids.len() < threshold {
        return Err(CoreError::InvalidVoprfScalar);
    }
    for (idx, &id) in node_ids.iter().enumerate() {
        if id == 0 || node_ids[..idx].contains(&id) {
            return Err(CoreError::InvalidVoprfScalar);
        }
    }

    let k = parse_r255_scalar_le(secret_k_le)?;
    let mut coeffs = Vec::with_capacity(threshold);
    coeffs.push(k);
    for _ in 1..threshold {
        let mut r_bytes = sample_nonzero_r255_scalar()?;
        let r = parse_r255_scalar_le(&r_bytes)?;
        zeroize_with_fence(&mut *r_bytes);
        coeffs.push(r);
    }

    let mut shares = Vec::with_capacity(node_ids.len());
    for &nid in node_ids {
        let x = Scalar::from(nid);
        let mut acc = Scalar::ZERO;
        for c in coeffs.iter().rev() {
            acc = acc * x + *c;
        }
        if acc == Scalar::ZERO {
            for c in &mut coeffs {
                zeroize_with_fence(c);
            }
            return Err(CoreError::InvalidVoprfScalar);
        }
        let share_bytes = Zeroizing::new(acc.to_bytes());
        zeroize_with_fence(&mut acc);
        shares.push((nid, share_bytes));
    }
    for c in &mut coeffs {
        zeroize_with_fence(c);
    }
    Ok(shares)
}

pub fn r255_split_additive_scalars(
    secret_k_le: &[u8; R255_SCALAR_LEN],
    node_ids: &[u16],
) -> Result<Vec<R255ScalarShare>, CoreError> {
    if node_ids.is_empty() {
        return Err(CoreError::InvalidVoprfScalar);
    }
    for (idx, &id) in node_ids.iter().enumerate() {
        if id == 0 || node_ids[..idx].contains(&id) {
            return Err(CoreError::InvalidVoprfScalar);
        }
    }

    let mut remaining = parse_r255_scalar_le(secret_k_le)?;
    let mut shares = Vec::with_capacity(node_ids.len());
    for &nid in &node_ids[..node_ids.len() - 1] {
        let mut r_bytes = sample_nonzero_r255_scalar()?;
        let mut r = parse_r255_scalar_le(&r_bytes)?;
        zeroize_with_fence(&mut *r_bytes);
        remaining -= r;
        let out = Zeroizing::new(r.to_bytes());
        zeroize_with_fence(&mut r);
        shares.push((nid, out));
    }
    if remaining == Scalar::ZERO {
        zeroize_with_fence(&mut remaining);
        return Err(CoreError::InvalidVoprfScalar);
    }
    let last = Zeroizing::new(remaining.to_bytes());
    zeroize_with_fence(&mut remaining);
    shares.push((node_ids[node_ids.len() - 1], last));
    Ok(shares)
}

pub fn r255_combine_additive_scalars(
    scalars: &[[u8; R255_SCALAR_LEN]],
) -> Result<Zeroizing<[u8; R255_SCALAR_LEN]>, CoreError> {
    if scalars.is_empty() {
        return Err(CoreError::InvalidVoprfScalar);
    }
    let mut acc = Scalar::ZERO;
    for raw in scalars {
        let mut s = parse_r255_scalar_le(raw)?;
        acc += s;
        zeroize_with_fence(&mut s);
    }
    if acc == Scalar::ZERO {
        zeroize_with_fence(&mut acc);
        return Err(CoreError::InvalidVoprfScalar);
    }
    let out = Zeroizing::new(acc.to_bytes());
    zeroize_with_fence(&mut acc);
    Ok(out)
}

pub fn r255_shamir_reconstruct_scalar(
    shares: &[(u16, [u8; R255_SCALAR_LEN])],
) -> Result<Zeroizing<[u8; R255_SCALAR_LEN]>, CoreError> {
    if shares.is_empty() {
        return Err(CoreError::InvalidVoprfScalar);
    }
    for (idx, &(id, _)) in shares.iter().enumerate() {
        if id == 0 || shares[..idx].iter().any(|&(prev, _)| prev == id) {
            return Err(CoreError::InvalidVoprfScalar);
        }
    }

    let mut validated: Vec<(Scalar, Scalar)> = Vec::with_capacity(shares.len());
    for &(nid, ref s_le) in shares {
        let s = parse_r255_scalar_le(s_le)?;
        validated.push((Scalar::from(nid), s));
    }

    let mut acc = Scalar::ZERO;
    for i in 0..validated.len() {
        let (x_i, y_i) = validated[i];
        let mut num = Scalar::ONE;
        let mut den = Scalar::ONE;
        for (j, &(x_j, _)) in validated.iter().enumerate() {
            if i == j {
                continue;
            }
            num *= -x_j;
            den *= x_i - x_j;
        }
        if den == Scalar::ZERO {
            for (_, s) in &mut validated {
                zeroize_with_fence(s);
            }
            zeroize_with_fence(&mut acc);
            return Err(CoreError::InvalidVoprfScalar);
        }
        let lambda = num * den.invert();
        acc += y_i * lambda;
    }
    for (_, s) in &mut validated {
        zeroize_with_fence(s);
    }

    if acc == Scalar::ZERO {
        zeroize_with_fence(&mut acc);
        return Err(CoreError::InvalidVoprfScalar);
    }
    let out = Zeroizing::new(acc.to_bytes());
    zeroize_with_fence(&mut acc);
    Ok(out)
}

pub fn r255_compute_rekey_delta(
    old_k_le: &[u8; R255_SCALAR_LEN],
    new_k_le: &[u8; R255_SCALAR_LEN],
) -> Result<Zeroizing<[u8; R255_SCALAR_LEN]>, CoreError> {
    let mut old_k = parse_r255_scalar_le(old_k_le)?;
    let mut new_k = parse_r255_scalar_le(new_k_le)?;
    let mut delta = new_k * old_k.invert();
    zeroize_with_fence(&mut old_k);
    zeroize_with_fence(&mut new_k);
    if delta == Scalar::ZERO {
        zeroize_with_fence(&mut delta);
        return Err(CoreError::InvalidVoprfScalar);
    }
    let out = Zeroizing::new(delta.to_bytes());
    zeroize_with_fence(&mut delta);
    Ok(out)
}

pub fn r255_apply_rekey_delta(
    stored_point: &[u8; R255_ELEMENT_LEN],
    delta_le: &[u8; R255_SCALAR_LEN],
) -> Result<[u8; R255_ELEMENT_LEN], CoreError> {
    let pt = parse_r255_point(stored_point)?;
    let mut delta = parse_r255_scalar_le(delta_le)?;
    let updated = (pt * delta).compress().to_bytes();
    zeroize_with_fence(&mut delta);
    if updated == [0u8; R255_ELEMENT_LEN] {
        return Err(CoreError::InvalidVoprfElement);
    }
    Ok(updated)
}

fn parse_r255_scalar_le_allow_zero(bytes: &[u8; R255_SCALAR_LEN]) -> Result<Scalar, CoreError> {
    let s: Option<Scalar> = Scalar::from_canonical_bytes(*bytes).into();
    s.ok_or(CoreError::InvalidVoprfScalar)
}

pub struct R255PssContribution {
    pub sender_node_id: u16,
    pub threshold: u16,
    pub commitments: Vec<[u8; R255_ELEMENT_LEN]>,
    pub deltas: Vec<(u16, Zeroizing<[u8; R255_SCALAR_LEN]>)>,
}

/// Generates a Feldman VSS zero-constant polynomial contribution of degree `threshold - 1`:
/// `g(x) = a_1 * x + a_2 * x^2 + ... + a_{t-1} * x^{t-1} mod l` (with `g(0) = 0`),
/// publishing commitments `C_m = a_m * G` and shares `delta_i = g(i) mod l` for `i in 1..=max_signers`.
pub fn r255_pss_generate_contribution(
    sender_node_id: u16,
    threshold: u16,
    max_signers: u16,
) -> Result<R255PssContribution, CoreError> {
    if sender_node_id == 0 || threshold < 2 || max_signers < threshold || max_signers > 16 {
        return Err(CoreError::InvalidVoprfScalar);
    }
    let deg = (threshold - 1) as usize;
    let mut coeffs: Vec<Scalar> = Vec::with_capacity(deg);
    let mut commitments: Vec<[u8; R255_ELEMENT_LEN]> = Vec::with_capacity(deg);
    for _ in 0..deg {
        let mut raw = sample_nonzero_r255_scalar()?;
        let c = parse_r255_scalar_le(&raw)?;
        zeroize_with_fence(&mut *raw);
        let comm = (RISTRETTO_BASEPOINT_POINT * c).compress().to_bytes();
        coeffs.push(c);
        commitments.push(comm);
    }

    let mut deltas = Vec::with_capacity(max_signers as usize);
    for recv_id in 1..=max_signers {
        let x = Scalar::from(recv_id as u64);
        let mut x_pow = x;
        let mut acc = Scalar::ZERO;
        for c in &coeffs {
            acc += *c * x_pow;
            x_pow *= x;
        }
        let delta_bytes = Zeroizing::new(acc.to_bytes());
        zeroize_with_fence(&mut acc);
        deltas.push((recv_id, delta_bytes));
    }
    for c in &mut coeffs {
        zeroize_with_fence(c);
    }

    Ok(R255PssContribution {
        sender_node_id,
        threshold,
        commitments,
        deltas,
    })
}

/// Verifies that `delta_le * G == sum_{m=1}^{t-1} (receiver_node_id^m * commitments[m-1])`
/// AND strictly enforces `commitments.len() == (expected_threshold as usize) - 1`,
/// preventing a malicious sender from inflating polynomial degree and bricking a
/// lower-threshold quorum.
pub fn r255_verify_pss_delta_for_threshold(
    receiver_node_id: u16,
    expected_threshold: u16,
    delta_le: &[u8; R255_SCALAR_LEN],
    commitments: &[[u8; R255_ELEMENT_LEN]],
) -> Result<(), CoreError> {
    if !(2..=16).contains(&expected_threshold) {
        return Err(CoreError::ShamirSplitError);
    }
    let expected_degree = (expected_threshold as usize) - 1;
    if commitments.len() != expected_degree {
        return Err(CoreError::InvalidVoprfElement);
    }
    r255_verify_pss_delta(receiver_node_id, delta_le, commitments)
}

/// Verifies that `delta_le * G == sum_{m=1}^{t-1} (receiver_node_id^m * commitments[m-1])`,
/// cryptographically guaranteeing the sender's polynomial has constant term `g(0) = 0`.
pub fn r255_verify_pss_delta(
    receiver_node_id: u16,
    delta_le: &[u8; R255_SCALAR_LEN],
    commitments: &[[u8; R255_ELEMENT_LEN]],
) -> Result<(), CoreError> {
    if receiver_node_id == 0 || commitments.is_empty() || commitments.len() > 15 {
        return Err(CoreError::InvalidVoprfElement);
    }
    let delta = parse_r255_scalar_le_allow_zero(delta_le)?;
    let lhs = RISTRETTO_BASEPOINT_POINT * delta;

    let x = Scalar::from(receiver_node_id as u64);
    let mut x_pow = x;
    let mut rhs = RistrettoPoint::default();
    for comm_bytes in commitments {
        let c_pt = parse_r255_point(comm_bytes)?;
        rhs += c_pt * x_pow;
        x_pow *= x;
    }

    if lhs != rhs {
        return Err(CoreError::InvalidShamirShard);
    }
    Ok(())
}

/// Computes the invariant Shamir group public key `Y = sum_i lambda_i * Y_i` at `x = 0`
/// from a quorum of `(node_id, verifying_pubkey)` pairs.
pub fn r255_interpolate_group_pubkey(
    shares: &[(u16, [u8; R255_ELEMENT_LEN])],
) -> Result<[u8; R255_ELEMENT_LEN], CoreError> {
    if shares.is_empty() {
        return Err(CoreError::InvalidVoprfElement);
    }
    let mut parsed = Vec::with_capacity(shares.len());
    for (idx, (id, pk)) in shares.iter().enumerate() {
        if *id == 0 || shares[..idx].iter().any(|(prev_id, _)| prev_id == id) {
            return Err(CoreError::InvalidVoprfElement);
        }
        parsed.push((*id, parse_r255_point(pk)?));
    }
    let mut acc = RistrettoPoint::default();
    for (i, &(xi_id, xi_pt)) in parsed.iter().enumerate() {
        let xi = Scalar::from(xi_id as u64);
        let mut num = Scalar::ONE;
        let mut den = Scalar::ONE;
        for (j, &(xj_id, _)) in parsed.iter().enumerate() {
            if i == j {
                continue;
            }
            let xj = Scalar::from(xj_id as u64);
            num *= xj;
            den *= xj - xi;
        }
        if den == Scalar::ZERO {
            return Err(CoreError::InvalidVoprfElement);
        }
        let lambda = num * den.invert();
        acc += xi_pt * lambda;
    }
    let out = acc.compress().to_bytes();
    if out == [0u8; R255_ELEMENT_LEN] {
        return Err(CoreError::InvalidVoprfElement);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn r255_voprf_dleq_reshare_and_rekey_roundtrip() {
        let n1 = RistrettoOracleNodeKey::from_secret_seed(b"r255-epoch1-node1", 1);
        let n2 = RistrettoOracleNodeKey::from_secret_seed(b"r255-epoch1-node2", 2);

        let p = r255_hash_to_point("username", b"alice");
        let p_bytes = p.compress().to_bytes();

        let r_bytes = sample_nonzero_r255_scalar().unwrap();
        let r = parse_r255_scalar_le(&r_bytes).unwrap();
        let blinded = (p * r).compress().to_bytes();

        let (z1_batch, proof1) = n1.evaluate_batch_with_dleq(&[blinded]).unwrap();
        let (z2_batch, proof2) = n2.evaluate_batch_with_dleq(&[blinded]).unwrap();
        r255_verify_dleq_batch(n1.public_key_bytes(), &[blinded], &z1_batch, &proof1).unwrap();
        r255_verify_dleq_batch(n2.public_key_bytes(), &[blinded], &z2_batch, &proof2).unwrap();

        let z_comb =
            parse_r255_point(&z1_batch[0]).unwrap() + parse_r255_point(&z2_batch[0]).unwrap();
        let t_epoch1 = (z_comb * r.invert()).compress().to_bytes();

        let k1 = r255_combine_additive_scalars(&[
            *n1.to_scalar_le_zeroizing(),
            *n2.to_scalar_le_zeroizing(),
        ])
        .unwrap();
        let direct_t1 = (parse_r255_point(&p_bytes).unwrap() * parse_r255_scalar_le(&k1).unwrap())
            .compress()
            .to_bytes();
        assert_eq!(t_epoch1, direct_t1);

        let shares = r255_shamir_split_scalar(&k1, 2, &[1, 2, 3]).unwrap();
        let k1_rec = r255_shamir_reconstruct_scalar(&[
            (shares[0].0, *shares[0].1),
            (shares[2].0, *shares[2].1),
        ])
        .unwrap();
        assert_eq!(*k1_rec, *k1);

        let k2 = sample_nonzero_r255_scalar().unwrap();
        let delta = r255_compute_rekey_delta(&k1, &k2).unwrap();
        let t_rekeyed = r255_apply_rekey_delta(&t_epoch1, &delta).unwrap();
        let t_epoch2_direct = (p * parse_r255_scalar_le(&k2).unwrap())
            .compress()
            .to_bytes();
        assert_eq!(t_rekeyed, t_epoch2_direct);
        assert_ne!(t_rekeyed, t_epoch1);
    }

    #[test]
    fn r255_cross_language_reference_vectors() {
        let p = r255_hash_to_point("username", b"alice");
        let p_bytes = p.compress().to_bytes();
        assert_eq!(
            HEXLOWER.encode(&p_bytes),
            "c61f4deb3fb80c1aab17381f2e3b310c4b42690304c296b5b9d3fb049fa52a58"
        );

        let key = RistrettoOracleNodeKey::from_secret_seed(b"elektrine-r255-vector-seed-v2", 1);
        assert_eq!(
            HEXLOWER.encode(&*key.to_scalar_le_zeroizing()),
            "acc0bd2d16e052deae42f1125cfe02cfd2b36dee3eed4c8633d948eddadf7e0e"
        );
        assert_eq!(
            HEXLOWER.encode(key.public_key_bytes()),
            "66bac3df76c622e922ba7c9c023462fe2f6f65b0a639799c13dc72392be2fd11"
        );
        assert_eq!(key.canary_hex(), "af9c68622e7c924e");

        let z = key.evaluate(&p_bytes).unwrap();
        assert_eq!(
            HEXLOWER.encode(&z),
            "b055988934b7b6ca85543b5efdd06c2f729f85191f68da976709e3631315ba2a"
        );

        let key2 =
            RistrettoOracleNodeKey::from_secret_seed(b"elektrine-r255-vector-seed-v2-rot", 1);
        let delta = r255_compute_rekey_delta(
            &key.to_scalar_le_zeroizing(),
            &key2.to_scalar_le_zeroizing(),
        )
        .unwrap();
        assert_eq!(
            HEXLOWER.encode(&*delta),
            "3ce995fea210c66a21f5928959320e29a2644fcb44b9367706496114d49bf003"
        );
        let z_rekeyed = r255_apply_rekey_delta(&z, &delta).unwrap();
        assert_eq!(
            HEXLOWER.encode(&z_rekeyed),
            "a2ac40aa972b1946f32d255c845a967ffc234d436700b8d34fc557924a1c3e5f"
        );
        assert_eq!(z_rekeyed, key2.evaluate(&p_bytes).unwrap());
    }

    #[test]
    fn r255_pss_proactive_refresh_preserves_group_secret_and_rotates_shares() {
        let master = sample_nonzero_r255_scalar().unwrap();
        let shares = r255_shamir_split_scalar(&master, 2, &[1, 2, 3]).unwrap();
        let nodes: Vec<RistrettoOracleNodeKey> = shares
            .iter()
            .map(|(nid, s)| RistrettoOracleNodeKey::from_raw_scalar_le(s, *nid).unwrap())
            .collect();

        let group_pk_before = r255_interpolate_group_pubkey(&[
            (1, *nodes[0].public_key_bytes()),
            (2, *nodes[1].public_key_bytes()),
        ])
        .unwrap();

        let contribs: Vec<R255PssContribution> = [1u16, 2, 3]
            .iter()
            .map(|&nid| r255_pss_generate_contribution(nid, 2, 3).unwrap())
            .collect();

        let mut refreshed = Vec::new();
        for node in &nodes {
            let my_inputs: Vec<([u8; R255_SCALAR_LEN], Vec<[u8; R255_ELEMENT_LEN]>)> = contribs
                .iter()
                .map(|c| {
                    let delta = c
                        .deltas
                        .iter()
                        .find(|(recv, _)| *recv == node.node_id())
                        .unwrap()
                        .1
                        .clone();
                    (*delta, c.commitments.clone())
                })
                .collect();
            let updated = node.apply_pss_deltas(&my_inputs).unwrap();
            assert_ne!(updated.public_key_bytes(), node.public_key_bytes());
            refreshed.push(updated);
        }

        // All pairs reconstruct the exact same master scalar and group pubkey.
        for (a, b) in [(0usize, 1usize), (0, 2), (1, 2)] {
            let rec = r255_shamir_reconstruct_scalar(&[
                (refreshed[a].node_id(), *refreshed[a].to_scalar_le_zeroizing()),
                (refreshed[b].node_id(), *refreshed[b].to_scalar_le_zeroizing()),
            ])
            .unwrap();
            assert_eq!(*rec, *master);

            let gpk = r255_interpolate_group_pubkey(&[
                (refreshed[a].node_id(), *refreshed[a].public_key_bytes()),
                (refreshed[b].node_id(), *refreshed[b].public_key_bytes()),
            ])
            .unwrap();
            assert_eq!(gpk, group_pk_before);
        }

        // Cross-epoch combination (old share 1 + new share 2) fails to reconstruct master.
        let mixed = r255_shamir_reconstruct_scalar(&[
            (nodes[0].node_id(), *nodes[0].to_scalar_le_zeroizing()),
            (refreshed[1].node_id(), *refreshed[1].to_scalar_le_zeroizing()),
        ])
        .unwrap();
        assert_ne!(*mixed, *master);

        // Tampered delta is rejected fail-closed.
        let mut bad_delta = *contribs[0].deltas[0].1;
        bad_delta[0] ^= 0x01;
        assert!(
            nodes[0]
                .apply_pss_deltas(&[(bad_delta, contribs[0].commitments.clone())])
                .is_err()
        );

        // MED-13: Higher-degree polynomial (threshold 3 -> degree 2) MUST be rejected on
        // a threshold-2 share so a malicious coordinator cannot raise the quorum threshold.
        let inflated = r255_pss_generate_contribution(1, 3, 3).unwrap();
        assert_eq!(inflated.commitments.len(), 2);
        let inflated_delta = *inflated
            .deltas
            .iter()
            .find(|(recv, _)| *recv == nodes[0].node_id())
            .unwrap()
            .1;
        assert!(
            r255_verify_pss_delta_for_threshold(
                nodes[0].node_id(),
                2,
                &inflated_delta,
                &inflated.commitments,
            )
            .is_err()
        );
        assert!(
            nodes[0]
                .apply_pss_deltas(&[(inflated_delta, inflated.commitments.clone())])
                .is_err()
        );

        // Conversely, a threshold-3 share accepts degree-2 contributions and rejects degree-1.
        let shares_t3 = r255_shamir_split_scalar(&master, 3, &[1, 2, 3, 4]).unwrap();
        let node_t3 =
            RistrettoOracleNodeKey::from_raw_scalar_le_with_threshold(&shares_t3[0].1, 1, 3)
                .unwrap();
        assert_eq!(node_t3.threshold(), 3);
        let contrib_t3 = r255_pss_generate_contribution(2, 3, 4).unwrap();
        let d_t3 = *contrib_t3.deltas[0].1;
        let updated_t3 = node_t3
            .apply_pss_deltas(&[(d_t3, contrib_t3.commitments.clone())])
            .unwrap();
        assert_eq!(updated_t3.threshold(), 3);
        let d_t2 = *contribs[0].deltas[0].1;
        assert!(
            node_t3
                .apply_pss_deltas(&[(d_t2, contribs[0].commitments.clone())])
                .is_err()
        );
    }

    #[test]
    fn r255_client_blind_and_unblind_matches_direct_evaluation() {
        let alice_pt = r255_hash_to_point("username", b"alice").compress().to_bytes();
        assert_eq!(
            HEXLOWER.encode(&alice_pt),
            "c61f4deb3fb80c1aab17381f2e3b310c4b42690304c296b5b9d3fb049fa52a58"
        );
        let oracle = RistrettoOracleNodeKey::from_secret_seed(b"elektrine-client-blind-test", 1);
        let (blinded, blind_le) = r255_client_blind_input("username", b"alice").unwrap();
        assert_ne!(blinded, alice_pt);
        let evaluated = oracle.evaluate(&blinded).unwrap();
        let unblinded = r255_client_unblind_point(&evaluated, &blind_le).unwrap();
        let direct = oracle.evaluate(&alice_pt).unwrap();
        assert_eq!(unblinded, direct);
    }
}
