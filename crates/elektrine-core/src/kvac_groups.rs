//! Signal-style Zero-Knowledge Private Groups via Chase-Meiklejohn-Zaverucha
//! Keyed-Verification Anonymous Credentials (KVAC) over Ristretto255 + 1-of-N
//! CDS OR-Sigma group membership proofs.
//!
//! Matches `Elektrine.Messaging.Kvac` (Elixir) and `kvac_private_groups.js` (JS)
//! byte-for-byte.
//!
//! Cryptographic properties:
//! - **Zero `user_id` membership table**: Server stores only information-theoretically
//!   hiding Pedersen commitments `M_i = m0_i * G + r_i * G_mac` alongside the
//!   PQ-MLS encrypted group state & roster.
//! - **Anti-tagging issuance**: Server publishes `(W, X0, X1) = (w*G_mac, x0*G_mac, x1*G_mac)`
//!   and attaches a Chaum-Pedersen DLEQ proof that `V = (w + x0*m0 + x1*m1) * U`.
//! - **Unlinkable anonymous group auth**: Member re-randomizes `(U, V)` into
//!   `(U' = t*U, C_m0 = m0*U' + z*G_mac, V' = t*V + z*X0)` and attaches a 1-of-N
//!   CDS OR-Sigma proof that `C_m0` commits to the same `m0` as some `M_j` in the
//!   group's commitment list without revealing `j` or `m0`.

use alloc::vec::Vec;

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT as G;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::IsIdentity;
use sha2::{Digest, Sha512};
use zeroize::Zeroize;

use crate::{CoreError, fill_random};

const GEN_MAC_DOMAIN: &[u8] = b"elektrine:kvac:v1:gen:mac";
const ISSUE_DLEQ_DOMAIN: &[u8] = b"elektrine:kvac:v1:issue:dleq|";
const RING_PROOF_DOMAIN: &[u8] = b"elektrine:kvac:v1:ring:or|";
const UID_SCALAR_DOMAIN: &[u8] = b"elektrine:kvac:v1:uid|";

pub const KVAC_MAX_RING_SIZE: usize = 256;

/// Nothing-up-my-sleeve secondary generator `G_mac` on Ristretto255.
pub fn kvac_gen_mac() -> RistrettoPoint {
    let digest = Sha512::digest(GEN_MAC_DOMAIN);
    let mut wide = [0u8; 64];
    wide.copy_from_slice(&digest);
    RistrettoPoint::from_uniform_bytes(&wide)
}

/// Derives a canonical non-zero attribute scalar `m0` from server pepper + user id bytes.
pub fn kvac_uid_scalar(server_pepper: &[u8], user_id_bytes: &[u8]) -> Scalar {
    let mut h = Sha512::new();
    h.update(UID_SCALAR_DOMAIN);
    h.update((server_pepper.len() as u32).to_be_bytes());
    h.update(server_pepper);
    h.update(user_id_bytes);
    let digest = h.finalize();
    let mut wide = [0u8; 64];
    wide.copy_from_slice(&digest);
    let s = Scalar::from_bytes_mod_order_wide(&wide);
    if s == Scalar::ZERO { Scalar::ONE } else { s }
}

fn random_nonzero_scalar() -> Result<Scalar, CoreError> {
    let mut wide = [0u8; 64];
    fill_random(&mut wide)?;
    let s = Scalar::from_bytes_mod_order_wide(&wide);
    wide.zeroize();
    Ok(if s == Scalar::ZERO { Scalar::ONE } else { s })
}

fn decode_nonzero_point(bytes: &[u8; 32]) -> Result<RistrettoPoint, CoreError> {
    let pt = CompressedRistretto(*bytes)
        .decompress()
        .ok_or(CoreError::InvalidPublicKeyBundle)?;
    if pt.is_identity() {
        return Err(CoreError::InvalidPublicKeyBundle);
    }
    Ok(pt)
}

fn decode_any_point(bytes: &[u8; 32]) -> Result<RistrettoPoint, CoreError> {
    CompressedRistretto(*bytes)
        .decompress()
        .ok_or(CoreError::InvalidPublicKeyBundle)
}

fn decode_scalar(bytes: &[u8; 32]) -> Result<Scalar, CoreError> {
    Option::from(Scalar::from_canonical_bytes(*bytes)).ok_or(CoreError::PrivacyPassVerificationFailed)
}

#[derive(Clone)]
pub struct KvacServerKey {
    pub w: Scalar,
    pub x0: Scalar,
    pub x1: Scalar,
}

impl Drop for KvacServerKey {
    fn drop(&mut self) {
        self.w.zeroize();
        self.x0.zeroize();
        self.x1.zeroize();
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KvacServerParams {
    pub w_pub: [u8; 32],
    pub x0_pub: [u8; 32],
    pub x1_pub: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KvacCredential {
    pub m0: [u8; 32],
    pub m1_epoch: u64,
    pub u: [u8; 32],
    pub v: [u8; 32],
    pub issue_c: [u8; 32],
    pub issue_s: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KvacRingBranch {
    pub c: [u8; 32],
    pub s_m: [u8; 32],
    pub s_z: [u8; 32],
    pub s_r: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KvacGroupPresentation {
    pub m1_epoch: u64,
    pub u_prime: [u8; 32],
    pub c_m0: [u8; 32],
    pub v_prime: [u8; 32],
    pub branches: Vec<KvacRingBranch>,
}

impl KvacServerKey {
    pub fn from_seed(seed: &[u8]) -> Self {
        let derive = |label: &[u8]| -> Scalar {
            let mut h = Sha512::new();
            h.update(b"elektrine:kvac:v1:sk|");
            h.update(label);
            h.update(seed);
            let mut wide = [0u8; 64];
            wide.copy_from_slice(&h.finalize());
            let s = Scalar::from_bytes_mod_order_wide(&wide);
            wide.zeroize();
            if s == Scalar::ZERO { Scalar::ONE } else { s }
        };
        Self {
            w: derive(b"w|"),
            x0: derive(b"x0|"),
            x1: derive(b"x1|"),
        }
    }

    pub fn public_params(&self) -> KvacServerParams {
        let g_mac = kvac_gen_mac();
        KvacServerParams {
            w_pub: (self.w * g_mac).compress().to_bytes(),
            x0_pub: (self.x0 * g_mac).compress().to_bytes(),
            x1_pub: (self.x1 * g_mac).compress().to_bytes(),
        }
    }

    /// Issues an algebraic MAC credential `(U, V)` for `(m0, m1_epoch)` along with
    /// a Chaum-Pedersen DLEQ proof against public `(W, X0, X1)` preventing user tagging.
    pub fn issue(&self, m0: Scalar, m1_epoch: u64) -> Result<KvacCredential, CoreError> {
        let m1 = Scalar::from(m1_epoch);
        let u_scalar = random_nonzero_scalar()?;
        let u_pt = u_scalar * G;
        let alpha = self.w + self.x0 * m0 + self.x1 * m1;
        let v_pt = alpha * u_pt;

        let g_mac = kvac_gen_mac();
        let pub_combined = alpha * g_mac;
        let k = random_nonzero_scalar()?;
        let r1 = k * g_mac;
        let r2 = k * u_pt;

        let c = issue_dleq_challenge(
            &g_mac.compress().to_bytes(),
            &pub_combined.compress().to_bytes(),
            &u_pt.compress().to_bytes(),
            &v_pt.compress().to_bytes(),
            &r1.compress().to_bytes(),
            &r2.compress().to_bytes(),
            &m0.to_bytes(),
            m1_epoch,
        );
        let s = k + c * alpha;

        Ok(KvacCredential {
            m0: m0.to_bytes(),
            m1_epoch,
            u: u_pt.compress().to_bytes(),
            v: v_pt.compress().to_bytes(),
            issue_c: c.to_bytes(),
            issue_s: s.to_bytes(),
        })
    }

    /// Verifies an unlinkable 1-of-N group membership KVAC presentation.
    pub fn verify_group_presentation(
        &self,
        pres: &KvacGroupPresentation,
        member_commitments: &[[u8; 32]],
        context: &[u8],
    ) -> Result<(), CoreError> {
        if member_commitments.is_empty()
            || member_commitments.len() > KVAC_MAX_RING_SIZE
            || pres.branches.len() != member_commitments.len()
        {
            return Err(CoreError::PrivacyPassVerificationFailed);
        }

        let u_prime = decode_nonzero_point(&pres.u_prime)?;
        let c_m0 = decode_any_point(&pres.c_m0)?;
        let v_prime = decode_any_point(&pres.v_prime)?;
        let m1 = Scalar::from(pres.m1_epoch);

        // 1. Keyed-verification MAC check:
        //    V' == (w + x1 * m1) * U' + x0 * C_m0
        let expected_v = (self.w + self.x1 * m1) * u_prime + self.x0 * c_m0;
        if expected_v != v_prime {
            return Err(CoreError::PrivacyPassVerificationFailed);
        }

        // 2. 1-of-N CDS OR-Sigma check tying C_m0 to one hidden M_j in member_commitments
        let g_mac = kvac_gen_mac();
        let mut a_pts = Vec::with_capacity(member_commitments.len());
        let mut b_pts = Vec::with_capacity(member_commitments.len());
        let mut c_sum = Scalar::ZERO;

        for (i, m_bytes) in member_commitments.iter().enumerate() {
            let m_pt = decode_any_point(m_bytes)?;
            let br = &pres.branches[i];
            let ci = decode_scalar(&br.c)?;
            let s_m = decode_scalar(&br.s_m)?;
            let s_z = decode_scalar(&br.s_z)?;
            let s_r = decode_scalar(&br.s_r)?;

            let a_i = s_m * u_prime + s_z * g_mac - ci * c_m0;
            let b_i = s_m * G + s_r * g_mac - ci * m_pt;
            a_pts.push(a_i.compress().to_bytes());
            b_pts.push(b_i.compress().to_bytes());
            c_sum += ci;
        }

        let expected_c = ring_challenge(
            context,
            pres.m1_epoch,
            &pres.u_prime,
            &pres.c_m0,
            &pres.v_prime,
            member_commitments,
            &a_pts,
            &b_pts,
        );

        if c_sum == expected_c {
            Ok(())
        } else {
            Err(CoreError::PrivacyPassVerificationFailed)
        }
    }
}

/// Client verifies the server's anti-tagging issuance DLEQ proof against public `(W, X0, X1)`.
pub fn kvac_verify_issuance(
    params: &KvacServerParams,
    cred: &KvacCredential,
) -> Result<(), CoreError> {
    let w_pt = decode_any_point(&params.w_pub)?;
    let x0_pt = decode_any_point(&params.x0_pub)?;
    let x1_pt = decode_any_point(&params.x1_pub)?;
    let u_pt = decode_nonzero_point(&cred.u)?;
    let v_pt = decode_any_point(&cred.v)?;
    let m0 = decode_scalar(&cred.m0)?;
    let c = decode_scalar(&cred.issue_c)?;
    let s = decode_scalar(&cred.issue_s)?;
    let m1 = Scalar::from(cred.m1_epoch);

    let g_mac = kvac_gen_mac();
    let pub_combined = w_pt + m0 * x0_pt + m1 * x1_pt;
    let r1 = s * g_mac - c * pub_combined;
    let r2 = s * u_pt - c * v_pt;

    let expected = issue_dleq_challenge(
        &g_mac.compress().to_bytes(),
        &pub_combined.compress().to_bytes(),
        &cred.u,
        &cred.v,
        &r1.compress().to_bytes(),
        &r2.compress().to_bytes(),
        &cred.m0,
        cred.m1_epoch,
    );
    if expected == c {
        Ok(())
    } else {
        Err(CoreError::PrivacyPassVerificationFailed)
    }
}

/// Computes an information-theoretically hiding Pedersen commitment `M = m0 * G + r * G_mac`.
pub fn kvac_member_commitment(m0: &[u8; 32], blinding_r: &[u8; 32]) -> Result<[u8; 32], CoreError> {
    let m0_s = decode_scalar(m0)?;
    let r_s = decode_scalar(blinding_r)?;
    let pt = m0_s * G + r_s * kvac_gen_mac();
    Ok(pt.compress().to_bytes())
}

/// Client creates an unlinkable 1-of-N group membership KVAC presentation proving
/// `cred` matches `member_commitments[member_index]` with blinding `blinding_r`.
pub fn kvac_present_group_membership(
    params: &KvacServerParams,
    cred: &KvacCredential,
    member_commitments: &[[u8; 32]],
    member_index: usize,
    blinding_r: &[u8; 32],
    context: &[u8],
) -> Result<KvacGroupPresentation, CoreError> {
    if member_commitments.is_empty()
        || member_commitments.len() > KVAC_MAX_RING_SIZE
        || member_index >= member_commitments.len()
    {
        return Err(CoreError::InvalidPublicKeyBundle);
    }

    let x0_pt = decode_any_point(&params.x0_pub)?;
    let u_pt = decode_nonzero_point(&cred.u)?;
    let v_pt = decode_any_point(&cred.v)?;
    let m0 = decode_scalar(&cred.m0)?;
    let r_j = decode_scalar(blinding_r)?;
    let g_mac = kvac_gen_mac();

    let t = random_nonzero_scalar()?;
    let z = random_nonzero_scalar()?;
    let u_prime = t * u_pt;
    let c_m0 = m0 * u_prime + z * g_mac;
    let v_prime = t * v_pt + z * x0_pt;

    let u_prime_b = u_prime.compress().to_bytes();
    let c_m0_b = c_m0.compress().to_bytes();
    let v_prime_b = v_prime.compress().to_bytes();

    let n = member_commitments.len();
    let mut a_pts = alloc::vec![[0u8; 32]; n];
    let mut b_pts = alloc::vec![[0u8; 32]; n];
    let mut sim_c = alloc::vec![Scalar::ZERO; n];
    let mut sim_sm = alloc::vec![Scalar::ZERO; n];
    let mut sim_sz = alloc::vec![Scalar::ZERO; n];
    let mut sim_sr = alloc::vec![Scalar::ZERO; n];

    let mut k_m = random_nonzero_scalar()?;
    let mut k_z = random_nonzero_scalar()?;
    let mut k_r = random_nonzero_scalar()?;
    let mut c_other_sum = Scalar::ZERO;

    for (i, m_bytes) in member_commitments.iter().enumerate() {
        let m_pt = decode_any_point(m_bytes)?;
        if i == member_index {
            let a_j = k_m * u_prime + k_z * g_mac;
            let b_j = k_m * G + k_r * g_mac;
            a_pts[i] = a_j.compress().to_bytes();
            b_pts[i] = b_j.compress().to_bytes();
        } else {
            let ci = random_nonzero_scalar()?;
            let s_m = random_nonzero_scalar()?;
            let s_z = random_nonzero_scalar()?;
            let s_r = random_nonzero_scalar()?;
            let a_i = s_m * u_prime + s_z * g_mac - ci * c_m0;
            let b_i = s_m * G + s_r * g_mac - ci * m_pt;
            a_pts[i] = a_i.compress().to_bytes();
            b_pts[i] = b_i.compress().to_bytes();
            sim_c[i] = ci;
            sim_sm[i] = s_m;
            sim_sz[i] = s_z;
            sim_sr[i] = s_r;
            c_other_sum += ci;
        }
    }

    let c_total = ring_challenge(
        context,
        cred.m1_epoch,
        &u_prime_b,
        &c_m0_b,
        &v_prime_b,
        member_commitments,
        &a_pts,
        &b_pts,
    );

    let c_j = c_total - c_other_sum;
    sim_c[member_index] = c_j;
    sim_sm[member_index] = k_m + c_j * m0;
    sim_sz[member_index] = k_z + c_j * z;
    sim_sr[member_index] = k_r + c_j * r_j;

    k_m.zeroize();
    k_z.zeroize();
    k_r.zeroize();

    let branches = (0..n)
        .map(|i| KvacRingBranch {
            c: sim_c[i].to_bytes(),
            s_m: sim_sm[i].to_bytes(),
            s_z: sim_sz[i].to_bytes(),
            s_r: sim_sr[i].to_bytes(),
        })
        .collect();

    Ok(KvacGroupPresentation {
        m1_epoch: cred.m1_epoch,
        u_prime: u_prime_b,
        c_m0: c_m0_b,
        v_prime: v_prime_b,
        branches,
    })
}

#[allow(clippy::too_many_arguments)]
fn issue_dleq_challenge(
    g_mac: &[u8; 32],
    pub_combined: &[u8; 32],
    u: &[u8; 32],
    v: &[u8; 32],
    r1: &[u8; 32],
    r2: &[u8; 32],
    m0: &[u8; 32],
    m1_epoch: u64,
) -> Scalar {
    let mut h = Sha512::new();
    h.update(ISSUE_DLEQ_DOMAIN);
    h.update(g_mac);
    h.update(pub_combined);
    h.update(u);
    h.update(v);
    h.update(r1);
    h.update(r2);
    h.update(m0);
    h.update(m1_epoch.to_be_bytes());
    let mut wide = [0u8; 64];
    wide.copy_from_slice(&h.finalize());
    Scalar::from_bytes_mod_order_wide(&wide)
}

#[allow(clippy::too_many_arguments)]
fn ring_challenge(
    context: &[u8],
    m1_epoch: u64,
    u_prime: &[u8; 32],
    c_m0: &[u8; 32],
    v_prime: &[u8; 32],
    member_commitments: &[[u8; 32]],
    a_pts: &[[u8; 32]],
    b_pts: &[[u8; 32]],
) -> Scalar {
    let mut h = Sha512::new();
    h.update(RING_PROOF_DOMAIN);
    h.update((context.len() as u32).to_be_bytes());
    h.update(context);
    h.update(m1_epoch.to_be_bytes());
    h.update(u_prime);
    h.update(c_m0);
    h.update(v_prime);
    h.update((member_commitments.len() as u32).to_be_bytes());
    for m in member_commitments {
        h.update(m);
    }
    for (a, b) in a_pts.iter().zip(b_pts.iter()) {
        h.update(a);
        h.update(b);
    }
    let mut wide = [0u8; 64];
    wide.copy_from_slice(&h.finalize());
    Scalar::from_bytes_mod_order_wide(&wide)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kvac_private_group_issue_present_verify_and_reject_outsider() {
        let sk = KvacServerKey::from_seed(b"test-kvac-server-seed");
        let params = sk.public_params();

        let m_alice = kvac_uid_scalar(b"pepper", b"user:101");
        let m_bob = kvac_uid_scalar(b"pepper", b"user:202");
        let m_mallory = kvac_uid_scalar(b"pepper", b"user:999");

        let cred_alice = sk.issue(m_alice, 20261229).unwrap();
        let cred_mallory = sk.issue(m_mallory, 20261229).unwrap();
        kvac_verify_issuance(&params, &cred_alice).unwrap();
        kvac_verify_issuance(&params, &cred_mallory).unwrap();

        let r_alice = random_nonzero_scalar().unwrap().to_bytes();
        let r_bob = random_nonzero_scalar().unwrap().to_bytes();
        let roster = [
            kvac_member_commitment(&m_bob.to_bytes(), &r_bob).unwrap(),
            kvac_member_commitment(&m_alice.to_bytes(), &r_alice).unwrap(),
        ];

        let ctx = b"group:abc:commit:epoch=1";
        let pres1 =
            kvac_present_group_membership(&params, &cred_alice, &roster, 1, &r_alice, ctx).unwrap();
        let pres2 =
            kvac_present_group_membership(&params, &cred_alice, &roster, 1, &r_alice, ctx).unwrap();

        // Two presentations by the same member are unlinkable (distinct randomized U', C_m0, V').
        assert_ne!(pres1.u_prime, pres2.u_prime);
        assert_ne!(pres1.c_m0, pres2.c_m0);

        sk.verify_group_presentation(&pres1, &roster, ctx).unwrap();
        sk.verify_group_presentation(&pres2, &roster, ctx).unwrap();

        // Wrong context fails.
        assert!(
            sk.verify_group_presentation(&pres1, &roster, b"group:abc:commit:epoch=2")
                .is_err()
        );

        // Outsider Mallory cannot forge a proof for Alice's roster slot.
        let forged =
            kvac_present_group_membership(&params, &cred_mallory, &roster, 1, &r_alice, ctx)
                .unwrap();
        assert!(sk.verify_group_presentation(&forged, &roster, ctx).is_err());
    }
}
