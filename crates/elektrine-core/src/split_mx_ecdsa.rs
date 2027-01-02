//! Pure `no_std` 2-of-2 Malicious-Secure DKLS18/19 Threshold ECDSA on NIST P-256
//! backed by dealerless IKNP Oblivious Transfer checked MtA shares.
//!
//! Neither `mx-1` nor `mx-2` ever holds the full TLS certificate private key
//! `d = d_1 + d_2 mod n` or the full signing nonce `k = k_1 * k_2 mod n`.

use alloc::vec;
use alloc::vec::Vec;
use blake3::Hasher as Blake3Hasher;
use sha2::{Digest, Sha256};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub use crate::p256_primitives::{
    P256Point, P256Scalar, encode_p256_ecdsa_der, verify_p256_ecdsa_hash,
};
use crate::{CoreError, IknpReceiverBatch, IknpSenderBatch, PartyId, fill_random};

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
        *slot = P256Scalar::from_wide_le_bytes(&wide);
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
    let v = P256Scalar::from_wide_le_bytes(&wide);
    if v.is_zero() {
        P256Scalar::ONE
    } else {
        v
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
            let choice = Choice::from(bit);
            let added = r_sum.add(weights[256 + k]);
            r_sum = P256Scalar::ct_select(r_sum, added, choice);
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
            let bit_choice = Choice::from(bit);
            let g_xt = g_k.mul(xt);
            let add_term = P256Scalar::ct_select(P256Scalar::ZERO, g_xt, bit_choice);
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

}
