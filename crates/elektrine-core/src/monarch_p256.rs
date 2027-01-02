//! Monarch 2-of-N Shamir P-256 shares, deterministic customer TLS key tweaking,
//! Blind-Origin P-256 threshold ECIES sealing, and encrypted Proactive Secret
//! Sharing (PSS) refresh/recovery transport.

use alloc::string::String;
use alloc::vec::Vec;
use chacha20poly1305::aead::{Aead as XChaChaAead, Payload as XChaChaPayload};
use chacha20poly1305::{KeyInit as XChaChaKeyInit, XChaCha20Poly1305};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::p256_primitives::{P256Point, P256Scalar};
use crate::split_mx_ecdsa::P256ThresholdKeyShare;
use crate::{CoreError, PartyId, fill_random, zeroize_with_fence};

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
    if let Some(sid) = session_id
        && (sid.is_empty() || sid.len() > 128 || sid.as_bytes().contains(&0))
    {
        return Err(CoreError::FrostError("invalid PSS transport session_id"));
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
    let v = P256Scalar::from_wide_le_bytes(&wide);
    let scalar = if v.is_zero() {
        P256Scalar::ONE
    } else {
        v
    };
    Ok((Zeroizing::new(scalar.to_be_bytes()), add_blind))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use crate::split_mx_ecdsa::{
        DKLS_MTA_GADGET_BITS, DklsMtaSenderProof, P256ThresholdNonce,
        dkls_mta_p256_prepare_choices, dkls_mta_p256_receiver, dkls_mta_p256_sender,
        dkls_p256_presign_check_points, dkls_p256_signing_check_points,
        dkls_p256_signing_check_points_with_tweak, finalize_p256_threshold_signature,
    };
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
    fn shamir_2of3_p256_every_pair_produces_valid_dkls19_der_signature() {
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

            let ctx = b"shamir-2of3-dkls19";
            let (bases, expected_pts) =
                dkls_p256_signing_check_points(&r1, key_b.peer_pubkey(), &r_b, &msg_hash).unwrap();
            let (mut iknp_s, mut iknp_r) = setup_iknp();
            let enc = dkls_mta_p256_prepare_choices(&y_in, ctx).unwrap();
            let (mat, r_batch) = iknp_r
                .extend(&enc.choice_bits, 2 * DKLS_MTA_GADGET_BITS)
                .unwrap();
            let s_batch = iknp_s.process_matrix(&mat).unwrap();
            let (alpha, proof) = dkls_mta_p256_sender(&x_in, &bases, ctx, &s_batch).unwrap();
            let beta =
                dkls_mta_p256_receiver(&enc, &expected_pts, &bases, ctx, &proof, &r_batch).unwrap();

            let s1 = alpha[0].add(alpha[1]);
            let s2 = beta[0].add(beta[1]);
            let der_sig =
                finalize_p256_threshold_signature(&group_pk, &msg_hash, &r_a, s1, s2).unwrap();
            assert_eq!(der_sig[0], 0x30);
        }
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
