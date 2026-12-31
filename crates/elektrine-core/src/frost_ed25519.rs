//! RFC 9591 `FROST(Ed25519, SHA-512)` threshold signature engine (`no_std`, zero unsafe).
//!
//! Designed to neutralize single-host `tee.fail` physical DDR5 interposition and
//! hypervisor side-channel attacks (`SEV-Step`, `WeSee`, `Ahoi`) by ensuring
//! long-lived Ed25519 signing keys (DKIM, DNSSEC, Key Transparency, Edge
//! control-plane, release manifests) NEVER exist in full on any single machine.
//!
//! Security invariants:
//! - Outputs standard 64-byte RFC 8032 Ed25519 signatures verified by
//!   `ed25519_dalek::VerifyingKey::verify_strict` and Erlang `:crypto.verify/5`.
//! - Signing nonces (`FrostSigningNonces`) are move-only (consumed by value in
//!   `frost_sign_share`) and zeroized with a compiler fence immediately after use,
//!   making nonce reuse structurally impossible in RAM and immune to host disk
//!   rollback attacks.
//! - Supports both trusted-dealer ceremony generation (`frost_keygen_dealer`),
//!   zero-dealer Pedersen DKG (`frost_dkg_round1` / `frost_dkg_finalize`), and
//!   proactive share refresh (`frost_refresh_round1` / `frost_refresh_finalize`)
//!   that re-randomizes all node shares without changing the group public key.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::fmt;

use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::IsIdentity;
use ed25519_dalek::{Signature, VerifyingKey};
use hkdf::Hkdf;
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{CoreError, zeroize_with_fence};

/// RFC 9591 Section 6.5 ciphersuite context string for `FROST(Ed25519, SHA-512)`.
pub const FROST_ED25519_CONTEXT: &[u8] = b"FROST-ED25519-SHA512-v1";

/// Maximum participants allowed in a Monarch FROST quorum.
pub const FROST_MAX_SIGNERS: u16 = 16;

/// Encoded Ed25519 group element / scalar length.
pub const FROST_ELEMENT_LEN: usize = 32;
pub const FROST_SCALAR_LEN: usize = 32;
pub const FROST_SIGNATURE_LEN: usize = 64;

/// A single participant's secret key share and public group metadata.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct FrostKeyShare {
    #[zeroize(skip)]
    pub node_id: u16,
    #[zeroize(skip)]
    pub threshold: u16,
    #[zeroize(skip)]
    pub max_signers: u16,
    signing_share: Scalar,
    #[zeroize(skip)]
    verifying_share: [u8; FROST_ELEMENT_LEN],
    #[zeroize(skip)]
    group_public_key: [u8; FROST_ELEMENT_LEN],
}

impl fmt::Debug for FrostKeyShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FrostKeyShare")
            .field("node_id", &self.node_id)
            .field("threshold", &self.threshold)
            .field("max_signers", &self.max_signers)
            .field("signing_share", &"[REDACTED-FROST]")
            .finish()
    }
}

impl FrostKeyShare {
    /// Constructs a `FrostKeyShare` from a canonical 32-byte little-endian scalar
    /// and a 32-byte compressed Ed25519 group public key.
    pub fn from_bytes(
        node_id: u16,
        threshold: u16,
        max_signers: u16,
        signing_share_le: &[u8; FROST_SCALAR_LEN],
        group_public_key: &[u8; FROST_ELEMENT_LEN],
    ) -> Result<Self, CoreError> {
        validate_quorum_params(node_id, threshold, max_signers)?;
        let signing_share = parse_nonzero_scalar_le(signing_share_le)?;
        let _group_pt = parse_ed25519_point(group_public_key)?;
        // Also ensure group_public_key is accepted by ed25519_dalek strict verifier.
        VerifyingKey::from_bytes(group_public_key)
            .map_err(|_| CoreError::FrostError("invalid Ed25519 group public key"))?;

        let verifying_share = (signing_share * ED25519_BASEPOINT_POINT)
            .compress()
            .to_bytes();

        Ok(Self {
            node_id,
            threshold,
            max_signers,
            signing_share,
            verifying_share,
            group_public_key: *group_public_key,
        })
    }

    pub fn signing_share_bytes(&self) -> Zeroizing<[u8; FROST_SCALAR_LEN]> {
        Zeroizing::new(self.signing_share.to_bytes())
    }

    pub fn verifying_share_bytes(&self) -> [u8; FROST_ELEMENT_LEN] {
        self.verifying_share
    }

    pub fn group_public_key_bytes(&self) -> [u8; FROST_ELEMENT_LEN] {
        self.group_public_key
    }

    pub(crate) fn signing_scalar(&self) -> Scalar {
        self.signing_share
    }
}

/// Move-only ephemeral Round-1 secret nonces `(d_i, e_i)`.
///
/// Intentionally does NOT implement `Clone` or `Serialize`: nonces must remain
/// strictly in volatile RAM and be consumed exactly once in `frost_sign_share`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct FrostSigningNonces {
    #[zeroize(skip)]
    node_id: u16,
    hiding: Scalar,
    binding: Scalar,
    #[zeroize(skip)]
    hiding_commitment: [u8; FROST_ELEMENT_LEN],
    #[zeroize(skip)]
    binding_commitment: [u8; FROST_ELEMENT_LEN],
}

impl fmt::Debug for FrostSigningNonces {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FrostSigningNonces")
            .field("node_id", &self.node_id)
            .field("nonces", &"[REDACTED-EPHEMERAL]")
            .finish()
    }
}

impl FrostSigningNonces {
    pub fn commitment(&self) -> FrostSigningCommitment {
        FrostSigningCommitment {
            node_id: self.node_id,
            hiding: self.hiding_commitment,
            binding: self.binding_commitment,
        }
    }
}

/// Public Round-1 commitment `(D_i, E_i)` published by participant `node_id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrostSigningCommitment {
    pub node_id: u16,
    pub hiding: [u8; FROST_ELEMENT_LEN],
    pub binding: [u8; FROST_ELEMENT_LEN],
}

/// Public Round-2 signature share `z_i` returned by participant `node_id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrostSignatureShare {
    pub node_id: u16,
    pub share: [u8; FROST_SCALAR_LEN],
}

/// Result of a trusted-dealer keygen ceremony.
pub struct FrostCeremonyResult {
    pub threshold: u16,
    pub max_signers: u16,
    pub group_public_key: [u8; FROST_ELEMENT_LEN],
    pub verifying_shares: BTreeMap<u16, [u8; FROST_ELEMENT_LEN]>,
    pub key_shares: Vec<FrostKeyShare>,
}

/// Secret state kept strictly in RAM by a participant between DKG Round 1 and Round 2.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct FrostDkgRound1Secret {
    #[zeroize(skip)]
    pub node_id: u16,
    #[zeroize(skip)]
    pub threshold: u16,
    #[zeroize(skip)]
    pub max_signers: u16,
    #[zeroize(skip)]
    pub is_refresh: bool,
    coefficients: Vec<Scalar>,
}

/// Public broadcast package from DKG / Refresh Round 1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrostDkgRound1Package {
    pub node_id: u16,
    /// Feldman VSS commitments `[a_0 * B, a_1 * B, ..., a_{t-1} * B]`.
    /// For proactive refresh (`is_refresh == true`), `commitments[0]` is the identity point.
    pub commitments: Vec<[u8; FROST_ELEMENT_LEN]>,
    /// Schnorr proof-of-knowledge `(R, mu)` for `a_0` (zeroed when `is_refresh == true`).
    pub pok_r: [u8; FROST_ELEMENT_LEN],
    pub pok_mu: [u8; FROST_SCALAR_LEN],
}

/// Private point-to-point share sent from `sender_id` to `recipient_id` in DKG Round 2.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct FrostDkgRound2Share {
    #[zeroize(skip)]
    pub sender_id: u16,
    #[zeroize(skip)]
    pub recipient_id: u16,
    pub share: [u8; FROST_SCALAR_LEN],
}

fn validate_quorum_params(node_id: u16, threshold: u16, max_signers: u16) -> Result<(), CoreError> {
    if max_signers == 0 || max_signers > FROST_MAX_SIGNERS {
        return Err(CoreError::FrostError("max_signers must be in 1..=16"));
    }
    if threshold == 0 || threshold > max_signers {
        return Err(CoreError::FrostError(
            "threshold must be in 1..=max_signers",
        ));
    }
    if node_id == 0 || node_id > max_signers {
        return Err(CoreError::FrostError("node_id must be in 1..=max_signers"));
    }
    Ok(())
}

fn serialize_identifier(node_id: u16) -> [u8; FROST_SCALAR_LEN] {
    Scalar::from(node_id as u64).to_bytes()
}

fn parse_ed25519_point(bytes: &[u8; FROST_ELEMENT_LEN]) -> Result<EdwardsPoint, CoreError> {
    let compressed = CompressedEdwardsY(*bytes);
    let point = compressed
        .decompress()
        .ok_or(CoreError::FrostError("invalid Ed25519 point encoding"))?;
    if point.compress().to_bytes() != *bytes {
        return Err(CoreError::FrostError("non-canonical Ed25519 point"));
    }
    if !point.is_torsion_free() {
        return Err(CoreError::FrostError(
            "Ed25519 point has small-order torsion",
        ));
    }
    if point.is_identity() {
        return Err(CoreError::FrostError("identity Ed25519 point forbidden"));
    }
    Ok(point)
}

fn parse_ed25519_point_allowing_identity(
    bytes: &[u8; FROST_ELEMENT_LEN],
) -> Result<EdwardsPoint, CoreError> {
    let compressed = CompressedEdwardsY(*bytes);
    let point = compressed
        .decompress()
        .ok_or(CoreError::FrostError("invalid Ed25519 point encoding"))?;
    if point.compress().to_bytes() != *bytes {
        return Err(CoreError::FrostError("non-canonical Ed25519 point"));
    }
    if !point.is_torsion_free() {
        return Err(CoreError::FrostError(
            "Ed25519 point has small-order torsion",
        ));
    }
    Ok(point)
}

fn parse_scalar_le(bytes: &[u8; FROST_SCALAR_LEN]) -> Result<Scalar, CoreError> {
    let opt: Option<Scalar> = Scalar::from_canonical_bytes(*bytes).into();
    opt.ok_or(CoreError::FrostError("non-canonical Ed25519 scalar"))
}

fn parse_nonzero_scalar_le(bytes: &[u8; FROST_SCALAR_LEN]) -> Result<Scalar, CoreError> {
    let scalar = parse_scalar_le(bytes)?;
    if scalar == Scalar::ZERO {
        return Err(CoreError::FrostError("zero Ed25519 scalar forbidden"));
    }
    Ok(scalar)
}

fn sample_nonzero_scalar() -> Result<Scalar, CoreError> {
    let mut wide = Zeroizing::new([0u8; 64]);
    for _ in 0..8 {
        getrandom::fill(&mut *wide).map_err(|_| CoreError::EntropyUnavailable)?;
        let s = Scalar::from_bytes_mod_order_wide(&wide);
        zeroize_with_fence(&mut *wide);
        if s != Scalar::ZERO {
            return Ok(s);
        }
    }
    Err(CoreError::EntropyUnavailable)
}

fn hash_to_scalar(domain_suffix: &[u8], parts: &[&[u8]]) -> Scalar {
    let mut hasher = Sha512::new();
    hasher.update(FROST_ED25519_CONTEXT);
    hasher.update(domain_suffix);
    for p in parts {
        hasher.update(p);
    }
    let digest: [u8; 64] = hasher.finalize().into();
    Scalar::from_bytes_mod_order_wide(&digest)
}

/// RFC 9591 §6.5 `H1(m)` (binding factor).
fn h1(parts: &[&[u8]]) -> Scalar {
    hash_to_scalar(b"rho", parts)
}

/// RFC 9591 §6.5 `H2(m)` (standard RFC 8032 Ed25519 challenge hash).
fn h2(r_bytes: &[u8; 32], group_pk_bytes: &[u8; 32], msg: &[u8]) -> Scalar {
    let mut hasher = Sha512::new();
    hasher.update(r_bytes);
    hasher.update(group_pk_bytes);
    hasher.update(msg);
    let digest: [u8; 64] = hasher.finalize().into();
    Scalar::from_bytes_mod_order_wide(&digest)
}

/// RFC 9591 §6.5 `H3(m)` (nonce derivation).
fn h3(random_bytes: &[u8; 32], secret_bytes: &[u8; 32]) -> Scalar {
    hash_to_scalar(b"nonce", &[random_bytes, secret_bytes])
}

/// RFC 9591 §6.5 `H4(m)` (message digest for binding factor).
fn h4(msg: &[u8]) -> [u8; 64] {
    let mut hasher = Sha512::new();
    hasher.update(FROST_ED25519_CONTEXT);
    hasher.update(b"msg");
    hasher.update(msg);
    hasher.finalize().into()
}

/// RFC 9591 §6.5 `H5(m)` (commitment list digest for binding factor).
fn h5(encoded_commitments: &[u8]) -> [u8; 64] {
    let mut hasher = Sha512::new();
    hasher.update(FROST_ED25519_CONTEXT);
    hasher.update(b"com");
    hasher.update(encoded_commitments);
    hasher.finalize().into()
}

/// Pedersen DKG Schnorr PoK hash (`HDKG`).
fn h_dkg(node_id: u16, c0: &[u8; 32], r: &[u8; 32]) -> Scalar {
    let id_bytes = serialize_identifier(node_id);
    hash_to_scalar(b"dkg", &[&id_bytes, c0, r])
}

fn eval_polynomial(coeffs: &[Scalar], x: Scalar) -> Scalar {
    let mut acc = Scalar::ZERO;
    for c in coeffs.iter().rev() {
        acc = acc * x + *c;
    }
    acc
}

/// Computes Lagrange coefficient `lambda_i(0)` for participant `node_id` among `signer_ids`.
pub fn lagrange_coefficient(node_id: u16, signer_ids: &[u16]) -> Result<Scalar, CoreError> {
    if node_id == 0 || !signer_ids.contains(&node_id) {
        return Err(CoreError::FrostError("signer id missing from signer set"));
    }
    let xi = Scalar::from(node_id as u64);
    let mut num = Scalar::ONE;
    let mut den = Scalar::ONE;

    for &other in signer_ids {
        if other == 0 {
            return Err(CoreError::FrostError("zero signer id forbidden"));
        }
        if other == node_id {
            continue;
        }
        let xj = Scalar::from(other as u64);
        num *= xj;
        den *= xj - xi;
    }

    if den == Scalar::ZERO {
        return Err(CoreError::FrostError("duplicate signer id in signer set"));
    }
    Ok(num * den.invert())
}

type NormalizedCommitment = (u16, EdwardsPoint, EdwardsPoint, [u8; 32], [u8; 32]);
type BindingFactorsAndCommitment = (BTreeMap<u16, Scalar>, EdwardsPoint, [u8; FROST_ELEMENT_LEN]);
type VerifiedDkgSum = (Scalar, EdwardsPoint, BTreeMap<u16, Vec<EdwardsPoint>>);

/// Validates and sorts Round-1 commitments strictly ascending by `node_id`,
/// checking that all points are valid canonical prime-order Ed25519 points.
fn normalize_commitments(
    commitments: &[FrostSigningCommitment],
    min_signers: usize,
) -> Result<Vec<NormalizedCommitment>, CoreError> {
    if commitments.len() < min_signers || commitments.len() > FROST_MAX_SIGNERS as usize {
        return Err(CoreError::FrostError("invalid commitment signer count"));
    }

    let mut sorted: Vec<&FrostSigningCommitment> = commitments.iter().collect();
    sorted.sort_by_key(|c| c.node_id);

    let mut out = Vec::with_capacity(sorted.len());
    let mut prev_id: Option<u16> = None;

    for c in sorted {
        if c.node_id == 0 {
            return Err(CoreError::FrostError("zero node_id in commitments"));
        }
        if prev_id == Some(c.node_id) {
            return Err(CoreError::FrostError("duplicate node_id in commitments"));
        }
        prev_id = Some(c.node_id);
        let hiding_pt = parse_ed25519_point(&c.hiding)?;
        let binding_pt = parse_ed25519_point(&c.binding)?;
        out.push((c.node_id, hiding_pt, binding_pt, c.hiding, c.binding));
    }
    Ok(out)
}

fn encode_commitments_sorted(sorted: &[NormalizedCommitment]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(sorted.len() * 96);
    for (node_id, _, _, hiding_bytes, binding_bytes) in sorted {
        buf.extend_from_slice(&serialize_identifier(*node_id));
        buf.extend_from_slice(hiding_bytes);
        buf.extend_from_slice(binding_bytes);
    }
    buf
}

fn compute_binding_factors_and_group_commitment(
    group_pubkey: &[u8; FROST_ELEMENT_LEN],
    sorted: &[NormalizedCommitment],
    message: &[u8],
) -> Result<BindingFactorsAndCommitment, CoreError> {
    let msg_hash = h4(message);
    let encoded_commitments = encode_commitments_sorted(sorted);
    let com_hash = h5(&encoded_commitments);

    let mut binding_factors = BTreeMap::new();
    let mut group_commitment = EdwardsPoint::default();

    for (node_id, hiding_pt, binding_pt, _, _) in sorted {
        let id_bytes = serialize_identifier(*node_id);
        let rho = h1(&[group_pubkey, &msg_hash, &com_hash, &id_bytes]);
        binding_factors.insert(*node_id, rho);
        group_commitment += *hiding_pt + rho * *binding_pt;
    }

    if group_commitment.is_identity() {
        return Err(CoreError::FrostError("degenerate group commitment"));
    }
    let group_commitment_bytes = group_commitment.compress().to_bytes();
    Ok((binding_factors, group_commitment, group_commitment_bytes))
}

/// Trusted-dealer `threshold`-of-`max_signers` key generation ceremony.
///
/// The temporary master secret scalar is zeroized with a compiler fence before returning.
pub fn frost_keygen_dealer(
    threshold: u16,
    max_signers: u16,
) -> Result<FrostCeremonyResult, CoreError> {
    validate_quorum_params(1, threshold, max_signers)?;

    let mut coeffs = Vec::with_capacity(threshold as usize);
    for _ in 0..threshold {
        coeffs.push(sample_nonzero_scalar()?);
    }

    let group_pt = coeffs[0] * ED25519_BASEPOINT_POINT;
    let group_public_key = group_pt.compress().to_bytes();

    let mut verifying_shares = BTreeMap::new();
    let mut key_shares = Vec::with_capacity(max_signers as usize);

    for node_id in 1..=max_signers {
        let x = Scalar::from(node_id as u64);
        let mut share_scalar = eval_polynomial(&coeffs, x);
        if share_scalar == Scalar::ZERO {
            for c in &mut coeffs {
                c.zeroize();
            }
            return Err(CoreError::FrostError("degenerate zero share generated"));
        }
        let mut share_bytes = Zeroizing::new(share_scalar.to_bytes());
        let key_share = FrostKeyShare::from_bytes(
            node_id,
            threshold,
            max_signers,
            &share_bytes,
            &group_public_key,
        )?;
        share_scalar.zeroize();
        zeroize_with_fence(&mut *share_bytes);

        verifying_shares.insert(node_id, key_share.verifying_share_bytes());
        key_shares.push(key_share);
    }

    for c in &mut coeffs {
        c.zeroize();
    }

    Ok(FrostCeremonyResult {
        threshold,
        max_signers,
        group_public_key,
        verifying_shares,
        key_shares,
    })
}

/// Zero-dealer Pedersen DKG Round 1: each Monarch box generates its own secret
/// polynomial and broadcasts Feldman VSS commitments + Schnorr proof-of-knowledge.
pub fn frost_dkg_round1(
    node_id: u16,
    threshold: u16,
    max_signers: u16,
) -> Result<(FrostDkgRound1Secret, FrostDkgRound1Package), CoreError> {
    dkg_or_refresh_round1(node_id, threshold, max_signers, false)
}

/// Proactive Share Refresh Round 1: identical to Pedersen DKG except `a_0 = 0`,
/// so summing refresh deltas re-randomizes every node's share WITHOUT changing
/// the group public key `Y`.
pub fn frost_refresh_round1(
    node_id: u16,
    threshold: u16,
    max_signers: u16,
) -> Result<(FrostDkgRound1Secret, FrostDkgRound1Package), CoreError> {
    dkg_or_refresh_round1(node_id, threshold, max_signers, true)
}

fn dkg_or_refresh_round1(
    node_id: u16,
    threshold: u16,
    max_signers: u16,
    is_refresh: bool,
) -> Result<(FrostDkgRound1Secret, FrostDkgRound1Package), CoreError> {
    validate_quorum_params(node_id, threshold, max_signers)?;

    let mut coeffs = Vec::with_capacity(threshold as usize);
    if is_refresh {
        coeffs.push(Scalar::ZERO);
    } else {
        coeffs.push(sample_nonzero_scalar()?);
    }
    for _ in 1..threshold {
        coeffs.push(sample_nonzero_scalar()?);
    }

    let commitments: Vec<[u8; 32]> = coeffs
        .iter()
        .map(|c| (*c * ED25519_BASEPOINT_POINT).compress().to_bytes())
        .collect();

    let (pok_r, pok_mu) = if is_refresh {
        ([0u8; 32], [0u8; 32])
    } else {
        let mut k = sample_nonzero_scalar()?;
        let r_bytes = (k * ED25519_BASEPOINT_POINT).compress().to_bytes();
        let challenge = h_dkg(node_id, &commitments[0], &r_bytes);
        let mu = k + coeffs[0] * challenge;
        k.zeroize();
        (r_bytes, mu.to_bytes())
    };

    Ok((
        FrostDkgRound1Secret {
            node_id,
            threshold,
            max_signers,
            is_refresh,
            coefficients: coeffs,
        },
        FrostDkgRound1Package {
            node_id,
            commitments,
            pok_r,
            pok_mu,
        },
    ))
}

/// Evaluates a participant's Round-1 polynomial for every recipient `1..=max_signers`.
pub fn frost_dkg_round2_shares(
    secret: &FrostDkgRound1Secret,
) -> Result<Vec<FrostDkgRound2Share>, CoreError> {
    let mut shares = Vec::with_capacity(secret.max_signers as usize);
    for recipient_id in 1..=secret.max_signers {
        let x = Scalar::from(recipient_id as u64);
        let mut val = eval_polynomial(&secret.coefficients, x);
        let share_bytes = val.to_bytes();
        val.zeroize();
        shares.push(FrostDkgRound2Share {
            sender_id: secret.node_id,
            recipient_id,
            share: share_bytes,
        });
    }
    Ok(shares)
}

/// Verifies all peers' Feldman VSS commitments, Schnorr PoKs, and received Round-2
/// shares, then finalizes this participant's `FrostKeyShare` and the full verifying
/// share map without any single machine ever knowing the group private key.
pub fn frost_dkg_finalize(
    secret: FrostDkgRound1Secret,
    round1_packages: &[FrostDkgRound1Package],
    received_shares: &[FrostDkgRound2Share],
) -> Result<(FrostKeyShare, BTreeMap<u16, [u8; FROST_ELEMENT_LEN]>), CoreError> {
    if secret.is_refresh {
        return Err(CoreError::FrostError(
            "use frost_refresh_finalize for refresh round1 secret",
        ));
    }

    let (delta_scalar, group_pt, peer_commitments) =
        verify_dkg_packages_and_sum(&secret, round1_packages, received_shares)?;

    if group_pt.is_identity() {
        return Err(CoreError::FrostError("degenerate DKG group public key"));
    }
    let group_public_key = group_pt.compress().to_bytes();
    let mut share_bytes = Zeroizing::new(delta_scalar.to_bytes());
    let key_share = FrostKeyShare::from_bytes(
        secret.node_id,
        secret.threshold,
        secret.max_signers,
        &share_bytes,
        &group_public_key,
    )?;
    zeroize_with_fence(&mut *share_bytes);

    let verifying_shares = compute_dkg_verifying_shares(secret.max_signers, &peer_commitments)?;
    Ok((key_share, verifying_shares))
}

/// Finalizes a Proactive Share Refresh round, adding the verified zero-secret delta
/// to `existing_share` so every node gets a fresh share while `group_public_key`
/// stays bit-for-bit identical.
pub fn frost_refresh_finalize(
    existing_share: &FrostKeyShare,
    secret: FrostDkgRound1Secret,
    round1_packages: &[FrostDkgRound1Package],
    received_shares: &[FrostDkgRound2Share],
) -> Result<(FrostKeyShare, BTreeMap<u16, [u8; FROST_ELEMENT_LEN]>), CoreError> {
    if !secret.is_refresh {
        return Err(CoreError::FrostError(
            "refresh_finalize requires a refresh round1 secret",
        ));
    }
    if secret.node_id != existing_share.node_id
        || secret.threshold != existing_share.threshold
        || secret.max_signers != existing_share.max_signers
    {
        return Err(CoreError::FrostError(
            "refresh parameters do not match existing key share",
        ));
    }

    let (delta_scalar, group_delta_pt, peer_commitments) =
        verify_dkg_packages_and_sum(&secret, round1_packages, received_shares)?;
    if !group_delta_pt.is_identity() {
        return Err(CoreError::FrostError(
            "refresh commitments must preserve group public key (a_0 = 0)",
        ));
    }

    let mut new_scalar = existing_share.signing_scalar() + delta_scalar;
    let mut share_bytes = Zeroizing::new(new_scalar.to_bytes());
    let refreshed = FrostKeyShare::from_bytes(
        existing_share.node_id,
        existing_share.threshold,
        existing_share.max_signers,
        &share_bytes,
        &existing_share.group_public_key_bytes(),
    )?;
    new_scalar.zeroize();
    zeroize_with_fence(&mut *share_bytes);

    let delta_verifying_shares =
        compute_dkg_verifying_shares(existing_share.max_signers, &peer_commitments)?;
    Ok((refreshed, delta_verifying_shares))
}

/// Strict RFC 8032 Ed25519 verification helper shared by Monarch threshold modules.
pub fn verify_ed25519_strict_bytes(
    pubkey: &[u8; 32],
    message: &[u8],
    sig: &[u8; 64],
) -> Result<(), CoreError> {
    let vk = VerifyingKey::from_bytes(pubkey)
        .map_err(|_| CoreError::FrostError("invalid Ed25519 verifying key"))?;
    vk.verify_strict(message, &Signature::from_bytes(sig))
        .map_err(|_| CoreError::FrostError("Ed25519 signature verification failed"))
}

/// Length of an X25519 DKG transport public key.
pub const FROST_DKG_TRANSPORT_PK_LEN: usize = 32;
/// Length of an XChaCha20-Poly1305 nonce used for DKG share encryption.
pub const FROST_DKG_SHARE_NONCE_LEN: usize = 24;
/// Length of an encrypted 32-byte DKG share (32B ciphertext + 16B Poly1305 tag).
pub const FROST_DKG_ENCRYPTED_SHARE_LEN: usize = FROST_SCALAR_LEN + 16;

/// Ephemeral per-DKG-session X25519 keypair so Monarch enclaves encrypt Round-2
/// polynomial shares end-to-end and the coordinator never sees plaintext shares.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct FrostDkgTransportKeypair {
    secret: [u8; 32],
    #[zeroize(skip)]
    public: [u8; FROST_DKG_TRANSPORT_PK_LEN],
}

impl FrostDkgTransportKeypair {
    pub fn generate() -> Result<Self, CoreError> {
        let mut raw = Zeroizing::new([0u8; 32]);
        crate::fill_random(&mut *raw)?;
        let sk = X25519Secret::from(*raw);
        let pk = X25519PublicKey::from(&sk).to_bytes();
        zeroize_with_fence(&mut *raw);
        Ok(Self {
            secret: sk.to_bytes(),
            public: pk,
        })
    }

    pub fn public_key_bytes(&self) -> [u8; FROST_DKG_TRANSPORT_PK_LEN] {
        self.public
    }
}

fn derive_dkg_share_aead_key(
    shared_secret: &[u8; 32],
    key_id: &str,
    sender_id: u16,
    recipient_id: u16,
    sender_pk: &[u8; 32],
    recipient_pk: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    let mut info = Vec::with_capacity(96 + key_id.len());
    info.extend_from_slice(b"elektrine-frost-dkg-share-v1\0");
    info.extend_from_slice(key_id.as_bytes());
    info.push(0);
    info.extend_from_slice(&sender_id.to_be_bytes());
    info.extend_from_slice(&recipient_id.to_be_bytes());
    info.extend_from_slice(sender_pk);
    info.extend_from_slice(recipient_pk);

    let hk = Hkdf::<Sha256>::new(Some(b"elektrine-frost-dkg-v1"), shared_secret);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(&info, &mut *okm)
        .map_err(|_| CoreError::FrostError("DKG share HKDF expand failed"))?;
    Ok(okm)
}

fn build_dkg_share_aad(
    key_id: &str,
    sender_id: u16,
    recipient_id: u16,
    sender_pk: &[u8; 32],
    recipient_pk: &[u8; 32],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(96 + key_id.len());
    aad.extend_from_slice(b"elektrine-frost-dkg-share-aad-v1\0");
    aad.extend_from_slice(key_id.as_bytes());
    aad.push(0);
    aad.extend_from_slice(&sender_id.to_be_bytes());
    aad.extend_from_slice(&recipient_id.to_be_bytes());
    aad.extend_from_slice(sender_pk);
    aad.extend_from_slice(recipient_pk);
    aad
}

/// Encrypts a Round-2 DKG scalar share `f_i(j)` end-to-end from sender `i` to
/// recipient `j` using X25519 + HKDF-SHA256 + XChaCha20-Poly1305.
pub fn frost_dkg_seal_share(
    sender_kp: &FrostDkgTransportKeypair,
    recipient_pk: &[u8; FROST_DKG_TRANSPORT_PK_LEN],
    key_id: &str,
    sender_id: u16,
    recipient_id: u16,
    share_bytes: &[u8; FROST_SCALAR_LEN],
) -> Result<
    (
        [u8; FROST_DKG_SHARE_NONCE_LEN],
        [u8; FROST_DKG_ENCRYPTED_SHARE_LEN],
    ),
    CoreError,
> {
    let sk = X25519Secret::from(sender_kp.secret);
    let shared = Zeroizing::new(
        sk.diffie_hellman(&X25519PublicKey::from(*recipient_pk))
            .to_bytes(),
    );
    if bool::from(shared.ct_eq(&[0u8; 32])) {
        return Err(CoreError::FrostError(
            "low-order X25519 peer public key in DKG",
        ));
    }
    let aead_key = derive_dkg_share_aead_key(
        &shared,
        key_id,
        sender_id,
        recipient_id,
        &sender_kp.public,
        recipient_pk,
    )?;
    let aad = build_dkg_share_aad(
        key_id,
        sender_id,
        recipient_id,
        &sender_kp.public,
        recipient_pk,
    );

    let mut nonce = [0u8; FROST_DKG_SHARE_NONCE_LEN];
    crate::fill_random(&mut nonce)?;
    let cipher = XChaCha20Poly1305::new((&*aead_key).into());
    let ct_vec = cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: share_bytes,
                aad: &aad,
            },
        )
        .map_err(|_| CoreError::FrostError("DKG share AEAD encryption failed"))?;
    if ct_vec.len() != FROST_DKG_ENCRYPTED_SHARE_LEN {
        return Err(CoreError::FrostError("unexpected DKG ciphertext length"));
    }
    let mut ct = [0u8; FROST_DKG_ENCRYPTED_SHARE_LEN];
    ct.copy_from_slice(&ct_vec);
    Ok((nonce, ct))
}

/// Decrypts a Round-2 DKG scalar share `f_i(j)` encrypted with `frost_dkg_seal_share`.
pub fn frost_dkg_open_share(
    recipient_kp: &FrostDkgTransportKeypair,
    sender_pk: &[u8; FROST_DKG_TRANSPORT_PK_LEN],
    key_id: &str,
    sender_id: u16,
    recipient_id: u16,
    nonce: &[u8; FROST_DKG_SHARE_NONCE_LEN],
    ciphertext: &[u8; FROST_DKG_ENCRYPTED_SHARE_LEN],
) -> Result<Zeroizing<[u8; FROST_SCALAR_LEN]>, CoreError> {
    let sk = X25519Secret::from(recipient_kp.secret);
    let shared = Zeroizing::new(
        sk.diffie_hellman(&X25519PublicKey::from(*sender_pk))
            .to_bytes(),
    );
    if bool::from(shared.ct_eq(&[0u8; 32])) {
        return Err(CoreError::FrostError(
            "low-order X25519 sender public key in DKG",
        ));
    }
    let aead_key = derive_dkg_share_aead_key(
        &shared,
        key_id,
        sender_id,
        recipient_id,
        sender_pk,
        &recipient_kp.public,
    )?;
    let aad = build_dkg_share_aad(
        key_id,
        sender_id,
        recipient_id,
        sender_pk,
        &recipient_kp.public,
    );

    let cipher = XChaCha20Poly1305::new((&*aead_key).into());
    let mut pt_vec = cipher
        .decrypt(
            nonce.into(),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| CoreError::FrostError("DKG share AEAD decryption failed"))?;
    if pt_vec.len() != FROST_SCALAR_LEN {
        zeroize_with_fence(&mut pt_vec);
        return Err(CoreError::FrostError(
            "unexpected DKG plaintext share length",
        ));
    }
    let mut out = Zeroizing::new([0u8; FROST_SCALAR_LEN]);
    out.copy_from_slice(&pt_vec);
    zeroize_with_fence(&mut pt_vec);
    Ok(out)
}

fn verify_dkg_packages_and_sum(
    secret: &FrostDkgRound1Secret,
    round1_packages: &[FrostDkgRound1Package],
    received_shares: &[FrostDkgRound2Share],
) -> Result<VerifiedDkgSum, CoreError> {
    let expected_n = secret.max_signers as usize;
    let expected_t = secret.threshold as usize;
    if round1_packages.len() != expected_n || received_shares.len() != expected_n {
        return Err(CoreError::FrostError(
            "DKG requires packages and shares from all max_signers participants",
        ));
    }
    if secret.coefficients.len() != expected_t {
        return Err(CoreError::FrostError(
            "local DKG round1 secret polynomial degree mismatch",
        ));
    }

    // Recompute this node's own Feldman commitments from `secret.coefficients` so a
    // compromised coordinator can NEVER discard or replace this enclave's polynomial.
    let expected_local_commitments: Vec<[u8; FROST_ELEMENT_LEN]> = secret
        .coefficients
        .iter()
        .map(|c| (c * ED25519_BASEPOINT_POINT).compress().to_bytes())
        .collect();
    let mut saw_local_package = false;

    let mut peer_commitments: BTreeMap<u16, Vec<EdwardsPoint>> = BTreeMap::new();
    let mut group_pt = EdwardsPoint::default();

    for pkg in round1_packages {
        if pkg.node_id == 0 || pkg.node_id > secret.max_signers {
            return Err(CoreError::FrostError("out-of-range DKG sender id"));
        }
        if pkg.commitments.len() != expected_t {
            return Err(CoreError::FrostError(
                "wrong DKG commitment polynomial degree",
            ));
        }
        if peer_commitments.contains_key(&pkg.node_id) {
            return Err(CoreError::FrostError("duplicate DKG round1 package"));
        }

        if pkg.node_id == secret.node_id {
            for (expected_c, wire_c) in expected_local_commitments
                .iter()
                .zip(pkg.commitments.iter())
            {
                if expected_c.ct_eq(wire_c).unwrap_u8() != 1 {
                    return Err(CoreError::FrostError(
                        "DKG round1 package for local node does not match local polynomial",
                    ));
                }
            }
            saw_local_package = true;
        }

        let mut pts = Vec::with_capacity(expected_t);
        for (idx, c_bytes) in pkg.commitments.iter().enumerate() {
            let pt = if idx == 0 && secret.is_refresh {
                let p = parse_ed25519_point_allowing_identity(c_bytes)?;
                if !p.is_identity() {
                    return Err(CoreError::FrostError(
                        "refresh commitment[0] must be identity",
                    ));
                }
                p
            } else {
                parse_ed25519_point(c_bytes)?
            };
            pts.push(pt);
        }

        if !secret.is_refresh {
            let r_pt = parse_ed25519_point(&pkg.pok_r)?;
            let mu = parse_scalar_le(&pkg.pok_mu)?;
            let challenge = h_dkg(pkg.node_id, &pkg.commitments[0], &pkg.pok_r);
            let lhs = mu * ED25519_BASEPOINT_POINT;
            let rhs = r_pt + challenge * pts[0];
            if lhs
                .compress()
                .to_bytes()
                .ct_eq(&rhs.compress().to_bytes())
                .unwrap_u8()
                != 1
            {
                return Err(CoreError::FrostError("DKG Schnorr PoK verification failed"));
            }
        }

        group_pt += pts[0];
        peer_commitments.insert(pkg.node_id, pts);
    }

    if !saw_local_package {
        return Err(CoreError::FrostError(
            "missing local node package in DKG round1_packages",
        ));
    }

    let recipient_x = Scalar::from(secret.node_id as u64);
    let mut local_self_eval = eval_polynomial(&secret.coefficients, recipient_x);
    let local_self_bytes = Zeroizing::new(local_self_eval.to_bytes());
    local_self_eval.zeroize();

    let mut seen_senders = BTreeMap::new();
    let mut summed = Scalar::ZERO;

    for share_pkg in received_shares {
        if share_pkg.recipient_id != secret.node_id {
            return Err(CoreError::FrostError("DKG share recipient mismatch"));
        }
        if seen_senders.insert(share_pkg.sender_id, ()).is_some() {
            return Err(CoreError::FrostError("duplicate DKG share from sender"));
        }
        let commitments = peer_commitments
            .get(&share_pkg.sender_id)
            .ok_or(CoreError::FrostError("unknown DKG share sender"))?;
        let s_ij = parse_scalar_le(&share_pkg.share)?;

        if share_pkg.sender_id == secret.node_id
            && share_pkg.share.ct_eq(&*local_self_bytes).unwrap_u8() != 1
        {
            return Err(CoreError::FrostError(
                "DKG self-share does not match local polynomial evaluation",
            ));
        }

        // Feldman VSS check: s_ij * B == sum_{k=0}^{t-1} C_{i,k} * (recipient_id^k)
        let mut expected_pt = EdwardsPoint::default();
        let mut x_pow = Scalar::ONE;
        for c_k in commitments {
            expected_pt += *c_k * x_pow;
            x_pow *= recipient_x;
        }
        let actual_pt = s_ij * ED25519_BASEPOINT_POINT;
        if actual_pt
            .compress()
            .to_bytes()
            .ct_eq(&expected_pt.compress().to_bytes())
            .unwrap_u8()
            != 1
        {
            return Err(CoreError::FrostError(
                "Feldman VSS share verification failed",
            ));
        }

        summed += s_ij;
    }

    Ok((summed, group_pt, peer_commitments))
}

fn compute_dkg_verifying_shares(
    max_signers: u16,
    peer_commitments: &BTreeMap<u16, Vec<EdwardsPoint>>,
) -> Result<BTreeMap<u16, [u8; FROST_ELEMENT_LEN]>, CoreError> {
    let mut out = BTreeMap::new();
    for id in 1..=max_signers {
        let x = Scalar::from(id as u64);
        let mut y_i = EdwardsPoint::default();
        for commitments in peer_commitments.values() {
            let mut x_pow = Scalar::ONE;
            for c_k in commitments {
                y_i += *c_k * x_pow;
                x_pow *= x;
            }
        }
        out.insert(id, y_i.compress().to_bytes());
    }
    Ok(out)
}

/// Round 1: generates fresh RAM-only single-use signing nonces `(d_i, e_i)` and
/// public commitments `(D_i, E_i)` using CSPRNG randomness bound to the secret share.
pub fn frost_commit(
    key_share: &FrostKeyShare,
) -> Result<(FrostSigningNonces, FrostSigningCommitment), CoreError> {
    let mut secret_bytes = key_share.signing_share_bytes();
    let mut rand_h = Zeroizing::new([0u8; 32]);
    let mut rand_b = Zeroizing::new([0u8; 32]);

    let res = (|| {
        for _ in 0..8 {
            getrandom::fill(&mut *rand_h).map_err(|_| CoreError::EntropyUnavailable)?;
            getrandom::fill(&mut *rand_b).map_err(|_| CoreError::EntropyUnavailable)?;
            let d = h3(&rand_h, &secret_bytes);
            let e = h3(&rand_b, &secret_bytes);
            if d != Scalar::ZERO && e != Scalar::ZERO {
                let d_pt = (d * ED25519_BASEPOINT_POINT).compress().to_bytes();
                let e_pt = (e * ED25519_BASEPOINT_POINT).compress().to_bytes();
                let nonces = FrostSigningNonces {
                    node_id: key_share.node_id,
                    hiding: d,
                    binding: e,
                    hiding_commitment: d_pt,
                    binding_commitment: e_pt,
                };
                let commitment = nonces.commitment();
                return Ok((nonces, commitment));
            }
        }
        Err(CoreError::EntropyUnavailable)
    })();

    zeroize_with_fence(&mut *rand_h);
    zeroize_with_fence(&mut *rand_b);
    zeroize_with_fence(&mut *secret_bytes);
    res
}

/// Round 2: consumes `nonces` by value (preventing reuse) and produces this node's
/// partial FROST signature `z_i = d_i + e_i * rho_i + lambda_i * s_i * c`.
pub fn frost_sign_share(
    key_share: &FrostKeyShare,
    mut nonces: FrostSigningNonces,
    commitments: &[FrostSigningCommitment],
    message: &[u8],
) -> Result<FrostSignatureShare, CoreError> {
    if nonces.node_id != key_share.node_id {
        return Err(CoreError::FrostError("nonce node_id mismatch"));
    }

    let sorted = normalize_commitments(commitments, key_share.threshold as usize)?;
    let my_entry = sorted
        .iter()
        .find(|(id, _, _, _, _)| *id == key_share.node_id)
        .ok_or(CoreError::FrostError("local node missing from commitments"))?;
    if my_entry.3 != nonces.hiding_commitment || my_entry.4 != nonces.binding_commitment {
        return Err(CoreError::FrostError(
            "commitment list does not match local ephemeral nonces",
        ));
    }

    let group_pubkey = key_share.group_public_key_bytes();
    let (binding_factors, _group_r, group_r_bytes) =
        compute_binding_factors_and_group_commitment(&group_pubkey, &sorted, message)?;

    let signer_ids: Vec<u16> = sorted.iter().map(|(id, _, _, _, _)| *id).collect();
    let lambda_i = lagrange_coefficient(key_share.node_id, &signer_ids)?;
    let rho_i = *binding_factors
        .get(&key_share.node_id)
        .ok_or(CoreError::FrostError("missing binding factor"))?;
    let challenge = h2(&group_r_bytes, &group_pubkey, message);

    let z_i =
        nonces.hiding + nonces.binding * rho_i + lambda_i * key_share.signing_scalar() * challenge;
    nonces.hiding.zeroize();
    nonces.binding.zeroize();

    Ok(FrostSignatureShare {
        node_id: key_share.node_id,
        share: z_i.to_bytes(),
    })
}

/// Verifies a single participant's Round-2 signature share `z_i` against its pinned
/// public verifying share `Y_i`:
/// `z_i * B == (D_i + rho_i * E_i) + (lambda_i * c) * Y_i`.
pub fn frost_verify_share(
    group_public_key: &[u8; FROST_ELEMENT_LEN],
    verifying_share: &[u8; FROST_ELEMENT_LEN],
    commitments: &[FrostSigningCommitment],
    message: &[u8],
    sig_share: &FrostSignatureShare,
) -> Result<(), CoreError> {
    let _group_pt = parse_ed25519_point(group_public_key)?;
    let y_i = parse_ed25519_point(verifying_share)?;
    let z_i = parse_scalar_le(&sig_share.share)?;
    let sorted = normalize_commitments(commitments, 1)?;

    let (_, hiding_pt, binding_pt, _, _) = sorted
        .iter()
        .find(|(id, _, _, _, _)| *id == sig_share.node_id)
        .ok_or(CoreError::FrostError(
            "signature share signer not in commitments",
        ))?;

    let (binding_factors, _group_r, group_r_bytes) =
        compute_binding_factors_and_group_commitment(group_public_key, &sorted, message)?;
    let signer_ids: Vec<u16> = sorted.iter().map(|(id, _, _, _, _)| *id).collect();
    let lambda_i = lagrange_coefficient(sig_share.node_id, &signer_ids)?;
    let rho_i = *binding_factors
        .get(&sig_share.node_id)
        .ok_or(CoreError::FrostError("missing binding factor"))?;
    let challenge = h2(&group_r_bytes, group_public_key, message);

    let r_i = *hiding_pt + rho_i * *binding_pt;
    let lhs = z_i * ED25519_BASEPOINT_POINT;
    let rhs = r_i + (lambda_i * challenge) * y_i;

    if lhs
        .compress()
        .to_bytes()
        .ct_eq(&rhs.compress().to_bytes())
        .unwrap_u8()
        != 1
    {
        return Err(CoreError::FrostError("invalid FROST signature share"));
    }
    Ok(())
}

/// Verifies every participant's signature share against `verifying_shares`,
/// aggregates `z = sum(z_i) mod L`, and strictly verifies the final 64-byte
/// RFC 8032 Ed25519 signature `(R || z)`.
pub fn frost_aggregate(
    group_public_key: &[u8; FROST_ELEMENT_LEN],
    verifying_shares: &BTreeMap<u16, [u8; FROST_ELEMENT_LEN]>,
    commitments: &[FrostSigningCommitment],
    message: &[u8],
    sig_shares: &[FrostSignatureShare],
) -> Result<[u8; FROST_SIGNATURE_LEN], CoreError> {
    let verifying_key = VerifyingKey::from_bytes(group_public_key)
        .map_err(|_| CoreError::FrostError("invalid Ed25519 group public key"))?;
    let sorted = normalize_commitments(commitments, 1)?;
    if sig_shares.len() != sorted.len() {
        return Err(CoreError::FrostError(
            "signature share count must match commitment count",
        ));
    }

    let (binding_factors, _group_r, group_r_bytes) =
        compute_binding_factors_and_group_commitment(group_public_key, &sorted, message)?;
    let signer_ids: Vec<u16> = sorted.iter().map(|(id, _, _, _, _)| *id).collect();
    let challenge = h2(&group_r_bytes, group_public_key, message);

    let mut shares_by_id: BTreeMap<u16, &FrostSignatureShare> = BTreeMap::new();
    for s in sig_shares {
        if shares_by_id.insert(s.node_id, s).is_some() {
            return Err(CoreError::FrostError("duplicate signature share node_id"));
        }
    }

    let mut z_sum = Scalar::ZERO;
    for (node_id, hiding_pt, binding_pt, _, _) in &sorted {
        let sig_share = shares_by_id.get(node_id).ok_or(CoreError::FrostError(
            "missing signature share for committed node",
        ))?;
        let y_i_bytes = verifying_shares
            .get(node_id)
            .ok_or(CoreError::FrostError("missing pinned verifying share"))?;
        let y_i = parse_ed25519_point(y_i_bytes)?;
        let z_i = parse_scalar_le(&sig_share.share)?;
        let lambda_i = lagrange_coefficient(*node_id, &signer_ids)?;
        let rho_i = *binding_factors
            .get(node_id)
            .ok_or(CoreError::FrostError("missing binding factor"))?;

        let r_i = *hiding_pt + rho_i * *binding_pt;
        let lhs = z_i * ED25519_BASEPOINT_POINT;
        let rhs = r_i + (lambda_i * challenge) * y_i;
        if lhs
            .compress()
            .to_bytes()
            .ct_eq(&rhs.compress().to_bytes())
            .unwrap_u8()
            != 1
        {
            return Err(CoreError::FrostError(
                "Byzantine or corrupted FROST signature share detected",
            ));
        }

        z_sum += z_i;
    }

    let mut sig_bytes = [0u8; FROST_SIGNATURE_LEN];
    sig_bytes[..32].copy_from_slice(&group_r_bytes);
    sig_bytes[32..].copy_from_slice(&z_sum.to_bytes());

    let signature = Signature::from_bytes(&sig_bytes);
    verifying_key
        .verify_strict(message, &signature)
        .map_err(|_| CoreError::FrostError("aggregated Ed25519 strict verification failed"))?;

    Ok(sig_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dealer_2_of_3_produces_valid_standard_ed25519_signatures_for_every_pair() {
        let ceremony = frost_keygen_dealer(2, 3).expect("dealer 2-of-3 keygen");
        let msg = b"elektrine-kt-checkpoint-v1:tree_size=424242";
        let vk = VerifyingKey::from_bytes(&ceremony.group_public_key).expect("valid Ed25519 pk");

        for pair in [[0usize, 1], [0, 2], [1, 2]] {
            let (n0, c0) = frost_commit(&ceremony.key_shares[pair[0]]).expect("r1 a");
            let (n1, c1) = frost_commit(&ceremony.key_shares[pair[1]]).expect("r1 b");
            let commitments = alloc::vec![c1, c0]; // deliberately unsorted

            let s0 = frost_sign_share(&ceremony.key_shares[pair[0]], n0, &commitments, msg)
                .expect("r2 a");
            let s1 = frost_sign_share(&ceremony.key_shares[pair[1]], n1, &commitments, msg)
                .expect("r2 b");

            let sig = frost_aggregate(
                &ceremony.group_public_key,
                &ceremony.verifying_shares,
                &commitments,
                msg,
                &[s0, s1],
            )
            .expect("aggregate");

            vk.verify_strict(msg, &Signature::from_bytes(&sig))
                .expect("standard RFC 8032 Ed25519 strict verify");
        }
    }

    #[test]
    fn zero_dealer_pedersen_dkg_and_proactive_share_refresh_preserve_group_pubkey() {
        // 3 independent boxes (Servury, VPSBG, Onidel) run zero-dealer 2-of-3 DKG.
        let (sec1, pkg1) = frost_dkg_round1(1, 2, 3).unwrap();
        let (sec2, pkg2) = frost_dkg_round1(2, 2, 3).unwrap();
        let (sec3, pkg3) = frost_dkg_round1(3, 2, 3).unwrap();

        let all_r1 = alloc::vec![pkg1, pkg2, pkg3];
        let mut all_r2 = Vec::new();
        all_r2.extend(frost_dkg_round2_shares(&sec1).unwrap());
        all_r2.extend(frost_dkg_round2_shares(&sec2).unwrap());
        all_r2.extend(frost_dkg_round2_shares(&sec3).unwrap());

        let for_node = |id: u16| -> Vec<FrostDkgRound2Share> {
            all_r2
                .iter()
                .filter(|s| s.recipient_id == id)
                .map(|s| FrostDkgRound2Share {
                    sender_id: s.sender_id,
                    recipient_id: s.recipient_id,
                    share: s.share,
                })
                .collect()
        };

        let (ks1, vs1) = frost_dkg_finalize(sec1, &all_r1, &for_node(1)).unwrap();
        let (ks2, vs2) = frost_dkg_finalize(sec2, &all_r1, &for_node(2)).unwrap();
        let (ks3, vs3) = frost_dkg_finalize(sec3, &all_r1, &for_node(3)).unwrap();

        assert_eq!(ks1.group_public_key_bytes(), ks2.group_public_key_bytes());
        assert_eq!(ks2.group_public_key_bytes(), ks3.group_public_key_bytes());
        assert_eq!(vs1, vs2);
        assert_eq!(vs2, vs3);

        // Sign with (1, 3) before refresh.
        let msg = b"elektrine-dnssec-rrsig:elektrine.com";
        let (n1, c1) = frost_commit(&ks1).unwrap();
        let (n3, c3) = frost_commit(&ks3).unwrap();
        let coms = alloc::vec![c1, c3];
        let sh1 = frost_sign_share(&ks1, n1, &coms, msg).unwrap();
        let sh3 = frost_sign_share(&ks3, n3, &coms, msg).unwrap();
        let sig_before =
            frost_aggregate(&ks1.group_public_key_bytes(), &vs1, &coms, msg, &[sh1, sh3])
                .expect("sign before refresh");

        // Now run Proactive Share Refresh: shares change, group_public_key stays IDENTICAL.
        let (rsec1, rpkg1) = frost_refresh_round1(1, 2, 3).unwrap();
        let (rsec2, rpkg2) = frost_refresh_round1(2, 2, 3).unwrap();
        let (rsec3, rpkg3) = frost_refresh_round1(3, 2, 3).unwrap();
        let all_rr1 = alloc::vec![rpkg1, rpkg2, rpkg3];
        let mut all_rr2 = Vec::new();
        all_rr2.extend(frost_dkg_round2_shares(&rsec1).unwrap());
        all_rr2.extend(frost_dkg_round2_shares(&rsec2).unwrap());
        all_rr2.extend(frost_dkg_round2_shares(&rsec3).unwrap());
        let r_for_node = |id: u16| -> Vec<FrostDkgRound2Share> {
            all_rr2
                .iter()
                .filter(|s| s.recipient_id == id)
                .map(|s| FrostDkgRound2Share {
                    sender_id: s.sender_id,
                    recipient_id: s.recipient_id,
                    share: s.share,
                })
                .collect()
        };

        let (rks1, _) = frost_refresh_finalize(&ks1, rsec1, &all_rr1, &r_for_node(1)).unwrap();
        let (rks2, _) = frost_refresh_finalize(&ks2, rsec2, &all_rr1, &r_for_node(2)).unwrap();
        let (rks3, _) = frost_refresh_finalize(&ks3, rsec3, &all_rr1, &r_for_node(3)).unwrap();

        assert_eq!(rks1.group_public_key_bytes(), ks1.group_public_key_bytes());
        assert_ne!(*rks1.signing_share_bytes(), *ks1.signing_share_bytes());

        let mut refreshed_vs = BTreeMap::new();
        refreshed_vs.insert(1, rks1.verifying_share_bytes());
        refreshed_vs.insert(2, rks2.verifying_share_bytes());
        refreshed_vs.insert(3, rks3.verifying_share_bytes());

        // Sign with refreshed (2, 3) and verify against the SAME group public key.
        let (rn2, rc2) = frost_commit(&rks2).unwrap();
        let (rn3, rc3) = frost_commit(&rks3).unwrap();
        let rcoms = alloc::vec![rc2, rc3];
        let rsh2 = frost_sign_share(&rks2, rn2, &rcoms, msg).unwrap();
        let rsh3 = frost_sign_share(&rks3, rn3, &rcoms, msg).unwrap();
        let sig_after = frost_aggregate(
            &ks1.group_public_key_bytes(),
            &refreshed_vs,
            &rcoms,
            msg,
            &[rsh2, rsh3],
        )
        .expect("sign after refresh");

        let vk = VerifyingKey::from_bytes(&ks1.group_public_key_bytes()).unwrap();
        vk.verify_strict(msg, &Signature::from_bytes(&sig_before))
            .unwrap();
        vk.verify_strict(msg, &Signature::from_bytes(&sig_after))
            .unwrap();

        // Mixing pre-refresh ks1 with post-refresh rks2 MUST fail verification!
        let (mn1, mc1) = frost_commit(&ks1).unwrap();
        let (mn2, mc2) = frost_commit(&rks2).unwrap();
        let mcoms = alloc::vec![mc1, mc2];
        let msh1 = frost_sign_share(&ks1, mn1, &mcoms, msg).unwrap();
        let msh2 = frost_sign_share(&rks2, mn2, &mcoms, msg).unwrap();
        assert!(
            frost_aggregate(
                &ks1.group_public_key_bytes(),
                &refreshed_vs,
                &mcoms,
                msg,
                &[msh1, msh2]
            )
            .is_err()
        );
    }

    #[test]
    fn corrupted_byzantine_share_is_rejected_by_verify_and_aggregate() {
        let ceremony = frost_keygen_dealer(2, 3).unwrap();
        let msg = b"elektrine-edge-config-bundle-v1";
        let (n1, c1) = frost_commit(&ceremony.key_shares[0]).unwrap();
        let (n2, c2) = frost_commit(&ceremony.key_shares[1]).unwrap();
        let coms = alloc::vec![c1, c2];
        let s1 = frost_sign_share(&ceremony.key_shares[0], n1, &coms, msg).unwrap();
        let mut bad_s2 = frost_sign_share(&ceremony.key_shares[1], n2, &coms, msg).unwrap();
        bad_s2.share[0] ^= 0x01;

        assert!(
            frost_verify_share(
                &ceremony.group_public_key,
                &ceremony.verifying_shares[&2],
                &coms,
                msg,
                &bad_s2,
            )
            .is_err()
        );
        assert!(
            frost_aggregate(
                &ceremony.group_public_key,
                &ceremony.verifying_shares,
                &coms,
                msg,
                &[s1, bad_s2],
            )
            .is_err()
        );
    }

    #[test]
    fn dkg_finalize_rejects_coordinator_replacing_local_polynomial() {
        let (honest_sec1, _honest_pkg1) = frost_dkg_round1(1, 2, 3).unwrap();
        let (evil_sec1, evil_pkg1) = frost_dkg_round1(1, 2, 3).unwrap();
        let (sec2, pkg2) = frost_dkg_round1(2, 2, 3).unwrap();
        let (sec3, pkg3) = frost_dkg_round1(3, 2, 3).unwrap();

        let all_r1 = alloc::vec![evil_pkg1, pkg2, pkg3];
        let mut all_r2 = Vec::new();
        all_r2.extend(frost_dkg_round2_shares(&evil_sec1).unwrap());
        all_r2.extend(frost_dkg_round2_shares(&sec2).unwrap());
        all_r2.extend(frost_dkg_round2_shares(&sec3).unwrap());
        let for_node1: Vec<_> = all_r2.into_iter().filter(|s| s.recipient_id == 1).collect();

        // Node 1 holds `honest_sec1` while coordinator substituted `evil_pkg1` + `evil_sec1`'s shares:
        // MUST be rejected!
        assert!(frost_dkg_finalize(honest_sec1, &all_r1, &for_node1).is_err());
    }

    #[test]
    fn dkg_x25519_share_sealing_roundtrip_and_tamper_rejection() {
        let kp1 = FrostDkgTransportKeypair::generate().unwrap();
        let kp2 = FrostDkgTransportKeypair::generate().unwrap();
        let share = [0x5Au8; FROST_SCALAR_LEN];

        let (nonce, mut ct) =
            frost_dkg_seal_share(&kp1, &kp2.public_key_bytes(), "kt_log", 1, 2, &share).unwrap();
        let opened =
            frost_dkg_open_share(&kp2, &kp1.public_key_bytes(), "kt_log", 1, 2, &nonce, &ct)
                .unwrap();
        assert_eq!(*opened, share);

        // Wrong key_id / sender_id / recipient_id / tampered ciphertext MUST fail AEAD!
        assert!(
            frost_dkg_open_share(&kp2, &kp1.public_key_bytes(), "dnssec", 1, 2, &nonce, &ct)
                .is_err()
        );
        ct[0] ^= 0x80;
        assert!(
            frost_dkg_open_share(&kp2, &kp1.public_key_bytes(), "kt_log", 1, 2, &nonce, &ct)
                .is_err()
        );
    }
}
