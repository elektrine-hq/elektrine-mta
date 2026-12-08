//! Ristretto255 Verifiable Random Function (`elektrine-kt-vrf-r255-v1`) for
//! privacy-preserving Key Transparency (Monarch accounts).
//!
//! Matches `Elektrine.KeyTransparency.VRF` (Elixir) and `assets/js/hooks/kt_vrf.js`
//! (Browser JS) bit-for-bit.

use curve25519_dalek::{
    constants::RISTRETTO_BASEPOINT_POINT,
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
};
use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdVerifyingKey};
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::CoreError;

pub const KT_VRF_PROOF_LEN: usize = 96;
pub type KtVrfProofBundle = ([u8; KT_VRF_PROOF_LEN], [u8; 32], [u8; 32]);

const H1_PREFIX: &[u8] = b"elektrine-kt-vrf-r255-h1-v1:";
const NONCE_PREFIX: &[u8] = b"elektrine-kt-vrf-r255-nonce-v1:";
const CHALLENGE_PREFIX: &[u8] = b"elektrine-kt-vrf-r255-challenge-v1:";
const OUT_PREFIX: &[u8] = b"elektrine-kt-vrf-r255-out-v1:";
const COMMIT_PREFIX: &[u8] = b"elektrine-kt-vrf-commit-v1:";
pub const KT_VRF_KEY_ENDORSE_PREFIX: &[u8] = b"elektrine-kt-vrf-key-v1";

fn scalar_from_wide_nonzero(digest: &[u8; 64]) -> Scalar {
    let s = Scalar::from_bytes_mod_order_wide(digest);
    if s == Scalar::ZERO { Scalar::ONE } else { s }
}

fn parse_nonzero_r255_point(bytes: &[u8; 32]) -> Result<RistrettoPoint, CoreError> {
    if bytes.ct_eq(&[0u8; 32]).into() {
        return Err(CoreError::PubkeyMerkleSignatureInvalid);
    }
    let pt = CompressedRistretto(*bytes)
        .decompress()
        .ok_or(CoreError::PubkeyMerkleSignatureInvalid)?;
    if pt == RistrettoPoint::default() {
        return Err(CoreError::PubkeyMerkleSignatureInvalid);
    }
    Ok(pt)
}

fn parse_nonzero_r255_scalar_le(bytes: &[u8; 32]) -> Result<Scalar, CoreError> {
    let s: Option<Scalar> = Scalar::from_canonical_bytes(*bytes).into();
    let s = s.ok_or(CoreError::PubkeyMerkleSignatureInvalid)?;
    if s == Scalar::ZERO {
        return Err(CoreError::PubkeyMerkleSignatureInvalid);
    }
    Ok(s)
}

pub fn r255_vrf_hash_to_point(address: &str) -> Result<RistrettoPoint, CoreError> {
    let canonical = address.trim().to_ascii_lowercase();
    if canonical.is_empty() {
        return Err(CoreError::PubkeyMerkleSignatureInvalid);
    }
    let mut h = Sha512::new();
    h.update(H1_PREFIX);
    h.update(canonical.as_bytes());
    let digest: [u8; 64] = h.finalize().into();
    let pt = RistrettoPoint::from_uniform_bytes(&digest);
    if pt == RistrettoPoint::default() {
        return Err(CoreError::PubkeyMerkleSignatureInvalid);
    }
    Ok(pt)
}

fn challenge_scalar(
    y_bytes: &[u8; 32],
    h_bytes: &[u8; 32],
    gamma_bytes: &[u8; 32],
    u_bytes: &[u8; 32],
    v_bytes: &[u8; 32],
) -> Scalar {
    let mut hasher = Sha512::new();
    hasher.update(CHALLENGE_PREFIX);
    hasher.update(y_bytes);
    hasher.update(h_bytes);
    hasher.update(gamma_bytes);
    hasher.update(u_bytes);
    hasher.update(v_bytes);
    let digest: [u8; 64] = hasher.finalize().into();
    scalar_from_wide_nonzero(&digest)
}

pub fn r255_vrf_index(gamma_bytes: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(OUT_PREFIX);
    hasher.update(gamma_bytes);
    hasher.finalize().into()
}

pub fn kt_vrf_key_commitment(vrf_index: &[u8; 32], kind: u8, fp_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(COMMIT_PREFIX);
    hasher.update(vrf_index);
    hasher.update([kind]);
    hasher.update(fp_bytes);
    hasher.finalize().into()
}

pub fn r255_vrf_prove(
    secret_scalar_le: &[u8; 32],
    address: &str,
) -> Result<KtVrfProofBundle, CoreError> {
    let sk = parse_nonzero_r255_scalar_le(secret_scalar_le)?;
    let sk_le = Zeroizing::new(sk.to_bytes());
    let h_pt = r255_vrf_hash_to_point(address)?;
    let h_bytes = h_pt.compress().to_bytes();
    let y_pt = RISTRETTO_BASEPOINT_POINT * sk;
    let y_bytes = y_pt.compress().to_bytes();
    let gamma_pt = h_pt * sk;
    let gamma_bytes = gamma_pt.compress().to_bytes();

    let mut nonce_hasher = Sha512::new();
    nonce_hasher.update(NONCE_PREFIX);
    nonce_hasher.update(*sk_le);
    nonce_hasher.update(h_bytes);
    let nonce_arr: [u8; 64] = nonce_hasher.finalize().into();
    let nonce_digest = Zeroizing::new(nonce_arr);
    let mut k = scalar_from_wide_nonzero(&nonce_digest);

    let mut u_bytes = (RISTRETTO_BASEPOINT_POINT * k).compress().to_bytes();
    let mut v_bytes = (h_pt * k).compress().to_bytes();
    let mut c = challenge_scalar(&y_bytes, &h_bytes, &gamma_bytes, &u_bytes, &v_bytes);
    let mut s = k + c * sk;
    if s == Scalar::ZERO {
        k += Scalar::ONE;
        u_bytes = (RISTRETTO_BASEPOINT_POINT * k).compress().to_bytes();
        v_bytes = (h_pt * k).compress().to_bytes();
        c = challenge_scalar(&y_bytes, &h_bytes, &gamma_bytes, &u_bytes, &v_bytes);
        s = k + c * sk;
    }

    let mut proof = [0u8; KT_VRF_PROOF_LEN];
    proof[..32].copy_from_slice(&gamma_bytes);
    proof[32..64].copy_from_slice(&c.to_bytes());
    proof[64..96].copy_from_slice(&s.to_bytes());
    Ok((proof, r255_vrf_index(&gamma_bytes), y_bytes))
}

pub fn r255_vrf_verify(
    vrf_public_key: &[u8; 32],
    address: &str,
    proof: &[u8; KT_VRF_PROOF_LEN],
) -> Result<[u8; 32], CoreError> {
    let y_pt = parse_nonzero_r255_point(vrf_public_key)?;
    let mut gamma_bytes = [0u8; 32];
    gamma_bytes.copy_from_slice(&proof[..32]);
    let mut c_le = [0u8; 32];
    c_le.copy_from_slice(&proof[32..64]);
    let mut s_le = [0u8; 32];
    s_le.copy_from_slice(&proof[64..96]);

    let gamma_pt = parse_nonzero_r255_point(&gamma_bytes)?;
    let c = parse_nonzero_r255_scalar_le(&c_le)?;
    let s = parse_nonzero_r255_scalar_le(&s_le)?;
    let h_pt = r255_vrf_hash_to_point(address)?;
    let h_bytes = h_pt.compress().to_bytes();

    let u_prime = (RISTRETTO_BASEPOINT_POINT * s) - (y_pt * c);
    let v_prime = (h_pt * s) - (gamma_pt * c);
    let expected_c = challenge_scalar(
        vrf_public_key,
        &h_bytes,
        &gamma_bytes,
        &u_prime.compress().to_bytes(),
        &v_prime.compress().to_bytes(),
    );

    if expected_c.to_bytes().ct_eq(&c_le).into() {
        Ok(r255_vrf_index(&gamma_bytes))
    } else {
        Err(CoreError::PubkeyMerkleSignatureInvalid)
    }
}

pub fn verify_kt_vrf_key_endorsement(
    pinned_kt_key: &EdVerifyingKey,
    vrf_public_key: &[u8; 32],
    vrf_signature: &[u8; 64],
) -> Result<(), CoreError> {
    let mut msg = [0u8; 23 + 32];
    msg[..23].copy_from_slice(KT_VRF_KEY_ENDORSE_PREFIX);
    msg[23..].copy_from_slice(vrf_public_key);
    let sig = EdSignature::from_bytes(vrf_signature);
    pinned_kt_key
        .verify_strict(&msg, &sig)
        .map_err(|_| CoreError::PubkeyMerkleSignatureInvalid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use data_encoding::HEXLOWER;

    #[test]
    fn r255_vrf_prove_verify_and_golden_vector() {
        // Known non-zero test scalar
        let mut sk_le = [0u8; 32];
        sk_le[0] = 0x2a;
        sk_le[31] = 0x01;
        let (proof, index, y_bytes) =
            r255_vrf_prove(&sk_le, "  Alice@Monarch.Example ").expect("prove");
        assert_eq!(
            HEXLOWER.encode(&y_bytes),
            "5c5015702eb25b1d6449aabed22aad4e2ba049fad45c382bbabd9a4003d0fe6a"
        );
        assert_eq!(
            HEXLOWER.encode(&index),
            "8e34753d9fa8e18cda0bbb1b193b7a3b19755adfc72709210b56d12185a23fde"
        );
        assert_eq!(
            HEXLOWER.encode(&proof),
            "a6ac083feeb31da85509c59630a18553d7434e29d8c5dd4e9809812012a76a4d\
             4d64f5ff8cd87e9cafa8a659e1f715459e15075f877d9e9d562ce33781ab0301\
             9b93d6924d5c223b75593a38e492f0ddb0b563422d477bdde1e01f58b086800f"
        );
        let verified_index = r255_vrf_verify(&y_bytes, "alice@monarch.example", &proof)
            .expect("verify canonical match");
        assert_eq!(verified_index, index);

        // Wrong address fails
        assert!(r255_vrf_verify(&y_bytes, "bob@monarch.example", &proof).is_err());

        // Wrong public key fails
        let mut bad_pk = y_bytes;
        bad_pk[0] ^= 0x01;
        assert!(r255_vrf_verify(&bad_pk, "alice@monarch.example", &proof).is_err());

        // Commitment binds index, kind, and fingerprint
        let fp = [0xabu8; 32];
        let c1 = kt_vrf_key_commitment(&index, 3, &fp);
        let c2 = kt_vrf_key_commitment(&index, 2, &fp);
        assert_ne!(c1, c2);

        // Ensure encoding is deterministic across calls
        let (proof2, index2, y2) = r255_vrf_prove(&sk_le, "alice@monarch.example").expect("prove2");
        assert_eq!(proof, proof2);
        assert_eq!(index, index2);
        assert_eq!(y_bytes, y2);
        assert_eq!(HEXLOWER.encode(&y_bytes).len(), 64);
    }
}
