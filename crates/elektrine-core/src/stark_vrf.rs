//! Post-Quantum STARK-VRF (`elektrine-kt-stark-vrf-v1`) for Key Transparency.
//!
//! Eliminates the harvest-now-decrypt-later Shor's algorithm threat against
//! public Key Transparency VRF keys and leaves by replacing Ristretto255 ECVRF
//! with a 100% hash-based Goldilocks Poseidon2-GL12 + `F_{p^2}` DEEP-ALI + FRI
//! STARK Verifiable Random Function (>= 128-bit post-quantum soundness).
//!
//! ## Construction
//! - Secret key: `sk: Fe4` (256-bit Goldilocks field vector)
//! - Public key: `pk = Poseidon2_GL12(sk, 0, DOMAIN_COMMIT)` (32 bytes)
//! - Single-leaf commitment root: `R_pk = MerkleRoot([pk, 0, ..., 0])`
//!   (binds `pk` uniquely to leaf 0 so even a malicious server cannot equivocate
//!   with a second key in the tree without inverting Poseidon2 on zero).
//! - Input domain: `scope_x = derive_scope("elektrine-kt-stark-vrf-v1", canonical_addr, 0)`
//! - Deterministic message point: `msg_m = hash_message("elektrine-kt-stark-vrf-msg-v1:" || canonical_addr)`
//!   (fixed per address so `share_y = sk + a1 * msg_m` never exposes a second point on
//!   the line for any address, acting as a per-address pseudorandom one-time pad).
//! - VRF output: `vrf_out = Poseidon2_GL12(Poseidon2_GL12(sk, scope_x, DOMAIN_SLOPE), 0, DOMAIN_NULLIFIER)`
//! - KT index: `vrf_index = SHA-256("elektrine-kt-stark-vrf-out-v1:" || fe4_to_bytes(vrf_out))`
//!
//! Matches `Elektrine.KeyTransparency.StarkVrf` (Elixir) and `stark_vrf.js` (JS)
//! byte-for-byte.

use alloc::format;
use alloc::string::String;
use sha2::{Digest, Sha256};

use crate::attested_rln::{
    AttestedRlnProof, Fe4, MERKLE_DEPTH, RlnError, RlnWitness, bytes_as_fe4, bytes_to_fe4,
    commit_identity, derive_nullifier, derive_scope, derive_slope, fe4_to_bytes, hash_message,
    merkle_root_and_path, prove_rln, verify_rln,
};

pub const STARK_VRF_DOMAIN: &str = "elektrine-kt-stark-vrf-v1";
pub const STARK_VRF_MSG_PREFIX: &str = "elektrine-kt-stark-vrf-msg-v1:";
pub const STARK_VRF_OUT_PREFIX: &[u8] = b"elektrine-kt-stark-vrf-out-v1:";
pub const STARK_VRF_COMMIT_PREFIX: &[u8] = b"elektrine-kt-stark-vrf-commit-v1:";
pub const KT_LEAF_TAG_STARK_VRF_V4: u8 = 0x04;

pub fn normalize_stark_vrf_address(address: &str) -> String {
    address.trim().to_ascii_lowercase()
}

/// Derives a 256-bit Goldilocks secret key `Fe4` from an arbitrary seed.
pub fn stark_vrf_secret_from_seed(seed: &[u8]) -> Fe4 {
    bytes_to_fe4(b"elektrine-kt-stark-vrf-sk-v1", seed)
}

/// Computes the 32-byte STARK-VRF public key `pk = Poseidon2(sk, 0, DOMAIN_COMMIT)`.
pub fn stark_vrf_public_key(sk: &Fe4) -> [u8; 32] {
    fe4_to_bytes(&commit_identity(sk))
}

/// Computes the deterministic single-leaf depth-11 Merkle root committing uniquely to `pk`.
pub fn stark_vrf_pk_merkle_root(pk_bytes: &[u8; 32]) -> Result<Fe4, RlnError> {
    let pk_fe4 = bytes_as_fe4(pk_bytes)?;
    let (root, _siblings, _bits) = merkle_root_and_path(&[pk_fe4], 0)?;
    Ok(root)
}

/// Computes the deterministic 32-byte `vrf_index` from the `Fe4` STARK-VRF output.
pub fn stark_vrf_index_from_output(vrf_out: &Fe4) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(STARK_VRF_OUT_PREFIX);
    h.update(fe4_to_bytes(vrf_out));
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Computes the deterministic KT v4 leaf key commitment for `(vrf_index, kind, fp_bytes)`.
pub fn stark_vrf_key_commitment(vrf_index: &[u8; 32], kind: u8, fp_bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(STARK_VRF_COMMIT_PREFIX);
    h.update(vrf_index);
    h.update([kind]);
    h.update(fp_bytes);
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Evaluates the deterministic post-quantum STARK-VRF output `(vrf_index, vrf_out)` without proving.
pub fn stark_vrf_eval(sk: &Fe4, address: &str) -> Result<([u8; 32], Fe4), RlnError> {
    let canonical = normalize_stark_vrf_address(address);
    if canonical.is_empty() {
        return Err(RlnError::InvalidInput("empty address"));
    }
    let scope_x = derive_scope(STARK_VRF_DOMAIN, &canonical, 0);
    let slope = derive_slope(sk, &scope_x);
    let vrf_out = derive_nullifier(&slope);
    Ok((stark_vrf_index_from_output(&vrf_out), vrf_out))
}

/// Proves a post-quantum Goldilocks FRI/STARK VRF evaluation for `address` under `sk`.
pub fn stark_vrf_prove(
    sk: &Fe4,
    address: &str,
) -> Result<([u8; 32], AttestedRlnProof), RlnError> {
    let canonical = normalize_stark_vrf_address(address);
    if canonical.is_empty() {
        return Err(RlnError::InvalidInput("empty address"));
    }
    let pk_fe4 = commit_identity(sk);
    let (root, merkle_siblings, merkle_path_bits) = merkle_root_and_path(&[pk_fe4], 0)?;
    let scope_x = derive_scope(STARK_VRF_DOMAIN, &canonical, 0);
    let msg_input = format!("{STARK_VRF_MSG_PREFIX}{canonical}");
    let msg_m = hash_message(msg_input.as_bytes());

    let witness = RlnWitness {
        secret: *sk,
        merkle_siblings,
        merkle_path_bits,
    };
    let proof = prove_rln(&witness, &root, &scope_x, &msg_m)?;
    let vrf_index = stark_vrf_index_from_output(&proof.public_inputs.nullifier);
    Ok((vrf_index, proof))
}

/// Verifies a post-quantum STARK-VRF proof against 32-byte `pk_bytes` and `address`,
/// returning the verified 32-byte `vrf_index`.
pub fn stark_vrf_verify(
    pk_bytes: &[u8; 32],
    address: &str,
    proof: &AttestedRlnProof,
) -> Result<[u8; 32], RlnError> {
    let canonical = normalize_stark_vrf_address(address);
    if canonical.is_empty() {
        return Err(RlnError::InvalidInput("empty address"));
    }
    let expected_root = stark_vrf_pk_merkle_root(pk_bytes)?;
    let expected_scope = derive_scope(STARK_VRF_DOMAIN, &canonical, 0);
    let msg_input = format!("{STARK_VRF_MSG_PREFIX}{canonical}");
    let expected_msg = hash_message(msg_input.as_bytes());

    if proof.public_inputs.merkle_root != expected_root {
        return Err(RlnError::InvalidProof("pk merkle root mismatch"));
    }
    if proof.public_inputs.scope_x != expected_scope {
        return Err(RlnError::InvalidProof("address scope mismatch"));
    }
    if proof.public_inputs.msg_m != expected_msg {
        return Err(RlnError::InvalidProof("deterministic message mismatch"));
    }
    // Verify the full 128-bit post-quantum F_{p^2} DEEP-ALI + FRI STARK proof!
    verify_rln(proof)?;
    let _ = MERKLE_DEPTH;
    Ok(stark_vrf_index_from_output(&proof.public_inputs.nullifier))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pq_stark_vrf_proves_verifies_is_deterministic_and_rejects_wrong_address_or_pk() {
        let sk = stark_vrf_secret_from_seed(b"elektrine-pq-stark-vrf-test-seed");
        let pk = stark_vrf_public_key(&sk);

        let (idx_eval, _) = stark_vrf_eval(&sk, "Alice@Elektrine.com").unwrap();
        let (idx_proof, proof) = stark_vrf_prove(&sk, "alice@elektrine.com").unwrap();
        assert_eq!(idx_eval, idx_proof);

        // Full FRI/STARK verification succeeds for matching pk + address.
        let verified_idx = stark_vrf_verify(&pk, "alice@elektrine.com", &proof).unwrap();
        assert_eq!(verified_idx, idx_proof);

        // Wrong address rejected.
        assert!(stark_vrf_verify(&pk, "bob@elektrine.com", &proof).is_err());

        // Wrong public key rejected.
        let other_pk = stark_vrf_public_key(&stark_vrf_secret_from_seed(b"other-seed"));
        assert!(stark_vrf_verify(&other_pk, "alice@elektrine.com", &proof).is_err());
    }
}
