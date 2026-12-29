//! 2-of-N Additive-Pair Threshold RSA-2048 (`rsa-sha256`, RFC 6376 DKIM).
//!
//! Splits an RSA-2048 private exponent `d` into independent pair-wise additive
//! shares across `N` Monarch nodes (`d_{ij,i} + d_{ij,j} == d mod phi(N)` for
//! every unordered pair `{i, j}`). Each node holds only its half of the pairs it
//! participates in, so compromising 1 node leaks zero information about `d` or
//! the prime factors `(p, q)`.
//!
//! Signing a 32-byte SHA-256 DKIM header digest takes 1 non-interactive round:
//! - Node `i` computes `s_i = EM(hash)^{d_{ij,i}} mod N`
//! - Node `j` computes `s_j = EM(hash)^{d_{ij,j}} mod N`
//! - Outbound MX combines `s = (s_i * s_j) mod N` and verifies `s^e mod N == EM(hash)`.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
use crypto_bigint::{BoxedUint, ConcatenatingMul, Odd};
use data_encoding::BASE64;
use rsa::PrivateKey as RsaPrivateKey;
use rsa::pkcs8::EncodePublicKey;
use rsa::traits::{PrivateKeyParts, PublicKeyParts};
use zeroize::Zeroizing;

use crate::{CoreError, CoreRng, fill_random, zeroize_with_fence};

pub const THRESHOLD_RSA_MODULUS_BYTES: usize = 256;
pub const THRESHOLD_RSA_EXPONENT_E: u64 = 65_537;

/// DER DigestInfo prefix for SHA-256 per RFC 8017 Section 9.2 (19 bytes).
const PKCS1_V15_SHA256_PREFIX: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];

/// Encodes a 32-byte SHA-256 digest into the exact 256-byte EMSA-PKCS1-v1_5 block
/// (`0x00 || 0x01 || 0xff...0xff || 0x00 || DigestInfo(SHA-256) || digest`).
pub fn encode_pkcs1_v15_sha256_em(digest: &[u8; 32], modulus_len: usize) -> Result<Vec<u8>, CoreError> {
    let t_len = PKCS1_V15_SHA256_PREFIX.len() + 32;
    if modulus_len < t_len + 11 {
        return Err(CoreError::MalformedEnvelope);
    }
    let ps_len = modulus_len - t_len - 3;
    let mut em = Vec::with_capacity(modulus_len);
    em.push(0x00);
    em.push(0x01);
    em.resize(2 + ps_len, 0xff);
    em.push(0x00);
    em.extend_from_slice(&PKCS1_V15_SHA256_PREFIX);
    em.extend_from_slice(digest);
    Ok(em)
}

fn boxed_uint_to_be_fixed(val: &BoxedUint, out_len: usize) -> Vec<u8> {
    let raw = val.to_be_bytes();
    if raw.len() == out_len {
        raw.to_vec()
    } else if raw.len() > out_len {
        raw[raw.len() - out_len..].to_vec()
    } else {
        let mut out = vec![0u8; out_len];
        out[out_len - raw.len()..].copy_from_slice(&raw);
        out
    }
}

fn modpow_be(base_be: &[u8], exp_be: &[u8], mod_be: &[u8]) -> Result<Vec<u8>, CoreError> {
    let bits = (mod_be.len() * 8) as u32;
    let n = BoxedUint::from_be_slice(mod_be, bits).map_err(|_| CoreError::MalformedEnvelope)?;
    let odd_n = Odd::new(n)
        .into_option()
        .ok_or(CoreError::MalformedEnvelope)?;
    let params = BoxedMontyParams::new(odd_n);
    let base_u = BoxedUint::from_be_slice(base_be, bits).map_err(|_| CoreError::MalformedEnvelope)?;
    let exp_u = BoxedUint::from_be_slice(exp_be, (exp_be.len() * 8).max(bits as usize) as u32)
        .map_err(|_| CoreError::MalformedEnvelope)?;
    let m_base = BoxedMontyForm::new(base_u, &params);
    let res = m_base.pow(&exp_u).retrieve();
    Ok(boxed_uint_to_be_fixed(&res, mod_be.len()))
}

#[derive(Clone)]
pub struct ThresholdRsaNodeShare {
    pub node_id: u16,
    pub max_signers: u16,
    pub modulus_be: Vec<u8>,
    pub public_exponent: u64,
    pub spki_der: Vec<u8>,
    /// Map of `peer_node_id -> additive exponent share d_{pair, self}` (big-endian).
    pair_shares: BTreeMap<u16, Zeroizing<Vec<u8>>>,
}

impl Drop for ThresholdRsaNodeShare {
    fn drop(&mut self) {
        self.pair_shares.clear();
    }
}

impl ThresholdRsaNodeShare {
    pub fn from_parts(
        node_id: u16,
        max_signers: u16,
        modulus_be: Vec<u8>,
        public_exponent: u64,
        spki_der: Vec<u8>,
        pair_shares: BTreeMap<u16, Zeroizing<Vec<u8>>>,
    ) -> Result<Self, CoreError> {
        if max_signers < 2
            || max_signers > 8
            || node_id < 1
            || node_id > max_signers
            || modulus_be.len() != THRESHOLD_RSA_MODULUS_BYTES
            || (modulus_be[modulus_be.len() - 1] & 1) == 0
            || public_exponent != THRESHOLD_RSA_EXPONENT_E
        {
            return Err(CoreError::MalformedEnvelope);
        }
        Ok(Self {
            node_id,
            max_signers,
            modulus_be,
            public_exponent,
            spki_der,
            pair_shares,
        })
    }

    pub fn dkim_dns_txt_value(&self) -> String {
        format!("v=DKIM1; k=rsa; p={}", BASE64.encode(&self.spki_der))
    }

    pub fn pair_share_bytes(&self, peer_node_id: u16) -> Option<&[u8]> {
        self.pair_shares.get(&peer_node_id).map(|v| v.as_slice())
    }

    pub fn pair_ids(&self) -> Vec<u16> {
        self.pair_shares.keys().copied().collect()
    }

    /// Computes partial signature `s_self = EM(digest)^{d_{pair, self}} mod N`.
    pub fn partial_sign_sha256(
        &self,
        peer_node_id: u16,
        sha256_digest: &[u8; 32],
    ) -> Result<Vec<u8>, CoreError> {
        let Some(share_be) = self.pair_shares.get(&peer_node_id) else {
            return Err(CoreError::FrostError(
                "unknown peer_node_id in ThresholdRsaNodeShare",
            ));
        };
        let em = encode_pkcs1_v15_sha256_em(sha256_digest, self.modulus_be.len())?;
        modpow_be(&em, share_be, &self.modulus_be)
    }
}

pub struct ThresholdRsaCeremony {
    pub modulus_be: Vec<u8>,
    pub public_exponent: u64,
    pub spki_der: Vec<u8>,
    pub dkim_dns_txt: String,
    pub node_shares: Vec<ThresholdRsaNodeShare>,
}

/// Generates a 2048-bit RSA DKIM keypair and splits `d` into independent 2-of-N
/// additive pair shares `d_{ij,i} + d_{ij,j} == d mod phi(N)`, immediately
/// zeroizing `d`, primes, and `phi(N)`.
pub fn threshold_rsa2048_keygen_dealer(max_signers: u16) -> Result<ThresholdRsaCeremony, CoreError> {
    if !(2..=8).contains(&max_signers) {
        return Err(CoreError::FrostError(
            "Threshold RSA keygen requires 2 <= max_signers <= 8",
        ));
    }
    let mut rng = CoreRng;
    let priv_key = RsaPrivateKey::new(&mut rng, 2048).map_err(|_| CoreError::EntropyUnavailable)?;
    let pub_key = priv_key.to_public_key();
    let spki_der = pub_key
        .to_public_key_der()
        .map_err(|_| CoreError::MalformedEnvelope)?
        .into_vec();

    let n_be = boxed_uint_to_be_fixed(priv_key.n().as_ref(), THRESHOLD_RSA_MODULUS_BYTES);
    let d_raw: &BoxedUint = priv_key.d();
    let primes = priv_key.primes();
    if primes.len() < 2 {
        return Err(CoreError::MalformedEnvelope);
    }
    let p_minus_1 = primes[0].as_ref().wrapping_sub(&BoxedUint::one_with_precision(primes[0].as_ref().bits_precision()));
    let q_minus_1 = primes[1].as_ref().wrapping_sub(&BoxedUint::one_with_precision(primes[1].as_ref().bits_precision()));
    let phi_wide = p_minus_1.concatenating_mul(&q_minus_1);
    let phi_bits = phi_wide.bits_precision().max(2048);
    let phi = BoxedUint::from_be_slice(&boxed_uint_to_be_fixed(&phi_wide, THRESHOLD_RSA_MODULUS_BYTES), phi_bits)
        .map_err(|_| CoreError::MalformedEnvelope)?;
    let d_mod = BoxedUint::from_be_slice(&boxed_uint_to_be_fixed(d_raw, THRESHOLD_RSA_MODULUS_BYTES), phi_bits)
        .map_err(|_| CoreError::MalformedEnvelope)?;
    let phi_nz = crypto_bigint::NonZero::new(phi.clone())
        .into_option()
        .ok_or(CoreError::MalformedEnvelope)?;

    let mut per_node: Vec<BTreeMap<u16, Zeroizing<Vec<u8>>>> =
        vec![BTreeMap::new(); usize::from(max_signers)];

    for i in 1..=max_signers {
        for j in (i + 1)..=max_signers {
            let mut rand_bytes = Zeroizing::new(vec![0u8; THRESHOLD_RSA_MODULUS_BYTES]);
            fill_random(&mut rand_bytes)?;
            let r_raw = BoxedUint::from_be_slice(&rand_bytes, phi_bits)
                .map_err(|_| CoreError::MalformedEnvelope)?;
            let r = r_raw.rem(&phi_nz);
            // d_i = r, d_j = (d - r) mod phi(N)
            let d_j = d_mod.sub_mod(&r, &phi_nz);
            let d_i_be = Zeroizing::new(boxed_uint_to_be_fixed(&r, THRESHOLD_RSA_MODULUS_BYTES));
            let d_j_be = Zeroizing::new(boxed_uint_to_be_fixed(&d_j, THRESHOLD_RSA_MODULUS_BYTES));
            per_node[usize::from(i - 1)].insert(j, d_i_be);
            per_node[usize::from(j - 1)].insert(i, d_j_be);
            zeroize_with_fence(&mut *rand_bytes);
        }
    }
    drop(priv_key);

    let dkim_dns_txt = format!("v=DKIM1; k=rsa; p={}", BASE64.encode(&spki_der));
    let mut node_shares = Vec::with_capacity(usize::from(max_signers));
    for (idx, pairs) in per_node.into_iter().enumerate() {
        node_shares.push(ThresholdRsaNodeShare::from_parts(
            (idx + 1) as u16,
            max_signers,
            n_be.clone(),
            THRESHOLD_RSA_EXPONENT_E,
            spki_der.clone(),
            pairs,
        )?);
    }

    Ok(ThresholdRsaCeremony {
        modulus_be: n_be,
        public_exponent: THRESHOLD_RSA_EXPONENT_E,
        spki_der,
        dkim_dns_txt,
        node_shares,
    })
}

/// Combines two partial RSA-2048 signatures `s = (s_a * s_b) mod N` and verifies
/// `s^e mod N == EM(sha256_digest)` before returning the standard 256-byte
/// RFC 6376 `rsa-sha256` DKIM signature.
pub fn threshold_rsa_combine_and_verify(
    modulus_be: &[u8],
    public_exponent: u64,
    sha256_digest: &[u8; 32],
    partial_a: &[u8],
    partial_b: &[u8],
) -> Result<Vec<u8>, CoreError> {
    if modulus_be.len() != THRESHOLD_RSA_MODULUS_BYTES
        || partial_a.len() != THRESHOLD_RSA_MODULUS_BYTES
        || partial_b.len() != THRESHOLD_RSA_MODULUS_BYTES
    {
        return Err(CoreError::MalformedEnvelope);
    }
    let bits = (modulus_be.len() * 8) as u32;
    let n = BoxedUint::from_be_slice(modulus_be, bits).map_err(|_| CoreError::MalformedEnvelope)?;
    let odd_n = Odd::new(n)
        .into_option()
        .ok_or(CoreError::MalformedEnvelope)?;
    let params = BoxedMontyParams::new(odd_n);
    let sa = BoxedMontyForm::new(
        BoxedUint::from_be_slice(partial_a, bits).map_err(|_| CoreError::MalformedEnvelope)?,
        &params,
    );
    let sb = BoxedMontyForm::new(
        BoxedUint::from_be_slice(partial_b, bits).map_err(|_| CoreError::MalformedEnvelope)?,
        &params,
    );
    let combined = sa.mul(&sb);
    let e_exp = BoxedUint::from(public_exponent);
    let check = combined.pow(&e_exp).retrieve();
    let expected_em = encode_pkcs1_v15_sha256_em(sha256_digest, modulus_be.len())?;
    if boxed_uint_to_be_fixed(&check, modulus_be.len()) != expected_em {
        return Err(CoreError::FrostError(
            "Threshold RSA signature verification failed",
        ));
    }
    Ok(boxed_uint_to_be_fixed(&combined.retrieve(), modulus_be.len()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn threshold_rsa2048_2of3_signs_and_verifies_across_all_pairs() {
        let ceremony = threshold_rsa2048_keygen_dealer(3).unwrap();
        assert!(ceremony.dkim_dns_txt.starts_with("v=DKIM1; k=rsa; p="));
        let digest: [u8; 32] = Sha256::digest(b"dkim-canonical-header-test").into();

        let mut sigs = Vec::new();
        for (i, j) in [(0usize, 1usize), (0, 2), (1, 2)] {
            let sa = ceremony.node_shares[i]
                .partial_sign_sha256((j + 1) as u16, &digest)
                .unwrap();
            let sb = ceremony.node_shares[j]
                .partial_sign_sha256((i + 1) as u16, &digest)
                .unwrap();
            let sig = threshold_rsa_combine_and_verify(
                &ceremony.modulus_be,
                ceremony.public_exponent,
                &digest,
                &sa,
                &sb,
            )
            .unwrap();
            assert_eq!(sig.len(), 256);
            sigs.push(sig);
        }
        // Deterministic PKCS#1 v1.5: all 3 pairs produce the exact same valid signature!
        assert_eq!(sigs[0], sigs[1]);
        assert_eq!(sigs[1], sigs[2]);

        // Corrupted partial must fail verification.
        let mut bad_sa = ceremony.node_shares[0]
            .partial_sign_sha256(2, &digest)
            .unwrap();
        bad_sa[10] ^= 0x01;
        let sb = ceremony.node_shares[1]
            .partial_sign_sha256(1, &digest)
            .unwrap();
        assert!(
            threshold_rsa_combine_and_verify(
                &ceremony.modulus_be,
                ceremony.public_exponent,
                &digest,
                &bad_sa,
                &sb,
            )
            .is_err()
        );
    }
}
