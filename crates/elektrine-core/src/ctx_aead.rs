//! Chan-Rogaway CTX Key-Committing AEAD (`CMT-4`) over AES-256-GCM and XChaCha20-Poly1305.
//!
//! Standard AES-256-GCM and XChaCha20-Poly1305 are not key-committing: an adversary can
//! construct a single ciphertext that decrypts cleanly under two different keys to two
//! different plaintexts ("invisible salamander" attacks against group chat, shared file
//! drops, and message franking).
//!
//! Computing a 256-bit domain-separated commitment tag:
//!   `ctx_tag = HMAC-SHA256(key, "elektrine:ctx:cmt4:v1|" || u32be(|N|) || N || u32be(|AD|) || AD || raw_tag)`
//! binds `(key, nonce, aad, raw_tag)` with 128-bit collision resistance (`CMT-4`) while
//! remaining directly compatible with WebCrypto AES-GCM and RustCrypto AEAD primitives.

use alloc::vec::Vec;

use aes_gcm::aead::{Aead as AesAead, KeyInit as AesKeyInit, Payload as AesPayload};
use aes_gcm::Aes256Gcm;
use chacha20poly1305::XChaCha20Poly1305;
use subtle::ConstantTimeEq;

use crate::{AEAD_TAG_LEN, CoreError, hmac_sha256_slices};

pub const CTX_CMT4_DOMAIN: &[u8] = b"elektrine:ctx:cmt4:v1|";
pub const CTX_TAG_LEN: usize = 32;

/// Computes the canonical 32-byte `CMT-4` key-committing CTX tag for an AEAD tuple.
pub fn compute_ctx_cmt4_tag(
    key: &[u8; 32],
    nonce: &[u8],
    aad: &[u8],
    raw_tag: &[u8; AEAD_TAG_LEN],
) -> [u8; CTX_TAG_LEN] {
    let nonce_len = (nonce.len() as u32).to_be_bytes();
    let aad_len = (aad.len() as u32).to_be_bytes();
    hmac_sha256_slices(
        key,
        &[CTX_CMT4_DOMAIN, &nonce_len, nonce, &aad_len, aad, raw_tag],
    )
}

/// Verifies a 32-byte `CMT-4` CTX tag in constant time.
pub fn verify_ctx_cmt4_tag(
    key: &[u8; 32],
    nonce: &[u8],
    aad: &[u8],
    raw_tag: &[u8; AEAD_TAG_LEN],
    expected_ctx_tag: &[u8; CTX_TAG_LEN],
) -> Result<(), CoreError> {
    let computed = compute_ctx_cmt4_tag(key, nonce, aad, raw_tag);
    if bool::from(computed.ct_eq(expected_ctx_tag)) {
        Ok(())
    } else {
        Err(CoreError::AeadOpenFailed)
    }
}

/// Encrypts with AES-256-GCM and returns `(ciphertext_with_raw_tag, ctx_cmt4_tag)`.
pub fn ctx_aes256gcm_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<(Vec<u8>, [u8; CTX_TAG_LEN]), CoreError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CoreError::AeadSealFailed)?;
    let ct_and_tag = cipher
        .encrypt(
            nonce.into(),
            AesPayload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CoreError::AeadSealFailed)?;
    if ct_and_tag.len() < AEAD_TAG_LEN {
        return Err(CoreError::AeadSealFailed);
    }
    let mut raw_tag = [0u8; AEAD_TAG_LEN];
    raw_tag.copy_from_slice(&ct_and_tag[ct_and_tag.len() - AEAD_TAG_LEN..]);
    let ctx_tag = compute_ctx_cmt4_tag(key, nonce, aad, &raw_tag);
    Ok((ct_and_tag, ctx_tag))
}

/// Decrypts AES-256-GCM and verifies the 32-byte `CMT-4` CTX commitment before returning plaintext.
pub fn ctx_aes256gcm_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    ct_and_tag: &[u8],
    aad: &[u8],
    ctx_tag: &[u8; CTX_TAG_LEN],
) -> Result<Vec<u8>, CoreError> {
    if ct_and_tag.len() < AEAD_TAG_LEN {
        return Err(CoreError::AeadOpenFailed);
    }
    let mut raw_tag = [0u8; AEAD_TAG_LEN];
    raw_tag.copy_from_slice(&ct_and_tag[ct_and_tag.len() - AEAD_TAG_LEN..]);
    verify_ctx_cmt4_tag(key, nonce, aad, &raw_tag, ctx_tag)?;

    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CoreError::AeadOpenFailed)?;
    cipher
        .decrypt(
            nonce.into(),
            AesPayload {
                msg: ct_and_tag,
                aad,
            },
        )
        .map_err(|_| CoreError::AeadOpenFailed)
}

/// Encrypts with XChaCha20-Poly1305 and returns `(ciphertext_with_raw_tag, ctx_cmt4_tag)`.
pub fn ctx_xchacha20poly1305_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 24],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<(Vec<u8>, [u8; CTX_TAG_LEN]), CoreError> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| CoreError::AeadSealFailed)?;
    let ct_and_tag = cipher
        .encrypt(
            nonce.into(),
            chacha20poly1305::aead::Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CoreError::AeadSealFailed)?;
    if ct_and_tag.len() < AEAD_TAG_LEN {
        return Err(CoreError::AeadSealFailed);
    }
    let mut raw_tag = [0u8; AEAD_TAG_LEN];
    raw_tag.copy_from_slice(&ct_and_tag[ct_and_tag.len() - AEAD_TAG_LEN..]);
    let ctx_tag = compute_ctx_cmt4_tag(key, nonce, aad, &raw_tag);
    Ok((ct_and_tag, ctx_tag))
}

/// Decrypts XChaCha20-Poly1305 and verifies the 32-byte `CMT-4` CTX commitment before returning plaintext.
pub fn ctx_xchacha20poly1305_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 24],
    ct_and_tag: &[u8],
    aad: &[u8],
    ctx_tag: &[u8; CTX_TAG_LEN],
) -> Result<Vec<u8>, CoreError> {
    if ct_and_tag.len() < AEAD_TAG_LEN {
        return Err(CoreError::AeadOpenFailed);
    }
    let mut raw_tag = [0u8; AEAD_TAG_LEN];
    raw_tag.copy_from_slice(&ct_and_tag[ct_and_tag.len() - AEAD_TAG_LEN..]);
    verify_ctx_cmt4_tag(key, nonce, aad, &raw_tag, ctx_tag)?;

    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| CoreError::AeadOpenFailed)?;
    cipher
        .decrypt(
            nonce.into(),
            chacha20poly1305::aead::Payload {
                msg: ct_and_tag,
                aad,
            },
        )
        .map_err(|_| CoreError::AeadOpenFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ctx_aes256gcm_and_xchacha_roundtrip_and_reject_key_or_aad_swap() {
        let key1 = [0x11u8; 32];
        let key2 = [0x22u8; 32];
        let nonce12 = [0x33u8; 12];
        let nonce24 = [0x44u8; 24];
        let aad = b"{\"purpose\":\"mail\",\"v\":3}";
        let msg = b"strictly committed plaintext";

        let (ct_aes, ctx_aes) = ctx_aes256gcm_encrypt(&key1, &nonce12, msg, aad).unwrap();
        assert_eq!(
            ctx_aes256gcm_decrypt(&key1, &nonce12, &ct_aes, aad, &ctx_aes).unwrap(),
            msg
        );
        assert!(ctx_aes256gcm_decrypt(&key2, &nonce12, &ct_aes, aad, &ctx_aes).is_err());
        assert!(ctx_aes256gcm_decrypt(&key1, &nonce12, &ct_aes, b"other", &ctx_aes).is_err());
        let mut bad_ctx = ctx_aes;
        bad_ctx[0] ^= 0x01;
        assert!(ctx_aes256gcm_decrypt(&key1, &nonce12, &ct_aes, aad, &bad_ctx).is_err());

        let (ct_xc, ctx_xc) = ctx_xchacha20poly1305_encrypt(&key1, &nonce24, msg, aad).unwrap();
        assert_eq!(
            ctx_xchacha20poly1305_decrypt(&key1, &nonce24, &ct_xc, aad, &ctx_xc).unwrap(),
            msg
        );
        assert!(ctx_xchacha20poly1305_decrypt(&key2, &nonce24, &ct_xc, aad, &ctx_xc).is_err());
        // Even with identical raw_tag, key1 and key2 produce distinct CMT-4 tags
        let raw_tag: [u8; 16] = ct_xc[ct_xc.len() - 16..].try_into().unwrap();
        assert_ne!(
            compute_ctx_cmt4_tag(&key1, &nonce24, aad, &raw_tag),
            compute_ctx_cmt4_tag(&key2, &nonce24, aad, &raw_tag)
        );
    }
}
