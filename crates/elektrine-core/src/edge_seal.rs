use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use aes_gcm::aead::{Aead as AesAead, Payload as AesPayload};
use aes_gcm::{Aes256Gcm, KeyInit as AesKeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use crypto_bigint::BoxedUint;
use data_encoding::{BASE64, HEXLOWER};
use ed25519_dalek::{Signature as EdSignature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use ml_kem::{B32, EncapsulationKey, MlKem768};
use rsa::hazmat::{rsa_decrypt_and_check, rsa_encrypt};
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::pkcs8::DecodePublicKey;
use rsa::traits::PublicKeyParts;
use rsa::{PrivateKey as RsaPrivateKey, PublicKey as RsaPublicKey};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use zeroize::Zeroizing;

use crate::{
    AEAD_TAG_LEN, CoreError, CoreRng, HYBRID_ENVELOPE_OVERHEAD, MLKEM768_CT_LEN, MLKEM768_EK_LEN,
    SUITE_HYBRID_X25519_MLKEM768_XCHACHA20, X25519_KEY_LEN, XCHACHA_NONCE_LEN,
    XWING_CIPHERTEXT_LEN, XWING_PUBLIC_KEY_LEN, XWingSecretKey, fill_random,
    hybrid::{
        HybridSecretKeyBundle, derive_hybrid_combiner_key, unseal_uniform_hybrid_from,
        unseal_uniform_hybrid_from_with_ctx,
    },
    vault::KeyEpoch,
    vouchers::boxed_uint_to_fixed_be,
    xwing_encapsulate, zeroize_with_fence,
};

pub fn padme_length(len: usize, floor: usize) -> usize {
    if len <= floor {
        return floor;
    }
    if len <= 1 {
        return floor.max(len);
    }
    let e = len.ilog2() as usize;
    let s = (if e == 0 { 0 } else { e.ilog2() as usize }) + 1;
    let last_bits = e.saturating_sub(s);
    let bit_mask = 1usize
        .checked_shl(last_bits as u32)
        .map(|v| v - 1)
        .unwrap_or(usize::MAX);
    let padded = len
        .checked_add(bit_mask)
        .map(|v| v & !bit_mask)
        .unwrap_or(usize::MAX);
    padded.max(floor)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridEdgeSealOutput {
    pub epoch: u8,
    pub epk_x25519: [u8; X25519_KEY_LEN],
    pub ct_mlkem768: [u8; MLKEM768_CT_LEN],
    pub nonce: [u8; XCHACHA_NONCE_LEN],
    pub ciphertext: Vec<u8>,
    pub tag: [u8; AEAD_TAG_LEN],
    pub ctx_tag: [u8; 32],
    pub blob: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridEdgeBlobOutput {
    pub epoch: u8,
    pub epk_x25519: [u8; X25519_KEY_LEN],
    pub ct_mlkem768: [u8; MLKEM768_CT_LEN],
    pub nonce: [u8; XCHACHA_NONCE_LEN],
    pub tag: [u8; AEAD_TAG_LEN],
    pub ctx_tag: [u8; 32],
    pub blob: Vec<u8>,
}

const HYBRID_ENVELOPE_HEADER_PREFIX_LEN: usize =
    1 + 1 + X25519_KEY_LEN + MLKEM768_CT_LEN + XCHACHA_NONCE_LEN;

pub fn mailbox_hybrid_v4_caller_aad(kind: &str) -> String {
    format!(
        "{{\"kind\":\"{kind}\",\"purpose\":\"elektrine-private-mailbox\",\"suite\":\"hybrid_x25519_mlkem768_xchacha20\",\"version\":4}}"
    )
}

pub fn seal_mailbox_hybrid_v4_blob(
    epoch: KeyEpoch,
    x25519_pk: &[u8; X25519_KEY_LEN],
    mlkem768_ek: &[u8; MLKEM768_EK_LEN],
    payload_bytes: &[u8],
    kind: &str,
    floor: usize,
) -> Result<HybridEdgeBlobOutput, CoreError> {
    let payload_len_u32 =
        u32::try_from(payload_bytes.len()).map_err(|_| CoreError::MalformedEnvelope)?;

    let ek = EncapsulationKey::<MlKem768>::new(mlkem768_ek.into())
        .map_err(|_| CoreError::InvalidPublicKeyBundle)?;

    let mut esk_bytes = [0u8; 32];
    fill_random(&mut esk_bytes)?;
    let esk = X25519Secret::from(esk_bytes);
    zeroize_with_fence(&mut esk_bytes);
    let epk = X25519PublicKey::from(&esk);

    let recipient_x_pk = X25519PublicKey::from(*x25519_pk);
    let ss_x25519 = esk.diffie_hellman(&recipient_x_pk);
    let mut ss_x_bytes = *ss_x25519.as_bytes();
    if bool::from(ss_x_bytes.ct_eq(&[0u8; 32])) {
        zeroize_with_fence(&mut ss_x_bytes);
        return Err(CoreError::LowOrderSharedSecret);
    }

    let mut m_rand = B32::default();
    fill_random(m_rand.as_mut_slice())?;
    let (ct_mlkem, mut ss_mlkem) = ek.encapsulate_deterministic(&m_rand);
    zeroize_with_fence(m_rand.as_mut_slice());

    let mut ct_bytes = [0u8; MLKEM768_CT_LEN];
    ct_bytes.copy_from_slice(ct_mlkem.as_slice());

    let mut ikm = [0u8; 64];
    ikm[0..32].copy_from_slice(ss_mlkem.as_slice());
    ikm[32..64].copy_from_slice(&ss_x_bytes);
    zeroize_with_fence(ss_mlkem.as_mut_slice());
    zeroize_with_fence(&mut ss_x_bytes);

    let epk_bytes = *epk.as_bytes();
    let mut aead_key =
        derive_hybrid_combiner_key(epoch, &ikm, &epk_bytes, x25519_pk, &ct_bytes, mlkem768_ek);
    zeroize_with_fence(&mut ikm);

    let min_needed = HYBRID_ENVELOPE_OVERHEAD
        .checked_add(4)
        .and_then(|v| v.checked_add(payload_bytes.len()))
        .ok_or(CoreError::MalformedEnvelope)?;
    let total_len = padme_length(min_needed, floor);
    let total_len_u32 = u32::try_from(total_len).map_err(|_| CoreError::MalformedEnvelope)?;
    let padded_plain_len = total_len - HYBRID_ENVELOPE_OVERHEAD;

    let mut frame = Zeroizing::new(vec![0u8; padded_plain_len]);
    frame[0..4].copy_from_slice(&payload_len_u32.to_be_bytes());
    frame[4..4 + payload_bytes.len()].copy_from_slice(payload_bytes);

    let mut nonce = [0u8; XCHACHA_NONCE_LEN];
    fill_random(&mut nonce)?;

    let mut header_prefix = [0u8; HYBRID_ENVELOPE_HEADER_PREFIX_LEN];
    header_prefix[0] = epoch.as_u8();
    header_prefix[1] = SUITE_HYBRID_X25519_MLKEM768_XCHACHA20;
    header_prefix[2..34].copy_from_slice(&epk_bytes);
    header_prefix[34..34 + MLKEM768_CT_LEN].copy_from_slice(&ct_bytes);
    header_prefix[34 + MLKEM768_CT_LEN..HYBRID_ENVELOPE_HEADER_PREFIX_LEN].copy_from_slice(&nonce);

    let caller_aad = mailbox_hybrid_v4_caller_aad(kind);
    let mut full_aad = Vec::with_capacity(HYBRID_ENVELOPE_HEADER_PREFIX_LEN + 4 + caller_aad.len());
    full_aad.extend_from_slice(&header_prefix);
    full_aad.extend_from_slice(&total_len_u32.to_be_bytes());
    full_aad.extend_from_slice(caller_aad.as_bytes());

    let cipher = XChaCha20Poly1305::new((&*aead_key).into());
    let seal_res = cipher.encrypt(
        (&nonce).into(),
        chacha20poly1305::aead::Payload {
            msg: &frame,
            aad: &full_aad,
        },
    );

    let mut ct_and_tag = match seal_res {
        Ok(v) if v.len() >= AEAD_TAG_LEN => v,
        _ => {
            zeroize_with_fence(&mut *aead_key);
            zeroize_with_fence(&mut *frame);
            zeroize_with_fence(&mut full_aad);
            return Err(CoreError::AeadSealFailed);
        }
    };
    let ct_only_len = ct_and_tag.len() - AEAD_TAG_LEN;
    let mut tag = [0u8; AEAD_TAG_LEN];
    tag.copy_from_slice(&ct_and_tag[ct_only_len..]);
    let ctx_tag = crate::ctx_aead::compute_ctx_cmt4_tag(&aead_key, &nonce, &full_aad, &tag);

    zeroize_with_fence(&mut *aead_key);
    zeroize_with_fence(&mut *frame);
    zeroize_with_fence(&mut full_aad);

    let mut blob = Vec::with_capacity(total_len);
    blob.extend_from_slice(&header_prefix);
    blob.append(&mut ct_and_tag);

    Ok(HybridEdgeBlobOutput {
        epoch: epoch.as_u8(),
        epk_x25519: epk_bytes,
        ct_mlkem768: ct_bytes,
        nonce,
        tag,
        ctx_tag,
        blob,
    })
}

pub fn seal_mailbox_hybrid_v4(
    epoch: KeyEpoch,
    x25519_pk: &[u8; X25519_KEY_LEN],
    mlkem768_ek: &[u8; MLKEM768_EK_LEN],
    payload_bytes: &[u8],
    kind: &str,
    floor: usize,
) -> Result<HybridEdgeSealOutput, CoreError> {
    let out =
        seal_mailbox_hybrid_v4_blob(epoch, x25519_pk, mlkem768_ek, payload_bytes, kind, floor)?;
    let ciphertext =
        out.blob[HYBRID_ENVELOPE_HEADER_PREFIX_LEN..out.blob.len() - AEAD_TAG_LEN].to_vec();
    Ok(HybridEdgeSealOutput {
        epoch: out.epoch,
        epk_x25519: out.epk_x25519,
        ct_mlkem768: out.ct_mlkem768,
        nonce: out.nonce,
        ciphertext,
        tag: out.tag,
        ctx_tag: out.ctx_tag,
        blob: out.blob,
    })
}

pub fn unseal_mailbox_hybrid_v4(
    secret: &HybridSecretKeyBundle,
    blob: &[u8],
    kind: &str,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let caller_aad = mailbox_hybrid_v4_caller_aad(kind);
    unseal_uniform_hybrid_from(secret, blob, caller_aad.as_bytes())
}

pub fn unseal_mailbox_hybrid_v4_with_ctx(
    secret: &HybridSecretKeyBundle,
    blob: &[u8],
    kind: &str,
    expected_ctx_tag: Option<&[u8; 32]>,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let caller_aad = mailbox_hybrid_v4_caller_aad(kind);
    unseal_uniform_hybrid_from_with_ctx(secret, blob, caller_aad.as_bytes(), expected_ctx_tag)
}

pub fn unseal_mailbox_hybrid_v4_with_raw_keys(
    x25519_sk_bytes: &[u8],
    mlkem768_sk_bytes: &[u8],
    blob: &[u8],
    kind: &str,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    unseal_mailbox_hybrid_v4_with_raw_keys_and_ctx(x25519_sk_bytes, mlkem768_sk_bytes, blob, kind, None)
}

pub fn unseal_mailbox_hybrid_v4_with_raw_keys_and_ctx(
    x25519_sk_bytes: &[u8],
    mlkem768_sk_bytes: &[u8],
    blob: &[u8],
    kind: &str,
    expected_ctx_tag: Option<&[u8; 32]>,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if blob.is_empty() {
        return Err(CoreError::MalformedEnvelope);
    }
    let epoch = KeyEpoch::new(blob[0])?;
    let secret = HybridSecretKeyBundle::from_raw_keys(epoch, x25519_sk_bytes, mlkem768_sk_bytes)?;
    unseal_mailbox_hybrid_v4_with_ctx(&secret, blob, kind, expected_ctx_tag)
}

pub fn xchacha20_poly1305_seal(
    key: &[u8; 32],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let mut nonce = [0u8; XCHACHA_NONCE_LEN];
    fill_random(&mut nonce)?;
    let cipher = XChaCha20Poly1305::new(key.into());
    let seal_res = cipher.encrypt(
        (&nonce).into(),
        chacha20poly1305::aead::Payload {
            msg: plaintext,
            aad,
        },
    );
    let ct = match seal_res {
        Ok(ct) => ct,
        Err(_) => {
            zeroize_with_fence(&mut nonce);
            return Err(CoreError::AeadSealFailed);
        }
    };
    let mut out = Vec::with_capacity(XCHACHA_NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    zeroize_with_fence(&mut nonce);
    Ok(out)
}

pub fn xchacha20_poly1305_open(
    key: &[u8; 32],
    nonce_and_ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if nonce_and_ciphertext.len() < XCHACHA_NONCE_LEN + AEAD_TAG_LEN {
        return Err(CoreError::MalformedEnvelope);
    }
    let nonce = XNonce::try_from(&nonce_and_ciphertext[..XCHACHA_NONCE_LEN])
        .map_err(|_| CoreError::MalformedEnvelope)?;
    let cipher = XChaCha20Poly1305::new(key.into());
    let plain = cipher
        .decrypt(
            &nonce,
            chacha20poly1305::aead::Payload {
                msg: &nonce_and_ciphertext[XCHACHA_NONCE_LEN..],
                aad,
            },
        )
        .map_err(|_| CoreError::AeadOpenFailed)?;
    Ok(Zeroizing::new(plain))
}

pub fn parse_rsa_public_key_pem(pem: &str) -> Result<RsaPublicKey, CoreError> {
    let trimmed = pem.trim();
    let (body, is_pkcs1) = if let Some(rest) = trimmed.strip_prefix("-----BEGIN PUBLIC KEY-----") {
        let inner = rest
            .strip_suffix("-----END PUBLIC KEY-----")
            .ok_or(CoreError::InvalidPublicKeyBundle)?;
        (inner, false)
    } else if let Some(rest) = trimmed.strip_prefix("-----BEGIN RSA PUBLIC KEY-----") {
        let inner = rest
            .strip_suffix("-----END RSA PUBLIC KEY-----")
            .ok_or(CoreError::InvalidPublicKeyBundle)?;
        (inner, true)
    } else {
        return Err(CoreError::InvalidPublicKeyBundle);
    };

    let clean_b64: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let der = BASE64
        .decode(clean_b64.as_bytes())
        .map_err(|_| CoreError::InvalidPublicKeyBundle)?;

    let pk = if is_pkcs1 {
        RsaPublicKey::from_pkcs1_der(&der).map_err(|_| CoreError::InvalidPublicKeyBundle)?
    } else {
        RsaPublicKey::from_public_key_der(&der)
            .or_else(|_| RsaPublicKey::from_pkcs1_der(&der))
            .map_err(|_| CoreError::InvalidPublicKeyBundle)?
    };

    if pk.size() < 256 {
        return Err(CoreError::InvalidPublicKeyBundle);
    }
    Ok(pk)
}

pub fn generate_rsa_2048_spki_keypair() -> Result<(RsaPrivateKey, String), CoreError> {
    use rsa::pkcs8::EncodePublicKey;

    let mut rng = CoreRng;
    let sk = RsaPrivateKey::new(&mut rng, 2048).map_err(|_| CoreError::KeyWrapFailed)?;
    let pk = RsaPublicKey::from(&sk);
    let spki_der = pk
        .to_public_key_der()
        .map_err(|_| CoreError::KeyWrapFailed)?;
    let spki_pem = format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        BASE64.encode(spki_der.as_bytes())
    );
    Ok((sk, spki_pem))
}

const OAEP_SHA256_HLEN: usize = 32;

pub(crate) fn mgf1_sha256(seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len + OAEP_SHA256_HLEN);
    let mut counter: u32 = 0;
    while out.len() < out_len {
        let mut h = Sha256::new();
        h.update(seed);
        h.update(counter.to_be_bytes());
        out.extend_from_slice(&h.finalize());
        counter += 1;
    }
    out.truncate(out_len);
    out
}

pub fn rsa_oaep_sha256_encrypt_with_seed(
    pk: &RsaPublicKey,
    msg: &[u8],
    label: &[u8],
    seed: &[u8; OAEP_SHA256_HLEN],
) -> Result<Vec<u8>, CoreError> {
    let k = pk.size();
    if k < 2 * OAEP_SHA256_HLEN + 2 {
        return Err(CoreError::InvalidPublicKeyBundle);
    }
    let max_msg_len = k - 2 * OAEP_SHA256_HLEN - 2;
    if msg.len() > max_msg_len {
        return Err(CoreError::PayloadTooLarge {
            len: msg.len(),
            max: max_msg_len,
        });
    }

    let l_hash = Sha256::digest(label);
    let db_len = k - OAEP_SHA256_HLEN - 1;
    let ps_len = k - msg.len() - 2 * OAEP_SHA256_HLEN - 2;

    let mut db = Zeroizing::new(vec![0u8; db_len]);
    db[0..OAEP_SHA256_HLEN].copy_from_slice(&l_hash);
    db[OAEP_SHA256_HLEN + ps_len] = 0x01;
    db[OAEP_SHA256_HLEN + ps_len + 1..].copy_from_slice(msg);

    let mut db_mask = Zeroizing::new(mgf1_sha256(seed, db_len));
    let mut masked_db = Zeroizing::new(vec![0u8; db_len]);
    for i in 0..db_len {
        masked_db[i] = db[i] ^ db_mask[i];
    }

    let mut seed_mask = Zeroizing::new(mgf1_sha256(&masked_db, OAEP_SHA256_HLEN));
    let mut masked_seed = Zeroizing::new([0u8; OAEP_SHA256_HLEN]);
    for i in 0..OAEP_SHA256_HLEN {
        masked_seed[i] = seed[i] ^ seed_mask[i];
    }

    let mut em = Zeroizing::new(vec![0u8; k]);
    em[0] = 0x00;
    em[1..1 + OAEP_SHA256_HLEN].copy_from_slice(&*masked_seed);
    em[1 + OAEP_SHA256_HLEN..].copy_from_slice(&masked_db);

    zeroize_with_fence(&mut *db);
    zeroize_with_fence(&mut *db_mask);
    zeroize_with_fence(&mut *masked_db);
    zeroize_with_fence(&mut *seed_mask);
    zeroize_with_fence(&mut *masked_seed);

    let precision = pk.n_bits_precision();
    let mut m = BoxedUint::from_be_slice(&em, precision).map_err(|_| CoreError::KeyWrapFailed)?;
    zeroize_with_fence(&mut *em);
    if m >= pk.n().as_ref() {
        zeroize_with_fence(&mut m);
        return Err(CoreError::KeyWrapFailed);
    }

    let mut c = rsa_encrypt(pk, &m).map_err(|_| CoreError::KeyWrapFailed)?;
    zeroize_with_fence(&mut m);
    let out = boxed_uint_to_fixed_be(&c, k).map_err(|_| CoreError::KeyWrapFailed)?;
    zeroize_with_fence(&mut c);
    Ok(out)
}

pub fn rsa_oaep_sha256_encrypt(
    pk: &RsaPublicKey,
    msg: &[u8],
    label: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let mut seed = Zeroizing::new([0u8; OAEP_SHA256_HLEN]);
    fill_random(&mut *seed)?;
    let res = rsa_oaep_sha256_encrypt_with_seed(pk, msg, label, &seed);
    zeroize_with_fence(&mut *seed);
    res
}

pub fn rsa_oaep_sha256_decrypt(
    sk: &RsaPrivateKey,
    ciphertext: &[u8],
    label: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let k = sk.size();
    if ciphertext.len() != k || k < 2 * OAEP_SHA256_HLEN + 2 {
        return Err(CoreError::KeyUnwrapFailed);
    }

    let precision = sk.n_bits_precision();
    let c =
        BoxedUint::from_be_slice(ciphertext, precision).map_err(|_| CoreError::KeyUnwrapFailed)?;
    if c >= sk.n().as_ref() {
        return Err(CoreError::KeyUnwrapFailed);
    }

    let mut rng = CoreRng;
    let mut m =
        rsa_decrypt_and_check(sk, Some(&mut rng), &c).map_err(|_| CoreError::KeyUnwrapFailed)?;
    let mut em =
        Zeroizing::new(boxed_uint_to_fixed_be(&m, k).map_err(|_| CoreError::KeyUnwrapFailed)?);
    zeroize_with_fence(&mut m);

    let db_len = k - OAEP_SHA256_HLEN - 1;
    let y = em[0];
    let masked_seed = &em[1..1 + OAEP_SHA256_HLEN];
    let masked_db = &em[1 + OAEP_SHA256_HLEN..];

    let mut seed_mask = Zeroizing::new(mgf1_sha256(masked_db, OAEP_SHA256_HLEN));
    let mut seed = Zeroizing::new([0u8; OAEP_SHA256_HLEN]);
    for i in 0..OAEP_SHA256_HLEN {
        seed[i] = masked_seed[i] ^ seed_mask[i];
    }

    let mut db_mask = Zeroizing::new(mgf1_sha256(&*seed, db_len));
    let mut db = Zeroizing::new(vec![0u8; db_len]);
    for i in 0..db_len {
        db[i] = masked_db[i] ^ db_mask[i];
    }

    zeroize_with_fence(&mut *seed_mask);
    zeroize_with_fence(&mut *seed);
    zeroize_with_fence(&mut *db_mask);
    zeroize_with_fence(&mut *em);

    let l_hash = Sha256::digest(label);
    let l_hash_ok = db[0..OAEP_SHA256_HLEN].ct_eq(l_hash.as_slice());
    let y_ok = y.ct_eq(&0u8);

    let mut looking_for_index = subtle::Choice::from(1u8);
    let mut one_index: u32 = 0;
    let mut invalid_delimiter = subtle::Choice::from(0u8);
    for (offset, &byte) in db[OAEP_SHA256_HLEN..].iter().enumerate() {
        let equals_0 = byte.ct_eq(&0u8);
        let equals_1 = byte.ct_eq(&1u8);
        let found_one = looking_for_index & equals_1;
        let found_bad = looking_for_index & (!equals_0) & (!equals_1);
        let candidate_idx = (OAEP_SHA256_HLEN + offset) as u32;
        subtle::ConditionallySelectable::conditional_assign(
            &mut one_index,
            &candidate_idx,
            found_one,
        );
        invalid_delimiter |= found_bad;
        looking_for_index &= equals_0;
    }

    let one_index = one_index as usize;
    let delimiter_found = !looking_for_index;
    let delimiter_clean = !invalid_delimiter;
    let all_ok = y_ok & l_hash_ok & delimiter_found & delimiter_clean;

    if !bool::from(all_ok) {
        zeroize_with_fence(&mut *db);
        return Err(CoreError::KeyUnwrapFailed);
    }

    let out = Zeroizing::new(db[one_index + 1..].to_vec());
    zeroize_with_fence(&mut *db);
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaEdgeSealOutput {
    pub encrypted_key: Vec<u8>,
    pub iv: [u8; 12],
    pub ciphertext: Vec<u8>,
    pub tag: [u8; AEAD_TAG_LEN],
}

pub fn seal_mailbox_rsa_v2(
    pk: &RsaPublicKey,
    padded_payload_bytes: &[u8],
    aad: &[u8],
) -> Result<RsaEdgeSealOutput, CoreError> {
    let mut content_key = Zeroizing::new([0u8; 32]);
    fill_random(&mut *content_key)?;
    let mut iv = [0u8; 12];
    fill_random(&mut iv)?;

    let cipher = Aes256Gcm::new_from_slice(&*content_key).map_err(|_| CoreError::AeadSealFailed)?;
    let ct_and_tag = cipher
        .encrypt(
            (&iv).into(),
            AesPayload {
                msg: padded_payload_bytes,
                aad,
            },
        )
        .map_err(|_| {
            zeroize_with_fence(&mut *content_key);
            CoreError::AeadSealFailed
        })?;

    let wrap_res = rsa_oaep_sha256_encrypt(pk, &*content_key, b"");
    zeroize_with_fence(&mut *content_key);
    let encrypted_key = wrap_res?;

    if ct_and_tag.len() < AEAD_TAG_LEN {
        return Err(CoreError::AeadSealFailed);
    }
    let ct_only_len = ct_and_tag.len() - AEAD_TAG_LEN;
    let ciphertext = ct_and_tag[..ct_only_len].to_vec();
    let mut tag = [0u8; AEAD_TAG_LEN];
    tag.copy_from_slice(&ct_and_tag[ct_only_len..]);

    Ok(RsaEdgeSealOutput {
        encrypted_key,
        iv,
        ciphertext,
        tag,
    })
}

pub fn unseal_mailbox_rsa_v2(
    sk: &RsaPrivateKey,
    encrypted_key: &[u8],
    iv: &[u8; 12],
    ciphertext: &[u8],
    tag: &[u8; AEAD_TAG_LEN],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let mut content_key_vec = rsa_oaep_sha256_decrypt(sk, encrypted_key, b"")?;
    if content_key_vec.len() != 32 {
        zeroize_with_fence(&mut *content_key_vec);
        return Err(CoreError::KeyUnwrapFailed);
    }

    let cipher =
        Aes256Gcm::new_from_slice(&content_key_vec).map_err(|_| CoreError::AeadOpenFailed)?;
    zeroize_with_fence(&mut *content_key_vec);

    let mut ct_and_tag = Vec::with_capacity(ciphertext.len() + AEAD_TAG_LEN);
    ct_and_tag.extend_from_slice(ciphertext);
    ct_and_tag.extend_from_slice(tag);

    let plain = cipher
        .decrypt(
            iv.into(),
            AesPayload {
                msg: &ct_and_tag,
                aad,
            },
        )
        .map_err(|_| CoreError::AeadOpenFailed)?;
    Ok(Zeroizing::new(plain))
}

pub struct OutboundEphemeralSealKey {
    xwing: XWingSecretKey,
    key_id: String,
    ed25519_seed: Zeroizing<[u8; 32]>,
    ed25519_pub: [u8; 32],
    signature: [u8; 64],
    xwing_signature: [u8; 64],
    bundle_signature: [u8; 64],
}

impl Drop for OutboundEphemeralSealKey {
    fn drop(&mut self) {
        zeroize_with_fence(&mut *self.ed25519_seed);
    }
}

impl fmt::Debug for OutboundEphemeralSealKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutboundEphemeralSealKey")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundSealedRecipientBytes {
    pub key_id: String,
    pub epk_x25519: [u8; X25519_KEY_LEN],
    pub nonce: [u8; XCHACHA_NONCE_LEN],
    pub ciphertext: [u8; 32],
    pub tag: [u8; AEAD_TAG_LEN],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundXWingSealedRecipientBytes {
    pub key_id: String,
    pub ct_xwing: [u8; XWING_CIPHERTEXT_LEN],
    pub nonce: [u8; XCHACHA_NONCE_LEN],
    pub ciphertext: [u8; 32],
    pub tag: [u8; AEAD_TAG_LEN],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundSealedEnvelopeBytes {
    pub recipients: Vec<OutboundSealedRecipientBytes>,
    pub payload_nonce: [u8; XCHACHA_NONCE_LEN],
    pub ciphertext: Vec<u8>,
    pub tag: [u8; AEAD_TAG_LEN],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundXWingSealedEnvelopeBytes {
    pub recipients: Vec<OutboundXWingSealedRecipientBytes>,
    pub payload_nonce: [u8; XCHACHA_NONCE_LEN],
    pub ciphertext: Vec<u8>,
    pub tag: [u8; AEAD_TAG_LEN],
}

const OUTBOUND_WRAP_SALT: &[u8] = b"elektrine-mta-outbound-salt-v1";
const OUTBOUND_WRAP_INFO_PREFIX: &[u8] = b"elektrine-mta-outbound-wrap-v1|";
const OUTBOUND_WRAP_AAD_PREFIX: &[u8] = b"elektrine-mta-outbound-dek-v1|";
const OUTBOUND_PAYLOAD_AAD: &[u8] = b"elektrine-mta-outbound-payload-v1";

const OUTBOUND_XWING_WRAP_SALT: &[u8] = b"elektrine-mta-outbound-xwing-salt-v2";
const OUTBOUND_XWING_WRAP_INFO_PREFIX: &[u8] = b"elektrine-mta-outbound-xwing-wrap-v2|";
const OUTBOUND_XWING_WRAP_AAD_PREFIX: &[u8] = b"elektrine-mta-outbound-xwing-dek-v2|";
const OUTBOUND_XWING_PAYLOAD_AAD: &[u8] = b"elektrine-mta-outbound-payload-v2";

const OUTBOUND_SEAL_KEY_SIG_PREFIX: &[u8] = b"elektrine-mta-seal-key-v1|";
const OUTBOUND_SEAL_KEY_ALG: &str = "X25519-XChaCha20-Poly1305";

const OUTBOUND_XWING_SEAL_KEY_SIG_PREFIX: &[u8] = b"elektrine-mta-seal-key-xwing-v2|";
pub const OUTBOUND_XWING_SEAL_KEY_ALG: &str = "X-Wing-XChaCha20-Poly1305";
const OUTBOUND_BUNDLE_SEAL_KEY_SIG_PREFIX: &[u8] = b"elektrine-mta-seal-key-bundle-v2|";

pub(crate) fn build_outbound_seal_key_transcript(
    key_id: &str,
    algorithm: &str,
    public_key: &[u8; X25519_KEY_LEN],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(
        OUTBOUND_SEAL_KEY_SIG_PREFIX.len()
            + key_id.len()
            + 1
            + algorithm.len()
            + 1
            + X25519_KEY_LEN,
    );
    msg.extend_from_slice(OUTBOUND_SEAL_KEY_SIG_PREFIX);
    msg.extend_from_slice(key_id.as_bytes());
    msg.push(b'|');
    msg.extend_from_slice(algorithm.as_bytes());
    msg.push(b'|');
    msg.extend_from_slice(public_key);
    msg
}

pub(crate) fn build_outbound_xwing_seal_key_transcript(
    key_id: &str,
    algorithm: &str,
    xwing_public_key: &[u8; XWING_PUBLIC_KEY_LEN],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(
        OUTBOUND_XWING_SEAL_KEY_SIG_PREFIX.len()
            + key_id.len()
            + 1
            + algorithm.len()
            + 1
            + XWING_PUBLIC_KEY_LEN,
    );
    msg.extend_from_slice(OUTBOUND_XWING_SEAL_KEY_SIG_PREFIX);
    msg.extend_from_slice(key_id.as_bytes());
    msg.push(b'|');
    msg.extend_from_slice(algorithm.as_bytes());
    msg.push(b'|');
    msg.extend_from_slice(xwing_public_key);
    msg
}

pub(crate) fn build_outbound_bundle_seal_key_transcript(
    key_id: &str,
    algorithm: &str,
    public_key: &[u8; X25519_KEY_LEN],
    xwing_algorithm: &str,
    xwing_public_key: &[u8; XWING_PUBLIC_KEY_LEN],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(
        OUTBOUND_BUNDLE_SEAL_KEY_SIG_PREFIX.len()
            + key_id.len()
            + 1
            + algorithm.len()
            + 1
            + X25519_KEY_LEN
            + 1
            + xwing_algorithm.len()
            + 1
            + XWING_PUBLIC_KEY_LEN,
    );
    msg.extend_from_slice(OUTBOUND_BUNDLE_SEAL_KEY_SIG_PREFIX);
    msg.extend_from_slice(key_id.as_bytes());
    msg.push(b'|');
    msg.extend_from_slice(algorithm.as_bytes());
    msg.push(b'|');
    msg.extend_from_slice(public_key);
    msg.push(b'|');
    msg.extend_from_slice(xwing_algorithm.as_bytes());
    msg.push(b'|');
    msg.extend_from_slice(xwing_public_key);
    msg
}

pub fn verify_outbound_bundle_seal_key_descriptor(
    key_id: &str,
    algorithm: &str,
    public_key: &[u8; X25519_KEY_LEN],
    xwing_algorithm: &str,
    xwing_public_key: &[u8; XWING_PUBLIC_KEY_LEN],
    ed25519_pub: &[u8; 32],
    bundle_signature: &[u8; 64],
) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(ed25519_pub) else {
        return false;
    };
    let sig = EdSignature::from_bytes(bundle_signature);
    let transcript = build_outbound_bundle_seal_key_transcript(
        key_id,
        algorithm,
        public_key,
        xwing_algorithm,
        xwing_public_key,
    );
    vk.verify_strict(&transcript, &sig).is_ok()
}

pub fn verify_outbound_seal_key_descriptor(
    key_id: &str,
    algorithm: &str,
    public_key: &[u8; X25519_KEY_LEN],
    ed25519_pub: &[u8; 32],
    signature: &[u8; 64],
) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(ed25519_pub) else {
        return false;
    };
    let sig = EdSignature::from_bytes(signature);
    let transcript = build_outbound_seal_key_transcript(key_id, algorithm, public_key);
    vk.verify_strict(&transcript, &sig).is_ok()
}

pub fn verify_outbound_xwing_seal_key_descriptor(
    key_id: &str,
    algorithm: &str,
    xwing_public_key: &[u8; XWING_PUBLIC_KEY_LEN],
    ed25519_pub: &[u8; 32],
    signature: &[u8; 64],
) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(ed25519_pub) else {
        return false;
    };
    let sig = EdSignature::from_bytes(signature);
    let transcript = build_outbound_xwing_seal_key_transcript(key_id, algorithm, xwing_public_key);
    vk.verify_strict(&transcript, &sig).is_ok()
}

impl OutboundEphemeralSealKey {
    pub fn generate() -> Result<Self, CoreError> {
        let mut ed_seed = Zeroizing::new([0u8; 32]);
        fill_random(&mut *ed_seed)?;
        Self::generate_with_identity_seed(ed_seed)
    }

    pub fn generate_with_identity_seed(
        ed25519_seed: Zeroizing<[u8; 32]>,
    ) -> Result<Self, CoreError> {
        let xwing = XWingSecretKey::generate()?;
        Ok(Self::from_xwing_and_identity_seed(xwing, ed25519_seed))
    }

    pub fn from_secret_bytes(secret: Zeroizing<[u8; X25519_KEY_LEN]>) -> Self {
        let derived_id_seed =
            blake3::derive_key("elektrine-mta-seal-key-ed25519-fallback-v1", &*secret);
        Self::from_secret_and_identity_seed(secret, Zeroizing::new(derived_id_seed))
    }

    pub fn from_secret_and_identity_seed(
        secret: Zeroizing<[u8; X25519_KEY_LEN]>,
        ed25519_seed: Zeroizing<[u8; 32]>,
    ) -> Self {
        let mut mlkem_seed = Zeroizing::new([0u8; 64]);
        let mut hasher =
            blake3::Hasher::new_derive_key("elektrine-mta-outbound-xwing-mlkem-seed-v2");
        hasher.update(&*secret);
        hasher.finalize_xof().fill(&mut *mlkem_seed);
        let xwing = XWingSecretKey::from_components(mlkem_seed, secret);
        Self::from_xwing_and_identity_seed(xwing, ed25519_seed)
    }

    pub(crate) fn from_xwing_and_identity_seed(
        xwing: XWingSecretKey,
        ed25519_seed: Zeroizing<[u8; 32]>,
    ) -> Self {
        let public_key = *xwing.x25519_public_key_bytes();
        let digest = blake3::hash(&public_key);
        let key_id = format!("mta_eph_{}", HEXLOWER.encode(&digest.as_bytes()[..8]));

        let signer = SigningKey::from_bytes(&ed25519_seed);
        let ed25519_pub = signer.verifying_key().to_bytes();
        let transcript =
            build_outbound_seal_key_transcript(&key_id, OUTBOUND_SEAL_KEY_ALG, &public_key);
        let signature = signer.sign(&transcript).to_bytes();

        let xwing_transcript = build_outbound_xwing_seal_key_transcript(
            &key_id,
            OUTBOUND_XWING_SEAL_KEY_ALG,
            xwing.public_key_bytes(),
        );
        let xwing_signature = signer.sign(&xwing_transcript).to_bytes();

        let bundle_transcript = build_outbound_bundle_seal_key_transcript(
            &key_id,
            OUTBOUND_SEAL_KEY_ALG,
            &public_key,
            OUTBOUND_XWING_SEAL_KEY_ALG,
            xwing.public_key_bytes(),
        );
        let bundle_signature = signer.sign(&bundle_transcript).to_bytes();

        Self {
            xwing,
            key_id,
            ed25519_seed,
            ed25519_pub,
            signature,
            xwing_signature,
            bundle_signature,
        }
    }

    #[inline]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    #[inline]
    pub fn public_key_bytes(&self) -> &[u8; X25519_KEY_LEN] {
        self.xwing.x25519_public_key_bytes()
    }

    #[inline]
    pub fn public_key_base64(&self) -> String {
        BASE64.encode(self.xwing.x25519_public_key_bytes())
    }

    #[inline]
    pub const fn xwing_public_key_bytes(&self) -> &[u8; XWING_PUBLIC_KEY_LEN] {
        self.xwing.public_key_bytes()
    }

    #[inline]
    pub fn xwing_public_key_base64(&self) -> String {
        BASE64.encode(self.xwing.public_key_bytes())
    }

    #[inline]
    pub const fn ed25519_public_key_bytes(&self) -> &[u8; 32] {
        &self.ed25519_pub
    }

    #[inline]
    pub const fn signature_bytes(&self) -> &[u8; 64] {
        &self.signature
    }

    #[inline]
    pub const fn xwing_signature_bytes(&self) -> &[u8; 64] {
        &self.xwing_signature
    }

    #[inline]
    pub const fn bundle_signature_bytes(&self) -> &[u8; 64] {
        &self.bundle_signature
    }

    pub fn unseal_payload(
        &self,
        recipient: &OutboundSealedRecipientBytes,
        payload_nonce: &[u8; XCHACHA_NONCE_LEN],
        payload_ciphertext: &[u8],
        payload_tag: &[u8; AEAD_TAG_LEN],
    ) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        if recipient.key_id != self.key_id {
            return Err(CoreError::KeyUnwrapFailed);
        }

        let sk = X25519Secret::from(*self.xwing.x25519_secret_bytes());
        let epk = X25519PublicKey::from(recipient.epk_x25519);
        let ss = sk.diffie_hellman(&epk);
        let mut ss_bytes = *ss.as_bytes();
        if bool::from(ss_bytes.ct_eq(&[0u8; 32])) {
            zeroize_with_fence(&mut ss_bytes);
            return Err(CoreError::LowOrderSharedSecret);
        }

        let mut info = Vec::with_capacity(
            OUTBOUND_WRAP_INFO_PREFIX.len() + self.key_id.len() + 2 * X25519_KEY_LEN,
        );
        info.extend_from_slice(OUTBOUND_WRAP_INFO_PREFIX);
        info.extend_from_slice(self.key_id.as_bytes());
        info.extend_from_slice(&recipient.epk_x25519);
        info.extend_from_slice(self.xwing.x25519_public_key_bytes());

        let hk = Hkdf::<Sha256>::new(Some(OUTBOUND_WRAP_SALT), &ss_bytes);
        zeroize_with_fence(&mut ss_bytes);
        let mut wrap_key = Zeroizing::new([0u8; 32]);
        hk.expand(&info, &mut *wrap_key)
            .expect("32-byte HKDF-SHA256 output is always valid");
        zeroize_with_fence(&mut info);

        let mut aad_wrap = Vec::with_capacity(OUTBOUND_WRAP_AAD_PREFIX.len() + self.key_id.len());
        aad_wrap.extend_from_slice(OUTBOUND_WRAP_AAD_PREFIX);
        aad_wrap.extend_from_slice(self.key_id.as_bytes());

        let mut wrapped_dek = [0u8; 32 + AEAD_TAG_LEN];
        wrapped_dek[..32].copy_from_slice(&recipient.ciphertext);
        wrapped_dek[32..].copy_from_slice(&recipient.tag);

        let wrap_cipher = XChaCha20Poly1305::new((&*wrap_key).into());
        let dek_open = wrap_cipher.decrypt(
            (&recipient.nonce).into(),
            chacha20poly1305::aead::Payload {
                msg: &wrapped_dek,
                aad: &aad_wrap,
            },
        );
        zeroize_with_fence(&mut *wrap_key);
        zeroize_with_fence(&mut aad_wrap);

        let mut dek_vec = Zeroizing::new(dek_open.map_err(|_| CoreError::KeyUnwrapFailed)?);
        if dek_vec.len() != 32 {
            zeroize_with_fence(&mut *dek_vec);
            return Err(CoreError::KeyUnwrapFailed);
        }
        let mut dek = Zeroizing::new([0u8; 32]);
        dek.copy_from_slice(&dek_vec);
        zeroize_with_fence(&mut *dek_vec);

        let mut ct_and_tag = Vec::with_capacity(payload_ciphertext.len() + AEAD_TAG_LEN);
        ct_and_tag.extend_from_slice(payload_ciphertext);
        ct_and_tag.extend_from_slice(payload_tag);

        let payload_cipher = XChaCha20Poly1305::new((&*dek).into());
        let plain_res = payload_cipher.decrypt(
            payload_nonce.into(),
            chacha20poly1305::aead::Payload {
                msg: &ct_and_tag,
                aad: OUTBOUND_PAYLOAD_AAD,
            },
        );
        zeroize_with_fence(&mut *dek);

        let plain = plain_res.map_err(|_| CoreError::AeadOpenFailed)?;
        Ok(Zeroizing::new(plain))
    }

    pub fn unseal_xwing_payload(
        &self,
        recipient: &OutboundXWingSealedRecipientBytes,
        payload_nonce: &[u8; XCHACHA_NONCE_LEN],
        payload_ciphertext: &[u8],
        payload_tag: &[u8; AEAD_TAG_LEN],
    ) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        if recipient.key_id != self.key_id {
            return Err(CoreError::KeyUnwrapFailed);
        }

        let mut ss = self.xwing.decapsulate(&recipient.ct_xwing)?;

        let mut info =
            Vec::with_capacity(OUTBOUND_XWING_WRAP_INFO_PREFIX.len() + self.key_id.len());
        info.extend_from_slice(OUTBOUND_XWING_WRAP_INFO_PREFIX);
        info.extend_from_slice(self.key_id.as_bytes());

        let hk = Hkdf::<Sha256>::new(Some(OUTBOUND_XWING_WRAP_SALT), &*ss);
        zeroize_with_fence(&mut *ss);
        let mut wrap_key = Zeroizing::new([0u8; 32]);
        hk.expand(&info, &mut *wrap_key)
            .expect("32-byte HKDF-SHA256 output is always valid");
        zeroize_with_fence(&mut info);

        let mut aad_wrap =
            Vec::with_capacity(OUTBOUND_XWING_WRAP_AAD_PREFIX.len() + self.key_id.len());
        aad_wrap.extend_from_slice(OUTBOUND_XWING_WRAP_AAD_PREFIX);
        aad_wrap.extend_from_slice(self.key_id.as_bytes());

        let mut wrapped_dek = [0u8; 32 + AEAD_TAG_LEN];
        wrapped_dek[..32].copy_from_slice(&recipient.ciphertext);
        wrapped_dek[32..].copy_from_slice(&recipient.tag);

        let wrap_cipher = XChaCha20Poly1305::new((&*wrap_key).into());
        let dek_open = wrap_cipher.decrypt(
            (&recipient.nonce).into(),
            chacha20poly1305::aead::Payload {
                msg: &wrapped_dek,
                aad: &aad_wrap,
            },
        );
        zeroize_with_fence(&mut *wrap_key);
        zeroize_with_fence(&mut aad_wrap);

        let mut dek_vec = Zeroizing::new(dek_open.map_err(|_| CoreError::KeyUnwrapFailed)?);
        if dek_vec.len() != 32 {
            zeroize_with_fence(&mut *dek_vec);
            return Err(CoreError::KeyUnwrapFailed);
        }
        let mut dek = Zeroizing::new([0u8; 32]);
        dek.copy_from_slice(&dek_vec);
        zeroize_with_fence(&mut *dek_vec);

        let mut ct_and_tag = Vec::with_capacity(payload_ciphertext.len() + AEAD_TAG_LEN);
        ct_and_tag.extend_from_slice(payload_ciphertext);
        ct_and_tag.extend_from_slice(payload_tag);

        let payload_cipher = XChaCha20Poly1305::new((&*dek).into());
        let plain_res = payload_cipher.decrypt(
            payload_nonce.into(),
            chacha20poly1305::aead::Payload {
                msg: &ct_and_tag,
                aad: OUTBOUND_XWING_PAYLOAD_AAD,
            },
        );
        zeroize_with_fence(&mut *dek);

        let plain = plain_res.map_err(|_| CoreError::AeadOpenFailed)?;
        Ok(Zeroizing::new(plain))
    }
}

pub fn seal_outbound_xwing_payload_for_recipients(
    targets: &[(&str, [u8; XWING_PUBLIC_KEY_LEN])],
    plaintext: &[u8],
) -> Result<OutboundXWingSealedEnvelopeBytes, CoreError> {
    if targets.is_empty() {
        return Err(CoreError::InvalidPublicKeyBundle);
    }

    let mut dek = Zeroizing::new([0u8; 32]);
    fill_random(&mut *dek)?;
    let mut payload_nonce = [0u8; XCHACHA_NONCE_LEN];
    fill_random(&mut payload_nonce)?;

    let payload_cipher = XChaCha20Poly1305::new((&*dek).into());
    let ct_and_tag = payload_cipher
        .encrypt(
            (&payload_nonce).into(),
            chacha20poly1305::aead::Payload {
                msg: plaintext,
                aad: OUTBOUND_XWING_PAYLOAD_AAD,
            },
        )
        .map_err(|_| {
            zeroize_with_fence(&mut *dek);
            CoreError::AeadSealFailed
        })?;

    let ct_only_len = ct_and_tag.len() - AEAD_TAG_LEN;
    let ciphertext = ct_and_tag[..ct_only_len].to_vec();
    let mut tag = [0u8; AEAD_TAG_LEN];
    tag.copy_from_slice(&ct_and_tag[ct_only_len..]);

    let mut recipients = Vec::with_capacity(targets.len());
    for &(key_id, ref target_xwing_pub) in targets {
        let (ct_xwing, mut ss) = match xwing_encapsulate(target_xwing_pub) {
            Ok(pair) => pair,
            Err(err) => {
                zeroize_with_fence(&mut *dek);
                return Err(err);
            }
        };

        let mut info = Vec::with_capacity(OUTBOUND_XWING_WRAP_INFO_PREFIX.len() + key_id.len());
        info.extend_from_slice(OUTBOUND_XWING_WRAP_INFO_PREFIX);
        info.extend_from_slice(key_id.as_bytes());

        let hk = Hkdf::<Sha256>::new(Some(OUTBOUND_XWING_WRAP_SALT), &*ss);
        zeroize_with_fence(&mut *ss);
        let mut wrap_key = Zeroizing::new([0u8; 32]);
        hk.expand(&info, &mut *wrap_key)
            .expect("32-byte HKDF-SHA256 output is always valid");
        zeroize_with_fence(&mut info);

        let mut wrap_nonce = [0u8; XCHACHA_NONCE_LEN];
        if let Err(err) = fill_random(&mut wrap_nonce) {
            zeroize_with_fence(&mut *wrap_key);
            zeroize_with_fence(&mut *dek);
            return Err(err);
        }

        let mut aad_wrap = Vec::with_capacity(OUTBOUND_XWING_WRAP_AAD_PREFIX.len() + key_id.len());
        aad_wrap.extend_from_slice(OUTBOUND_XWING_WRAP_AAD_PREFIX);
        aad_wrap.extend_from_slice(key_id.as_bytes());

        let wrap_cipher = XChaCha20Poly1305::new((&*wrap_key).into());
        let wrapped_res = wrap_cipher.encrypt(
            (&wrap_nonce).into(),
            chacha20poly1305::aead::Payload {
                msg: &*dek,
                aad: &aad_wrap,
            },
        );
        zeroize_with_fence(&mut *wrap_key);
        zeroize_with_fence(&mut aad_wrap);

        let wrapped = match wrapped_res {
            Ok(w) => w,
            Err(_) => {
                zeroize_with_fence(&mut *dek);
                return Err(CoreError::KeyWrapFailed);
            }
        };

        let mut rcpt_ct = [0u8; 32];
        rcpt_ct.copy_from_slice(&wrapped[..32]);
        let mut rcpt_tag = [0u8; AEAD_TAG_LEN];
        rcpt_tag.copy_from_slice(&wrapped[32..32 + AEAD_TAG_LEN]);

        recipients.push(OutboundXWingSealedRecipientBytes {
            key_id: key_id.to_string(),
            ct_xwing,
            nonce: wrap_nonce,
            ciphertext: rcpt_ct,
            tag: rcpt_tag,
        });
    }

    zeroize_with_fence(&mut *dek);
    Ok(OutboundXWingSealedEnvelopeBytes {
        recipients,
        payload_nonce,
        ciphertext,
        tag,
    })
}

pub fn seal_outbound_payload_for_recipients(
    targets: &[(&str, [u8; X25519_KEY_LEN])],
    plaintext: &[u8],
) -> Result<OutboundSealedEnvelopeBytes, CoreError> {
    if targets.is_empty() {
        return Err(CoreError::InvalidPublicKeyBundle);
    }

    let mut dek = Zeroizing::new([0u8; 32]);
    fill_random(&mut *dek)?;
    let mut payload_nonce = [0u8; XCHACHA_NONCE_LEN];
    fill_random(&mut payload_nonce)?;

    let payload_cipher = XChaCha20Poly1305::new((&*dek).into());
    let ct_and_tag = payload_cipher
        .encrypt(
            (&payload_nonce).into(),
            chacha20poly1305::aead::Payload {
                msg: plaintext,
                aad: OUTBOUND_PAYLOAD_AAD,
            },
        )
        .map_err(|_| {
            zeroize_with_fence(&mut *dek);
            CoreError::AeadSealFailed
        })?;

    let ct_only_len = ct_and_tag.len() - AEAD_TAG_LEN;
    let ciphertext = ct_and_tag[..ct_only_len].to_vec();
    let mut tag = [0u8; AEAD_TAG_LEN];
    tag.copy_from_slice(&ct_and_tag[ct_only_len..]);

    let mut recipients = Vec::with_capacity(targets.len());
    for &(key_id, target_pub) in targets {
        let mut esk_bytes = [0u8; 32];
        if let Err(err) = fill_random(&mut esk_bytes) {
            zeroize_with_fence(&mut *dek);
            return Err(err);
        }
        let esk = X25519Secret::from(esk_bytes);
        zeroize_with_fence(&mut esk_bytes);
        let epk = X25519PublicKey::from(&esk);
        let epk_bytes = *epk.as_bytes();

        let recipient_pk = X25519PublicKey::from(target_pub);
        let ss = esk.diffie_hellman(&recipient_pk);
        let mut ss_bytes = *ss.as_bytes();
        if bool::from(ss_bytes.ct_eq(&[0u8; 32])) {
            zeroize_with_fence(&mut ss_bytes);
            zeroize_with_fence(&mut *dek);
            return Err(CoreError::LowOrderSharedSecret);
        }

        let mut info =
            Vec::with_capacity(OUTBOUND_WRAP_INFO_PREFIX.len() + key_id.len() + 2 * X25519_KEY_LEN);
        info.extend_from_slice(OUTBOUND_WRAP_INFO_PREFIX);
        info.extend_from_slice(key_id.as_bytes());
        info.extend_from_slice(&epk_bytes);
        info.extend_from_slice(&target_pub);

        let hk = Hkdf::<Sha256>::new(Some(OUTBOUND_WRAP_SALT), &ss_bytes);
        zeroize_with_fence(&mut ss_bytes);
        let mut wrap_key = Zeroizing::new([0u8; 32]);
        hk.expand(&info, &mut *wrap_key)
            .expect("32-byte HKDF-SHA256 output is always valid");
        zeroize_with_fence(&mut info);

        let mut wrap_nonce = [0u8; XCHACHA_NONCE_LEN];
        if let Err(err) = fill_random(&mut wrap_nonce) {
            zeroize_with_fence(&mut *wrap_key);
            zeroize_with_fence(&mut *dek);
            return Err(err);
        }

        let mut aad_wrap = Vec::with_capacity(OUTBOUND_WRAP_AAD_PREFIX.len() + key_id.len());
        aad_wrap.extend_from_slice(OUTBOUND_WRAP_AAD_PREFIX);
        aad_wrap.extend_from_slice(key_id.as_bytes());

        let wrap_cipher = XChaCha20Poly1305::new((&*wrap_key).into());
        let wrapped_res = wrap_cipher.encrypt(
            (&wrap_nonce).into(),
            chacha20poly1305::aead::Payload {
                msg: &*dek,
                aad: &aad_wrap,
            },
        );
        zeroize_with_fence(&mut *wrap_key);
        zeroize_with_fence(&mut aad_wrap);

        let wrapped = match wrapped_res {
            Ok(w) => w,
            Err(_) => {
                zeroize_with_fence(&mut *dek);
                return Err(CoreError::KeyWrapFailed);
            }
        };

        let mut dek_ct = [0u8; 32];
        dek_ct.copy_from_slice(&wrapped[..32]);
        let mut dek_tag = [0u8; AEAD_TAG_LEN];
        dek_tag.copy_from_slice(&wrapped[32..]);

        recipients.push(OutboundSealedRecipientBytes {
            key_id: key_id.to_string(),
            epk_x25519: epk_bytes,
            nonce: wrap_nonce,
            ciphertext: dek_ct,
            tag: dek_tag,
        });
    }

    zeroize_with_fence(&mut *dek);

    Ok(OutboundSealedEnvelopeBytes {
        recipients,
        payload_nonce,
        ciphertext,
        tag,
    })
}
