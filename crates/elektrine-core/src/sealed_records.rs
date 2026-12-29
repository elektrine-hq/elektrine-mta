//! Sealed-Record Split-MX (`split_mx_sealed_records_v1`): zero-GC body delivery
//! for Split-MX 2PC-TLS 1.3 inbound mail (supports 25 MiB+ attachments at native speed).
//!
//! Instead of running Half-Gates Yao Garbled Circuits over every 16-byte AES block
//! of a multi-megabyte email body (~13,500x bandwidth expansion), `mx-1` and `mx-2`
//! only run 2PC on the tiny TLS 1.3 handshake + SMTP envelope (~200 bytes) and the
//! final 32-byte `\r\n.\r\n` EOD check. The raw TLS 1.3 `AES-128-GCM` records are
//! stored untouched, while `mx-1` seals its 16-byte `client_app_key_a` share and
//! `mx-2` seals its 16-byte `client_app_key_b` share directly to the recipient's
//! `X25519 + ML-KEM-768` mailbox public key.
//!
//! Security invariant: the SMTP session is closed immediately after 1 `DATA`
//! transaction so `client_app_key` never spans two different emails.

use alloc::string::String;
use alloc::vec::Vec;

use aes_gcm::aead::{Aead as AesAead, Payload as AesPayload};
use aes_gcm::{Aes128Gcm, KeyInit as AesKeyInit};
use data_encoding::BASE64;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::edge_seal::{seal_mailbox_hybrid_v4_blob, unseal_mailbox_hybrid_v4};
use crate::hybrid::HybridSecretKeyBundle;
use crate::vault::KeyEpoch;
use crate::{CoreError, MLKEM768_EK_LEN, X25519_KEY_LEN, zeroize_with_fence};

pub const SPLIT_MX_SEALED_RECORDS_VERSION: u8 = 1;
pub const SPLIT_MX_SEALED_RECORDS_CIPHER_SUITE: &str = "TLS_AES_128_GCM_SHA256";
pub const SPLIT_MX_KEY_SHARE_A_KIND: &str = "split_mx_key_share_a_v1";
pub const SPLIT_MX_KEY_SHARE_B_KIND: &str = "split_mx_key_share_b_v1";
pub const SPLIT_MX_KEY_SHARE_PAD_FLOOR: usize = 2048;
pub const MAX_SEALED_TLS13_RECORDS: usize = 4096;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SealedTls13Record {
    /// 5-byte RFC 8446 TLS record header (`0x17 0x03 0x03 len_hi len_lo`), base64.
    pub aad_b64: String,
    /// Raw encrypted record payload (`ciphertext || 16-byte AES-128-GCM tag`), base64.
    pub body_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SplitMxSealedRecordsV1 {
    pub version: u8,
    pub cipher_suite: String,
    pub client_app_iv_b64: String,
    pub start_seq: u64,
    pub sealed_key_a_b64: String,
    pub sealed_key_b_b64: String,
    pub records: Vec<SealedTls13Record>,
}

/// Seals a 16-byte Split-MX `client_app_key` XOR share directly to the recipient's
/// Hybrid PQ V4 (`X25519 + ML-KEM-768`) mailbox public key.
pub fn seal_split_mx_key_share_v4(
    epoch: KeyEpoch,
    x25519_pk: &[u8; X25519_KEY_LEN],
    mlkem768_ek: &[u8; MLKEM768_EK_LEN],
    key_share_16: &[u8; 16],
    is_primary_share: bool,
) -> Result<String, CoreError> {
    let kind = if is_primary_share {
        SPLIT_MX_KEY_SHARE_A_KIND
    } else {
        SPLIT_MX_KEY_SHARE_B_KIND
    };
    let sealed = seal_mailbox_hybrid_v4_blob(
        epoch,
        x25519_pk,
        mlkem768_ek,
        key_share_16,
        kind,
        SPLIT_MX_KEY_SHARE_PAD_FLOOR,
    )?;
    Ok(BASE64.encode(&sealed.blob))
}

pub fn compute_tls13_record_nonce(iv: &[u8; 12], seq: u64) -> [u8; 12] {
    let mut nonce = *iv;
    let seq_bytes = seq.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= seq_bytes[i];
    }
    nonce
}

/// Strips the trailing SMTP `\r\n.\r\n` end-of-data sentinel and performs
/// RFC 5321 Section 4.5.2 dot-unstuffing (`\r\n..` -> `\r\n.`).
pub fn unstuff_smtp_data_stream(raw: &[u8]) -> Result<Vec<u8>, CoreError> {
    let body = if let Some(stripped) = raw.strip_suffix(b"\r\n.\r\n") {
        stripped
    } else if raw == b".\r\n" {
        b""
    } else {
        return Err(CoreError::MalformedEnvelope);
    };

    let mut out = Vec::with_capacity(body.len());
    let mut at_line_start = true;
    let mut i = 0;
    while i < body.len() {
        if at_line_start && body[i] == b'.' && i + 1 < body.len() && body[i + 1] == b'.' {
            out.push(b'.');
            i += 2;
            at_line_start = false;
            continue;
        }
        let b = body[i];
        out.push(b);
        at_line_start = b == b'\n';
        i += 1;
    }
    Ok(out)
}

/// Recipient-side unwrapper for `SplitMxSealedRecordsV1`:
/// 1. Unseals `key_a` and `key_b` with the recipient's `HybridSecretKeyBundle`.
/// 2. Reconstructs `client_app_key = key_a XOR key_b` in locked/zeroized memory.
/// 3. Authenticates and decrypts every raw TLS 1.3 `AES-128-GCM` record in order.
/// 4. Strips RFC 8446 trailing zero padding + inner content type `0x17` and
///    unstuffs the SMTP `DATA` stream back into the exact RFC 822 message bytes.
pub fn unseal_split_mx_sealed_records_v1(
    secret: &HybridSecretKeyBundle,
    envelope: &SplitMxSealedRecordsV1,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if envelope.version != SPLIT_MX_SEALED_RECORDS_VERSION
        || envelope.cipher_suite != SPLIT_MX_SEALED_RECORDS_CIPHER_SUITE
        || envelope.records.is_empty()
        || envelope.records.len() > MAX_SEALED_TLS13_RECORDS
    {
        return Err(CoreError::MalformedEnvelope);
    }

    let iv_vec = BASE64
        .decode(envelope.client_app_iv_b64.trim().as_bytes())
        .map_err(|_| CoreError::MalformedEnvelope)?;
    if iv_vec.len() != 12 {
        return Err(CoreError::MalformedEnvelope);
    }
    let mut iv = [0u8; 12];
    iv.copy_from_slice(&iv_vec);

    let blob_a = BASE64
        .decode(envelope.sealed_key_a_b64.trim().as_bytes())
        .map_err(|_| CoreError::MalformedEnvelope)?;
    let blob_b = BASE64
        .decode(envelope.sealed_key_b_b64.trim().as_bytes())
        .map_err(|_| CoreError::MalformedEnvelope)?;

    let share_a = unseal_mailbox_hybrid_v4(secret, &blob_a, SPLIT_MX_KEY_SHARE_A_KIND)?;
    let share_b = unseal_mailbox_hybrid_v4(secret, &blob_b, SPLIT_MX_KEY_SHARE_B_KIND)?;
    if share_a.len() != 16 || share_b.len() != 16 {
        return Err(CoreError::MalformedEnvelope);
    }

    let mut key = Zeroizing::new([0u8; 16]);
    for i in 0..16 {
        key[i] = share_a[i] ^ share_b[i];
    }

    let cipher = Aes128Gcm::new((&*key).into());
    let mut smtp_stream = Zeroizing::new(Vec::new());

    for (idx, rec) in envelope.records.iter().enumerate() {
        let seq = envelope
            .start_seq
            .checked_add(idx as u64)
            .ok_or(CoreError::MalformedEnvelope)?;
        let aad = BASE64
            .decode(rec.aad_b64.trim().as_bytes())
            .map_err(|_| CoreError::MalformedEnvelope)?;
        let body = BASE64
            .decode(rec.body_b64.trim().as_bytes())
            .map_err(|_| CoreError::MalformedEnvelope)?;
        if aad.len() != 5 || aad[0] != 0x17 || body.len() < 17 {
            zeroize_with_fence(&mut *key);
            return Err(CoreError::MalformedEnvelope);
        }
        let declared_len = u16::from_be_bytes([aad[3], aad[4]]) as usize;
        if declared_len != body.len() {
            zeroize_with_fence(&mut *key);
            return Err(CoreError::MalformedEnvelope);
        }
        let nonce = compute_tls13_record_nonce(&iv, seq);
        let mut plain = cipher
            .decrypt(
                (&nonce).into(),
                AesPayload {
                    msg: &body,
                    aad: &aad,
                },
            )
            .map_err(|_| CoreError::AeadOpenFailed)?;

        // Strip RFC 8446 Section 5.4 trailing 0x00 padding bytes.
        let mut end = plain.len();
        while end > 0 && plain[end - 1] == 0 {
            end -= 1;
        }
        if end == 0 {
            zeroize_with_fence(&mut plain);
            zeroize_with_fence(&mut *key);
            return Err(CoreError::MalformedEnvelope);
        }
        let inner_type = plain[end - 1];
        if inner_type == 0x17 {
            smtp_stream.extend_from_slice(&plain[..end - 1]);
        }
        zeroize_with_fence(&mut plain);
    }

    zeroize_with_fence(&mut *key);
    let rfc822 = unstuff_smtp_data_stream(&smtp_stream)?;
    Ok(Zeroizing::new(rfc822))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use alloc::vec;
    use crate::fill_random;

    fn make_tls13_record(
        key: &[u8; 16],
        iv: &[u8; 12],
        seq: u64,
        app_data: &[u8],
        pad_zeros: usize,
    ) -> SealedTls13Record {
        let mut inner = Vec::with_capacity(app_data.len() + 1 + pad_zeros);
        inner.extend_from_slice(app_data);
        inner.push(0x17);
        inner.resize(inner.len() + pad_zeros, 0);

        let ct_len = (inner.len() + 16) as u16;
        let mut aad = [0x17, 0x03, 0x03, 0, 0];
        aad[3..5].copy_from_slice(&ct_len.to_be_bytes());

        let nonce = compute_tls13_record_nonce(iv, seq);
        let cipher = Aes128Gcm::new(key.into());
        let body = cipher
            .encrypt((&nonce).into(), AesPayload { msg: &inner, aad: &aad })
            .unwrap();
        SealedTls13Record {
            aad_b64: BASE64.encode(&aad),
            body_b64: BASE64.encode(&body),
        }
    }

    #[test]
    fn sealed_record_split_mx_roundtrips_512kib_attachment_and_rejects_tamper() {
        let epoch = KeyEpoch::new(1).unwrap();
        let mut x_sk = [0u8; 32];
        let mut mlkem_seed = [0u8; 64];
        fill_random(&mut x_sk).unwrap();
        fill_random(&mut mlkem_seed).unwrap();
        let sec_bundle =
            HybridSecretKeyBundle::from_raw_keys(epoch, &x_sk, &mlkem_seed).unwrap();
        let x25519_pk = *sec_bundle.x25519_public_key();
        let mlkem768_ek = *sec_bundle.mlkem768_encapsulation_key();

        let key_a = [0x3au8; 16];
        let key_b = [0xc5u8; 16];
        let mut full_key = [0u8; 16];
        for i in 0..16 {
            full_key[i] = key_a[i] ^ key_b[i];
        }
        let iv = [0x77u8; 12];

        // Build a 512 KiB email (4x larger than the old 128 KiB Yao GC limit!) with dot-stuffing.
        let mut expected_email = b"From: alice@gmail.com\r\nTo: bob@elektrine.com\r\nSubject: Big PDF\r\n\r\n.Leading dot line\r\n".to_vec();
        expected_email.extend(vec![b'A'; 512 * 1024]);

        let mut smtp_wire = b"From: alice@gmail.com\r\nTo: bob@elektrine.com\r\nSubject: Big PDF\r\n\r\n..Leading dot line\r\n".to_vec();
        smtp_wire.extend(vec![b'A'; 512 * 1024]);
        smtp_wire.extend_from_slice(b"\r\n.\r\n");

        let start_seq = 5u64;
        let mut records = Vec::new();
        for (i, chunk) in smtp_wire.chunks(16_000).enumerate() {
            records.push(make_tls13_record(&full_key, &iv, start_seq + i as u64, chunk, 7));
        }

        let sealed_a = seal_split_mx_key_share_v4(
            epoch,
            &x25519_pk,
            &mlkem768_ek,
            &key_a,
            true,
        )
        .unwrap();
        let sealed_b = seal_split_mx_key_share_v4(
            epoch,
            &x25519_pk,
            &mlkem768_ek,
            &key_b,
            false,
        )
        .unwrap();

        let env = SplitMxSealedRecordsV1 {
            version: SPLIT_MX_SEALED_RECORDS_VERSION,
            cipher_suite: SPLIT_MX_SEALED_RECORDS_CIPHER_SUITE.to_string(),
            client_app_iv_b64: BASE64.encode(&iv),
            start_seq,
            sealed_key_a_b64: sealed_a,
            sealed_key_b_b64: sealed_b,
            records,
        };

        let recovered = unseal_split_mx_sealed_records_v1(&sec_bundle, &env).unwrap();
        assert_eq!(&*recovered, &expected_email);

        // Tampering with a single ciphertext byte must fail AES-GCM auth!
        let mut tampered = env.clone();
        let mut body0 = BASE64.decode(tampered.records[0].body_b64.as_bytes()).unwrap();
        body0[0] ^= 0x01;
        tampered.records[0].body_b64 = BASE64.encode(&body0);
        assert!(unseal_split_mx_sealed_records_v1(&sec_bundle, &tampered).is_err());

        // Swapping key shares A and B must fail AAD kind binding!
        let mut swapped = env;
        core::mem::swap(&mut swapped.sealed_key_a_b64, &mut swapped.sealed_key_b_b64);
        assert!(unseal_split_mx_sealed_records_v1(&sec_bundle, &swapped).is_err());
    }
}
