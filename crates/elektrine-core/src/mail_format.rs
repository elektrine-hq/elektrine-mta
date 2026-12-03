use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use aes_gcm::aead::Aead;
use aes_siv::Aes256SivAead;
use chacha20poly1305::KeyInit;
use data_encoding::BASE32_NOPAD;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    CoreError, HYBRID_HEADER_MAX_PAYLOAD_LEN, vouchers::FrankingStamp, zeroize_with_fence,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
pub struct MailAuthResults {
    pub spf_pass: bool,
    pub dkim_pass: bool,
    pub dmarc_pass: bool,
    pub tls13_verified: bool,
    pub dane_or_mtasts_verified: bool,
    pub rspamd_score_milli: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
pub struct SealedMailHeader {
    pub from: String,
    pub to: String,
    pub delivered_to: String,
    pub subject: String,
    pub exact_timestamp_ms: i64,
    pub message_id: String,
    pub auth_results: MailAuthResults,
    pub franking_stamp: FrankingStamp,
    pub cas_master_seed: [u8; 32],
    pub cas_chunk_count: u32,
}

pub const SEALED_MAIL_HEADER_VERSION_V1: u8 = 0x01;

#[inline]
pub(crate) fn truncate_utf8_str(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

pub fn encode_sealed_mail_header(hdr: &SealedMailHeader) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let mut out = Zeroizing::new(Vec::with_capacity(760));

    pub(crate) fn push_lp_str(out: &mut Vec<u8>, s: &str, max_bytes: usize) {
        let clamped = truncate_utf8_str(s, max_bytes);
        let b = clamped.as_bytes();
        out.extend_from_slice(&(b.len() as u16).to_be_bytes());
        out.extend_from_slice(b);
    }

    out.push(SEALED_MAIL_HEADER_VERSION_V1);
    push_lp_str(&mut out, &hdr.from, 120);
    push_lp_str(&mut out, &hdr.to, 120);
    push_lp_str(&mut out, &hdr.delivered_to, 120);
    push_lp_str(&mut out, &hdr.subject, 180);
    out.extend_from_slice(&hdr.exact_timestamp_ms.to_be_bytes());
    push_lp_str(&mut out, &hdr.message_id, 96);

    let mut flags: u8 = 0;
    if hdr.auth_results.spf_pass {
        flags |= 1 << 0;
    }
    if hdr.auth_results.dkim_pass {
        flags |= 1 << 1;
    }
    if hdr.auth_results.dmarc_pass {
        flags |= 1 << 2;
    }
    if hdr.auth_results.tls13_verified {
        flags |= 1 << 3;
    }
    if hdr.auth_results.dane_or_mtasts_verified {
        flags |= 1 << 4;
    }
    out.push(flags);
    out.extend_from_slice(&hdr.auth_results.rspamd_score_milli.to_be_bytes());
    out.extend_from_slice(&hdr.franking_stamp.payload_blake3);
    out.extend_from_slice(&hdr.franking_stamp.server_hmac_sha256);
    out.extend_from_slice(&hdr.cas_master_seed);
    out.extend_from_slice(&hdr.cas_chunk_count.to_be_bytes());

    if out.len() > HYBRID_HEADER_MAX_PAYLOAD_LEN {
        let len = out.len();
        zeroize_with_fence(&mut *out);
        return Err(CoreError::PayloadTooLarge {
            len,
            max: HYBRID_HEADER_MAX_PAYLOAD_LEN,
        });
    }
    Ok(out)
}

pub fn decode_sealed_mail_header(bytes: &[u8]) -> Result<SealedMailHeader, CoreError> {
    if bytes.is_empty() || bytes[0] != SEALED_MAIL_HEADER_VERSION_V1 {
        return Err(CoreError::MalformedEnvelope);
    }
    let mut offset = 1usize;

    pub(crate) fn read_lp_str(
        bytes: &[u8],
        offset: &mut usize,
        max_bytes: usize,
    ) -> Result<String, CoreError> {
        if *offset + 2 > bytes.len() {
            return Err(CoreError::MalformedEnvelope);
        }
        let len = u16::from_be_bytes([bytes[*offset], bytes[*offset + 1]]) as usize;
        *offset += 2;
        if len > max_bytes || *offset + len > bytes.len() {
            return Err(CoreError::MalformedEnvelope);
        }
        let s = core::str::from_utf8(&bytes[*offset..*offset + len])
            .map_err(|_| CoreError::MalformedEnvelope)?;
        *offset += len;
        Ok(s.to_string())
    }

    let from = read_lp_str(bytes, &mut offset, 120)?;
    let to = read_lp_str(bytes, &mut offset, 120)?;
    let delivered_to = read_lp_str(bytes, &mut offset, 120)?;
    let subject = read_lp_str(bytes, &mut offset, 180)?;

    if offset + 8 > bytes.len() {
        return Err(CoreError::MalformedEnvelope);
    }
    let exact_timestamp_ms = i64::from_be_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ]);
    offset += 8;

    let message_id = read_lp_str(bytes, &mut offset, 96)?;

    if offset + 1 + 4 + 32 + 32 + 32 + 4 != bytes.len() {
        return Err(CoreError::MalformedEnvelope);
    }

    let flags = bytes[offset];
    offset += 1;

    let rspamd_score_milli = i32::from_be_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ]);
    offset += 4;

    let mut payload_blake3 = [0u8; 32];
    payload_blake3.copy_from_slice(&bytes[offset..offset + 32]);
    offset += 32;

    let mut server_hmac_sha256 = [0u8; 32];
    server_hmac_sha256.copy_from_slice(&bytes[offset..offset + 32]);
    offset += 32;

    let mut cas_master_seed = [0u8; 32];
    cas_master_seed.copy_from_slice(&bytes[offset..offset + 32]);
    offset += 32;

    let cas_chunk_count = u32::from_be_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ]);

    Ok(SealedMailHeader {
        from,
        to,
        delivered_to,
        subject,
        exact_timestamp_ms,
        message_id,
        auth_results: MailAuthResults {
            spf_pass: (flags & (1 << 0)) != 0,
            dkim_pass: (flags & (1 << 1)) != 0,
            dmarc_pass: (flags & (1 << 2)) != 0,
            tls13_verified: (flags & (1 << 3)) != 0,
            dane_or_mtasts_verified: (flags & (1 << 4)) != 0,
            rspamd_score_milli,
        },
        franking_stamp: FrankingStamp {
            payload_blake3,
            server_hmac_sha256,
        },
        cas_master_seed,
        cas_chunk_count,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
pub struct SealedSenderChatPayload {
    pub sender: String,
    pub timestamp_ms: i64,
    pub text: String,
    pub read_receipt_msg_id: Option<[u8; 16]>,
    pub typing_active: bool,
    pub ttl_seconds: Option<u32>,
    pub cas_chunk_ids: Vec<[u8; 16]>,
    pub cas_master_seed: Option<[u8; 32]>,
    pub group_id: Option<[u8; 16]>,
    pub franking_stamp: FrankingStamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Zeroize)]
pub struct CanonicalEmail {
    pub delivered_to: String,
    pub routing_address: String,
    pub catchall_wildcard: String,
    pub canonical_local_part: String,
    pub subaddress_tag: Option<String>,
    pub domain: String,
}

pub(crate) fn is_valid_rfc1035_domain(domain: &str) -> bool {
    if domain.is_empty()
        || domain.len() > 253
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
    {
        return false;
    }
    for label in domain.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return false;
        }
    }
    true
}

pub fn normalize_canonical_email(raw: &str) -> Result<CanonicalEmail, CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 320 {
        return Err(CoreError::InvalidCanonicalEmail);
    }

    let normalized: String = trimmed.nfkc().collect::<String>().to_lowercase();
    if normalized.is_empty()
        || normalized.len() > 320
        || normalized.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(c, '<' | '>' | ' ' | '\t' | '"' | '\\')
        })
    {
        return Err(CoreError::InvalidCanonicalEmail);
    }
    let (local_full, domain) = normalized
        .rsplit_once('@')
        .ok_or(CoreError::InvalidCanonicalEmail)?;

    if local_full.is_empty()
        || local_full.len() > 64
        || local_full.contains('@')
        || local_full.starts_with('.')
        || local_full.ends_with('.')
        || local_full.contains("..")
    {
        return Err(CoreError::InvalidCanonicalEmail);
    }

    if !is_valid_rfc1035_domain(domain) {
        return Err(CoreError::InvalidCanonicalEmail);
    }

    let (base_local, sub_tag) = match local_full.split_once('+') {
        Some((base, tag)) => {
            if base.is_empty() {
                return Err(CoreError::InvalidCanonicalEmail);
            }
            (
                base.to_string(),
                if tag.is_empty() {
                    None
                } else {
                    Some(tag.to_string())
                },
            )
        }
        None => (local_full.to_string(), None),
    };

    let delivered_to = format!("{local_full}@{domain}");
    if delivered_to.len() > 254 {
        return Err(CoreError::InvalidCanonicalEmail);
    }
    let routing_address = format!("{base_local}@{domain}");
    let catchall_wildcard = format!("*@{domain}");

    Ok(CanonicalEmail {
        delivered_to,
        routing_address,
        catchall_wildcard,
        canonical_local_part: base_local,
        subaddress_tag: sub_tag,
        domain: domain.to_string(),
    })
}

pub const RESERVED_ROOT_ROUTES: &[&str] = &[
    "mail",
    "chat",
    "engram",
    "soma",
    "rake",
    "maid",
    "api",
    "ap",
    "v",
    "login",
    "logout",
    "register",
    "signup",
    "settings",
    "status",
    ".well-known",
    "well-known",
    "favicon.ico",
    "robots.txt",
    "security.txt",
    "sitemap.xml",
    "rss.xml",
    "feed.xml",
    "webfinger",
    "nodeinfo",
    "admin",
    "abuse",
    "moderation",
    "transparency",
    "static",
    "assets",
    "health",
    "metrics",
    "root",
    "postmaster",
    "hostmaster",
    "webmaster",
    "security",
];

pub fn validate_public_handle(raw: &str) -> Result<String, CoreError> {
    if raw.is_empty() {
        return Err(CoreError::InvalidPublicHandle("handle cannot be empty"));
    }
    if raw.starts_with('@') || raw.contains('@') {
        return Err(CoreError::InvalidPublicHandle(
            "public URLs use clean /{handle} routing without '@'",
        ));
    }
    if raw.contains('/') || raw.contains('\\') {
        return Err(CoreError::InvalidPublicHandle("path separators forbidden"));
    }

    let normalized: String = raw.nfkc().collect::<String>().to_lowercase();
    if RESERVED_ROOT_ROUTES.iter().any(|&r| r == normalized) {
        return Err(CoreError::ReservedRouteCollision);
    }
    if normalized.starts_with('.') {
        return Err(CoreError::ReservedRouteCollision);
    }
    if normalized.len() < 2 || normalized.len() > 32 {
        return Err(CoreError::InvalidPublicHandle(
            "handle must be 2..=32 characters",
        ));
    }
    if normalized.contains('.') {
        return Err(CoreError::InvalidPublicHandle(
            "dots are forbidden in handles",
        ));
    }
    if normalized.starts_with('-')
        || normalized.ends_with('-')
        || normalized.starts_with('_')
        || normalized.ends_with('_')
    {
        return Err(CoreError::InvalidPublicHandle(
            "handle cannot start or end with '-' or '_'",
        ));
    }
    if !normalized
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(CoreError::InvalidPublicHandle(
            "handle must contain only ASCII lowercase alphanumeric, '-', or '_'",
        ));
    }

    Ok(normalized)
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AliasRevokedBitmap([u8; 32]);

impl fmt::Debug for AliasRevokedBitmap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AliasRevokedBitmap(revoked={})", self.revoked_count())
    }
}

impl AliasRevokedBitmap {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn from_slice(slice: &[u8]) -> Result<Self, CoreError> {
        if slice.len() != 32 {
            return Err(CoreError::MalformedEnvelope);
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(slice);
        Ok(Self(arr))
    }

    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn is_revoked(&self, alias_index: u16) -> bool {
        if alias_index >= 256 {
            return true;
        }
        let target_byte = (alias_index / 8) as usize;
        let bit_mask = 1u8 << (alias_index % 8);
        let mut selected = 0u8;
        for (i, &b) in self.0.iter().enumerate() {
            let mask = u8::wrapping_neg((i as u8).ct_eq(&(target_byte as u8)).unwrap_u8());
            selected |= b & mask;
        }
        (selected & bit_mask) != 0
    }

    pub fn revoke(&mut self, alias_index: u16) -> Result<(), CoreError> {
        if alias_index >= 256 {
            return Err(CoreError::BurnerAliasRevoked { alias_index });
        }
        self.0[(alias_index / 8) as usize] |= 1u8 << (alias_index % 8);
        Ok(())
    }

    pub fn revoked_count(&self) -> u32 {
        self.0.iter().map(|b| b.count_ones()).sum()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Zeroize)]
pub struct DecodedBurnerAlias {
    pub account_uuid: [u8; 16],
    pub alias_index: u16,
}

pub fn encode_stateless_burner_alias(
    alias_master_key: &[u8; 64],
    account_uuid: &[u8; 16],
    alias_index: u16,
    burner_domain: &str,
) -> Result<String, CoreError> {
    if alias_index >= 256 {
        return Err(CoreError::BurnerAliasEncodingFailed);
    }
    let canonical_domain: String = burner_domain
        .trim()
        .nfkc()
        .collect::<String>()
        .to_lowercase();
    if !is_valid_rfc1035_domain(&canonical_domain) {
        return Err(CoreError::BurnerAliasEncodingFailed);
    }

    let mut plain = [0u8; 18];
    plain[0..16].copy_from_slice(account_uuid);
    plain[16..18].copy_from_slice(&alias_index.to_be_bytes());

    let mut aad = Vec::with_capacity(24 + canonical_domain.len());
    aad.extend_from_slice(b"elektrine-siv-alias-v1|");
    aad.extend_from_slice(canonical_domain.as_bytes());

    let cipher = Aes256SivAead::new(alias_master_key.into());
    let nonce = aes_siv::Nonce::default();
    let ct = cipher
        .encrypt(
            &nonce,
            aes_siv::aead::Payload {
                msg: &plain,
                aad: &aad,
            },
        )
        .map_err(|_| CoreError::BurnerAliasEncodingFailed);

    zeroize_with_fence(&mut plain);
    zeroize_with_fence(&mut aad);

    let ciphertext = ct?;
    let local_b32 = BASE32_NOPAD.encode(&ciphertext).to_lowercase();
    Ok(format!("{local_b32}@{canonical_domain}"))
}

pub fn decode_stateless_burner_alias(
    alias_master_key: &[u8; 64],
    recipient_email: &str,
    revoked_bitmap: Option<&AliasRevokedBitmap>,
) -> Result<DecodedBurnerAlias, CoreError> {
    let canonical = normalize_canonical_email(recipient_email)?;
    let upper_local = canonical.canonical_local_part.to_ascii_uppercase();
    let raw_ct = BASE32_NOPAD
        .decode(upper_local.as_bytes())
        .map_err(|_| CoreError::BurnerAliasInvalidToken)?;

    if raw_ct.len() != 34 {
        return Err(CoreError::BurnerAliasInvalidToken);
    }

    let mut aad = Vec::with_capacity(24 + canonical.domain.len());
    aad.extend_from_slice(b"elektrine-siv-alias-v1|");
    aad.extend_from_slice(canonical.domain.as_bytes());

    let cipher = Aes256SivAead::new(alias_master_key.into());
    let nonce = aes_siv::Nonce::default();
    let plain_res = cipher.decrypt(
        &nonce,
        aes_siv::aead::Payload {
            msg: &raw_ct,
            aad: &aad,
        },
    );
    zeroize_with_fence(&mut aad);

    let mut plain = plain_res.map_err(|_| CoreError::BurnerAliasInvalidToken)?;
    if plain.len() != 18 {
        zeroize_with_fence(&mut plain);
        return Err(CoreError::BurnerAliasInvalidToken);
    }

    let mut account_uuid = [0u8; 16];
    account_uuid.copy_from_slice(&plain[0..16]);
    let alias_index = u16::from_be_bytes([plain[16], plain[17]]);
    zeroize_with_fence(&mut plain);

    if alias_index >= 256 {
        zeroize_with_fence(&mut account_uuid);
        return Err(CoreError::BurnerAliasInvalidToken);
    }

    if let Some(bitmap) = revoked_bitmap
        && bitmap.is_revoked(alias_index)
    {
        zeroize_with_fence(&mut account_uuid);
        return Err(CoreError::BurnerAliasRevoked { alias_index });
    }

    Ok(DecodedBurnerAlias {
        account_uuid,
        alias_index,
    })
}
