use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crypto_bigint::{BoxedUint, RandomMod};
use hmac::{KeyInit, Mac};
use rsa::hazmat::rsa_encrypt;
use rsa::traits::PublicKeyParts;
use rsa::{PrivateKey as RsaPrivateKey, PublicKey as RsaPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    CoreError, CoreRng, HmacSha256, SeededCoreRng, edge_seal::mgf1_sha256, fill_random,
    mail_format::normalize_canonical_email, zeroize_with_fence,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum VoucherPurpose {
    MaidVpnExit = 0x01,
    OutboundSmtpQuota = 0x02,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyPassChallenge {
    pub epoch_id: u32,
    pub purpose: VoucherPurpose,
    pub token_nonce: [u8; 32],
}

impl PrivacyPassChallenge {
    pub fn generate(epoch_id: u32, purpose: VoucherPurpose) -> Result<Self, CoreError> {
        let mut token_nonce = [0u8; 32];
        fill_random(&mut token_nonce)?;
        Ok(Self {
            epoch_id,
            purpose,
            token_nonce,
        })
    }

    pub fn canonical_bytes(&self) -> [u8; 4 + 1 + 32] {
        let mut out = [0u8; 4 + 1 + 32];
        out[0..4].copy_from_slice(&self.epoch_id.to_be_bytes());
        out[4] = self.purpose as u8;
        out[5..37].copy_from_slice(&self.token_nonce);
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlindedVoucherRequest {
    pub blinded_msg: Vec<u8>,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct VoucherBlindingState {
    r_inv_be: Vec<u8>,
    msg_randomizer: [u8; 32],
    blind_message: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlindVoucherResponse {
    pub blind_sig: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnblindedPrivacyPassVoucher {
    pub challenge: PrivacyPassChallenge,
    pub msg_randomizer: [u8; 32],
    pub signature: Vec<u8>,
}

impl UnblindedPrivacyPassVoucher {
    pub fn replay_nullifier_sha256(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"elektrine-maid-voucher-nullifier-v1");
        hasher.update(self.challenge.canonical_bytes());
        hasher.update(self.msg_randomizer);
        hasher.update((self.signature.len() as u32).to_be_bytes());
        hasher.update(&self.signature);
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }
}

pub fn blind_privacy_pass_voucher(
    issuer_pk: &RsaPublicKey,
    challenge: &PrivacyPassChallenge,
) -> Result<(BlindedVoucherRequest, VoucherBlindingState), CoreError> {
    if (issuer_pk.n().bit_width() as usize) < 2048 {
        return Err(CoreError::BlindSignatureMathError);
    }

    let blind_pk = blind_rsa_signatures::PublicKey::<
        blind_rsa_signatures::Sha384,
        blind_rsa_signatures::PSS,
        blind_rsa_signatures::Randomized,
    >::new(issuer_pk.clone());

    let mut rng = SeededCoreRng::new()?;
    let res = blind_pk
        .blind(&mut rng, challenge.canonical_bytes())
        .map_err(|_| CoreError::BlindSignatureMathError)?;

    let msg_randomizer = res
        .msg_randomizer
        .ok_or(CoreError::BlindSignatureMathError)?
        .0;
    let blind_msg = res.blind_message.0;
    let r_inv_be = res.secret.0;

    Ok((
        BlindedVoucherRequest {
            blinded_msg: blind_msg.clone(),
        },
        VoucherBlindingState {
            r_inv_be,
            msg_randomizer,
            blind_message: blind_msg,
        },
    ))
}

pub fn blind_sign_privacy_pass_voucher(
    issuer_sk: &RsaPrivateKey,
    req: &BlindedVoucherRequest,
) -> Result<BlindVoucherResponse, CoreError> {
    let blind_sk = blind_rsa_signatures::SecretKey::<
        blind_rsa_signatures::Sha384,
        blind_rsa_signatures::PSS,
        blind_rsa_signatures::Randomized,
    >::new(issuer_sk.clone());

    let mut rng = CoreRng;
    let blind_sig = blind_sk
        .blind_sign_with_rng(&mut rng, &req.blinded_msg)
        .map_err(|_| CoreError::BlindSignatureMathError)?;

    Ok(BlindVoucherResponse {
        blind_sig: blind_sig.0,
    })
}

pub fn unblind_privacy_pass_voucher(
    issuer_pk: &RsaPublicKey,
    challenge: &PrivacyPassChallenge,
    state: VoucherBlindingState,
    resp: &BlindVoucherResponse,
) -> Result<UnblindedPrivacyPassVoucher, CoreError> {
    let blind_pk = blind_rsa_signatures::PublicKey::<
        blind_rsa_signatures::Sha384,
        blind_rsa_signatures::PSS,
        blind_rsa_signatures::Randomized,
    >::new(issuer_pk.clone());

    let blinding_result = blind_rsa_signatures::BlindingResult {
        blind_message: blind_rsa_signatures::BlindMessage(state.blind_message.clone()),
        secret: blind_rsa_signatures::Secret(state.r_inv_be.clone()),
        msg_randomizer: Some(blind_rsa_signatures::MessageRandomizer(
            state.msg_randomizer,
        )),
    };

    let blind_sig = blind_rsa_signatures::BlindSignature(resp.blind_sig.clone());
    let sig = blind_pk
        .finalize(&blind_sig, &blinding_result, challenge.canonical_bytes())
        .map_err(|_| CoreError::PrivacyPassVerificationFailed)?;

    let voucher = UnblindedPrivacyPassVoucher {
        challenge: challenge.clone(),
        msg_randomizer: state.msg_randomizer,
        signature: sig.0,
    };

    verify_privacy_pass_voucher(issuer_pk, &voucher, challenge.epoch_id, challenge.purpose)?;
    Ok(voucher)
}

pub fn verify_privacy_pass_voucher(
    issuer_pk: &RsaPublicKey,
    voucher: &UnblindedPrivacyPassVoucher,
    expected_epoch: u32,
    expected_purpose: VoucherPurpose,
) -> Result<[u8; 32], CoreError> {
    if voucher.challenge.epoch_id != expected_epoch {
        return Err(CoreError::VoucherEpochMismatch {
            expected: expected_epoch,
            actual: voucher.challenge.epoch_id,
        });
    }
    if voucher.challenge.purpose != expected_purpose {
        return Err(CoreError::VoucherPurposeMismatch);
    }

    let blind_pk = blind_rsa_signatures::PublicKey::<
        blind_rsa_signatures::Sha384,
        blind_rsa_signatures::PSS,
        blind_rsa_signatures::Randomized,
    >::new(issuer_pk.clone());

    let sig = blind_rsa_signatures::Signature(voucher.signature.clone());
    blind_pk
        .verify(
            &sig,
            Some(blind_rsa_signatures::MessageRandomizer(
                voucher.msg_randomizer,
            )),
            voucher.challenge.canonical_bytes(),
        )
        .map_err(|_| CoreError::PrivacyPassVerificationFailed)?;

    Ok(voucher.replay_nullifier_sha256())
}

pub(crate) fn boxed_uint_to_fixed_be(val: &BoxedUint, len: usize) -> Result<Vec<u8>, CoreError> {
    let raw = val.to_be_bytes();
    if raw.len() >= len {
        let excess = raw.len() - len;
        let mut high_or = 0u8;
        for &b in &raw[..excess] {
            high_or |= b;
        }
        if !bool::from(high_or.ct_eq(&0u8)) {
            return Err(CoreError::BlindSignatureMathError);
        }
        Ok(raw[excess..].to_vec())
    } else {
        let mut out = vec![0u8; len];
        let pad = len - raw.len();
        out[pad..].copy_from_slice(&raw);
        Ok(out)
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct RsaPssSha256BlindOutput {
    pub blinded_msg: Vec<u8>,
    pub r_be: Vec<u8>,
    pub r_inv_be: Vec<u8>,
    pub em: Vec<u8>,
}

pub fn blind_rsa_pss_sha256(
    issuer_pk: &RsaPublicKey,
    msg: &[u8],
) -> Result<RsaPssSha256BlindOutput, CoreError> {
    let n = issuer_pk.n();
    let mod_bits = n.bit_width() as usize;
    let precision = issuer_pk.n_bits_precision();
    let k = issuer_pk.size();
    if mod_bits < 2048 || k < 256 {
        return Err(CoreError::BlindSignatureMathError);
    }
    let em_bits = mod_bits - 1;
    let em_len = em_bits.div_ceil(8);
    if em_len < 66 || em_len > k {
        return Err(CoreError::BlindSignatureMathError);
    }

    let mut salt = [0u8; 32];
    fill_random(&mut salt)?;
    let m_hash = Sha256::digest(msg);
    let mut m_prime = [0u8; 8 + 32 + 32];
    m_prime[8..40].copy_from_slice(&m_hash);
    m_prime[40..72].copy_from_slice(&salt);
    let h = Sha256::digest(m_prime);
    zeroize_with_fence(&mut m_prime);

    let db_len = em_len - 32 - 1;
    let mut db = vec![0u8; db_len];
    db[db_len - 32 - 1] = 0x01;
    db[db_len - 32..].copy_from_slice(&salt);
    zeroize_with_fence(&mut salt);

    let db_mask = mgf1_sha256(&h, db_len);
    for (d, mask) in db.iter_mut().zip(db_mask.iter()) {
        *d ^= *mask;
    }
    let top_zero_bits = 8 * em_len - (mod_bits - 1);
    if top_zero_bits > 0 {
        db[0] &= 0xFFu8 >> top_zero_bits;
    }

    let mut em = Vec::with_capacity(em_len);
    em.extend_from_slice(&db);
    em.extend_from_slice(&h);
    em.push(0xBC);

    let m =
        BoxedUint::from_be_slice(&em, precision).map_err(|_| CoreError::BlindSignatureMathError)?;
    if m >= n.as_ref() {
        return Err(CoreError::BlindSignatureMathError);
    }

    let mut rng = CoreRng;
    let one = BoxedUint::one_with_precision(precision);
    let (mut r, mut r_inv) = loop {
        let candidate = BoxedUint::try_random_mod_vartime(&mut rng, n)
            .map_err(|_| CoreError::EntropyUnavailable)?;
        if candidate <= one {
            continue;
        }
        let inv_opt: Option<BoxedUint> = candidate.invert_mod(n).into();
        if let Some(inv) = inv_opt {
            break (candidate, inv);
        }
    };

    let mut r_pow_e = rsa_encrypt(issuer_pk, &r).map_err(|_| CoreError::BlindSignatureMathError)?;
    let blinded = m.mul_mod(&r_pow_e, n);
    let blinded_msg = boxed_uint_to_fixed_be(&blinded, k)?;
    let r_be = boxed_uint_to_fixed_be(&r, k)?;
    let r_inv_be = boxed_uint_to_fixed_be(&r_inv, k)?;
    zeroize_with_fence(&mut r);
    zeroize_with_fence(&mut r_inv);
    zeroize_with_fence(&mut r_pow_e);

    Ok(RsaPssSha256BlindOutput {
        blinded_msg,
        r_be,
        r_inv_be,
        em,
    })
}

pub fn unblind_rsa_pss_sha256(
    issuer_pk: &RsaPublicKey,
    blind_sig: &[u8],
    r_inv_be: &[u8],
    em_expected: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let n = issuer_pk.n();
    let mod_bits = n.bit_width() as usize;
    let precision = issuer_pk.n_bits_precision();
    let k = issuer_pk.size();
    if mod_bits < 2048 || k < 256 {
        return Err(CoreError::BlindSignatureMathError);
    }
    let em_len = (mod_bits - 1).div_ceil(8);
    if blind_sig.len() != k
        || r_inv_be.is_empty()
        || r_inv_be.len() > k
        || em_expected.len() != em_len
    {
        return Err(CoreError::BlindSignatureMathError);
    }
    let s_prime = BoxedUint::from_be_slice(blind_sig, precision)
        .map_err(|_| CoreError::BlindSignatureMathError)?;
    if bool::from(s_prime.is_zero()) || s_prime >= n.as_ref() {
        return Err(CoreError::BlindSignatureMathError);
    }
    let mut r_inv = BoxedUint::from_be_slice(r_inv_be, precision)
        .map_err(|_| CoreError::BlindSignatureMathError)?;
    if bool::from(r_inv.is_zero()) || r_inv >= n.as_ref() {
        zeroize_with_fence(&mut r_inv);
        return Err(CoreError::BlindSignatureMathError);
    }
    let s = s_prime.mul_mod(&r_inv, n);
    zeroize_with_fence(&mut r_inv);
    let sig_bytes = boxed_uint_to_fixed_be(&s, k)?;

    let m_check =
        rsa_encrypt(issuer_pk, &s).map_err(|_| CoreError::PrivacyPassVerificationFailed)?;
    let em_check = boxed_uint_to_fixed_be(&m_check, em_expected.len())?;
    if !bool::from(em_check.ct_eq(em_expected)) {
        return Err(CoreError::PrivacyPassVerificationFailed);
    }
    Ok(sig_bytes)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
pub struct FrankingStamp {
    pub payload_blake3: [u8; 32],
    pub server_hmac_sha256: [u8; 32],
}

pub fn compute_sender_origin_hash(
    server_ephemeral_hmac_key: &[u8; 32],
    sender_email: &str,
) -> [u8; 32] {
    let mut canonical = Zeroizing::new(match normalize_canonical_email(sender_email) {
        Ok(mut c) => {
            let routing = core::mem::take(&mut c.routing_address);
            zeroize_with_fence(&mut c);
            routing
        }
        Err(_) => sender_email.trim().to_lowercase(),
    });
    let mut mac = HmacSha256::new_from_slice(server_ephemeral_hmac_key)
        .expect("HMAC-SHA256 accepts 32-byte keys");
    mac.update(b"elektrine-sender-origin-v1|");
    mac.update(canonical.as_bytes());
    zeroize_with_fence(&mut *canonical);
    let tag = mac.finalize().into_bytes();

    let mut out = [0u8; 32];
    out.copy_from_slice(&tag);
    out
}

pub fn compute_franking_stamp(
    server_ephemeral_hmac_key: &[u8; 32],
    sender_origin_hash: &[u8; 32],
    plaintext_payload: &[u8],
) -> FrankingStamp {
    let payload_blake3 = *blake3::hash(plaintext_payload).as_bytes();
    let mut mac = HmacSha256::new_from_slice(server_ephemeral_hmac_key)
        .expect("HMAC-SHA256 accepts 32-byte keys");
    mac.update(b"elektrine-franking-v1|");
    mac.update(&payload_blake3);
    mac.update(sender_origin_hash);
    let tag = mac.finalize().into_bytes();

    let mut server_hmac_sha256 = [0u8; 32];
    server_hmac_sha256.copy_from_slice(&tag);

    FrankingStamp {
        payload_blake3,
        server_hmac_sha256,
    }
}

pub fn verify_franking_stamp(
    server_ephemeral_hmac_key: &[u8; 32],
    sender_origin_hash: &[u8; 32],
    reported_payload: &[u8],
    stamp: &FrankingStamp,
) -> bool {
    let recomputed_blake3 = *blake3::hash(reported_payload).as_bytes();
    let payload_matches = recomputed_blake3.ct_eq(&stamp.payload_blake3);

    let mut mac = HmacSha256::new_from_slice(server_ephemeral_hmac_key)
        .expect("HMAC-SHA256 accepts 32-byte keys");
    mac.update(b"elektrine-franking-v1|");
    mac.update(&recomputed_blake3);
    mac.update(sender_origin_hash);
    let expected_hmac = mac.finalize().into_bytes();

    let mac_matches = expected_hmac.as_slice().ct_eq(&stamp.server_hmac_sha256);
    bool::from(payload_matches & mac_matches)
}

/// Hiding v2 message franking commitment: uses a per-message random 32-byte
/// `commitment_key` (`BLAKE3-keyed`) so observing `payload_blake3` alone does
/// not permit offline known-plaintext confirmation attacks, and binds
/// `epoch_day` into the server HMAC.
pub fn compute_hiding_franking_stamp(
    server_ephemeral_hmac_key: &[u8; 32],
    sender_origin_hash: &[u8; 32],
    commitment_key: &[u8; 32],
    epoch_day: u64,
    plaintext_payload: &[u8],
) -> FrankingStamp {
    let payload_blake3 = *blake3::keyed_hash(commitment_key, plaintext_payload).as_bytes();
    let mut mac = HmacSha256::new_from_slice(server_ephemeral_hmac_key)
        .expect("HMAC-SHA256 accepts 32-byte keys");
    mac.update(b"elektrine-franking-v2|");
    mac.update(&epoch_day.to_be_bytes());
    mac.update(&payload_blake3);
    mac.update(sender_origin_hash);
    let tag = mac.finalize().into_bytes();

    let mut server_hmac_sha256 = [0u8; 32];
    server_hmac_sha256.copy_from_slice(&tag);

    FrankingStamp {
        payload_blake3,
        server_hmac_sha256,
    }
}

pub fn verify_hiding_franking_stamp(
    server_ephemeral_hmac_key: &[u8; 32],
    sender_origin_hash: &[u8; 32],
    commitment_key: &[u8; 32],
    epoch_day: u64,
    reported_payload: &[u8],
    stamp: &FrankingStamp,
) -> bool {
    let recomputed_blake3 = *blake3::keyed_hash(commitment_key, reported_payload).as_bytes();
    let payload_matches = recomputed_blake3.ct_eq(&stamp.payload_blake3);

    let mut mac = HmacSha256::new_from_slice(server_ephemeral_hmac_key)
        .expect("HMAC-SHA256 accepts 32-byte keys");
    mac.update(b"elektrine-franking-v2|");
    mac.update(&epoch_day.to_be_bytes());
    mac.update(&recomputed_blake3);
    mac.update(sender_origin_hash);
    let expected_hmac = mac.finalize().into_bytes();

    let mac_matches = expected_hmac.as_slice().ct_eq(&stamp.server_hmac_sha256);
    bool::from(payload_matches & mac_matches)
}

pub const LOCAL_ENCLAVE_SQLITE_SCHEMA: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA temp_store = MEMORY;
PRAGMA foreign_keys = ON;
PRAGMA secure_delete = FAST;

CREATE TABLE IF NOT EXISTS vault_items (
    rowid INTEGER PRIMARY KEY AUTOINCREMENT,
    blob_id TEXT UNIQUE NOT NULL,
    app_scope TEXT NOT NULL CHECK (app_scope IN ('mail', 'chat', 'engram', 'soma', 'ap')),
    key_epoch INTEGER NOT NULL,
    timestamp_ms INTEGER NOT NULL,
    actor_or_from TEXT NOT NULL DEFAULT '',
    recipient_or_room TEXT NOT NULL DEFAULT '',
    title_or_subject TEXT NOT NULL DEFAULT '',
    body_plaintext TEXT NOT NULL DEFAULT '',
    tags_space_sep TEXT NOT NULL DEFAULT '',
    cas_manifest_json TEXT NOT NULL DEFAULT '[]',
    ttl_expires_ms INTEGER
);

CREATE INDEX IF NOT EXISTS idx_vault_items_scope_ts
    ON vault_items (app_scope, timestamp_ms DESC);

CREATE VIRTUAL TABLE IF NOT EXISTS vault_fts USING fts5(
    title_or_subject,
    actor_or_from,
    tags_space_sep,
    body_plaintext,
    content='vault_items',
    content_rowid='rowid',
    tokenize='porter unicode61 remove_diacritics 2'
);

CREATE TRIGGER IF NOT EXISTS trg_vault_items_ai AFTER INSERT ON vault_items BEGIN
    INSERT INTO vault_fts(rowid, title_or_subject, actor_or_from, tags_space_sep, body_plaintext)
    VALUES (new.rowid, new.title_or_subject, new.actor_or_from, new.tags_space_sep, new.body_plaintext);
END;

CREATE TRIGGER IF NOT EXISTS trg_vault_items_ad AFTER DELETE ON vault_items BEGIN
    INSERT INTO vault_fts(vault_fts, rowid, title_or_subject, actor_or_from, tags_space_sep, body_plaintext)
    VALUES ('delete', old.rowid, old.title_or_subject, old.actor_or_from, old.tags_space_sep, old.body_plaintext);
END;

CREATE TRIGGER IF NOT EXISTS trg_vault_items_au AFTER UPDATE ON vault_items BEGIN
    INSERT INTO vault_fts(vault_fts, rowid, title_or_subject, actor_or_from, tags_space_sep, body_plaintext)
    VALUES ('delete', old.rowid, old.title_or_subject, old.actor_or_from, old.tags_space_sep, old.body_plaintext);
    INSERT INTO vault_fts(rowid, title_or_subject, actor_or_from, tags_space_sep, body_plaintext)
    VALUES (new.rowid, new.title_or_subject, new.actor_or_from, new.tags_space_sep, new.body_plaintext);
END;

CREATE TABLE IF NOT EXISTS chat_double_ratchet_sessions (
    peer_handle TEXT PRIMARY KEY,
    session_state_blob BLOB NOT NULL,
    updated_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS chat_sender_key_groups (
    group_id BLOB PRIMARY KEY,
    group_name TEXT NOT NULL,
    roster_json TEXT NOT NULL,
    sender_key_state BLOB NOT NULL,
    updated_ms INTEGER NOT NULL
);
"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LocalSearchScope {
    All,
    Mail,
    Chat,
    Engram,
    Soma,
    ActivityPub,
}

impl LocalSearchScope {
    pub const fn as_sql_tag(self) -> Option<&'static str> {
        match self {
            Self::All => None,
            Self::Mail => Some("mail"),
            Self::Chat => Some("chat"),
            Self::Engram => Some("engram"),
            Self::Soma => Some("soma"),
            Self::ActivityPub => Some("ap"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedOmnibarQuery {
    pub sql: String,
    pub fts_match_expr: String,
    pub scope_param: Option<&'static str>,
    pub limit: u32,
}

pub fn build_local_fts5_omnibar_query(
    raw_user_input: &str,
    explicit_scope: LocalSearchScope,
    limit: u32,
) -> Result<PreparedOmnibarQuery, CoreError> {
    const MAX_FTS5_INPUT_BYTES: usize = 512;
    const MAX_FTS5_TOKENS: usize = 24;

    let bounded_input = if raw_user_input.len() > MAX_FTS5_INPUT_BYTES {
        let mut end = MAX_FTS5_INPUT_BYTES;
        while end > 0 && !raw_user_input.is_char_boundary(end) {
            end -= 1;
        }
        &raw_user_input[..end]
    } else {
        raw_user_input
    };

    let mut resolved_scope = explicit_scope;
    let mut tokens = Vec::new();

    for raw_tok in bounded_input.split_whitespace() {
        if let Some(app) = raw_tok.strip_prefix("app:") {
            resolved_scope = match app.to_ascii_lowercase().as_str() {
                "mail" => LocalSearchScope::Mail,
                "chat" => LocalSearchScope::Chat,
                "engram" => LocalSearchScope::Engram,
                "soma" => LocalSearchScope::Soma,
                "ap" | "social" => LocalSearchScope::ActivityPub,
                _ => resolved_scope,
            };
            continue;
        }

        if tokens.len() >= MAX_FTS5_TOKENS {
            break;
        }

        let cleaned: String = raw_tok
            .nfkc()
            .filter(|c| c.is_alphanumeric() || *c == '_' || *c == '-')
            .collect();
        if !cleaned.is_empty() {
            tokens.push(format!("\"{cleaned}\"*"));
        }
    }

    if tokens.is_empty() {
        return Err(CoreError::EmptySearchQuery);
    }

    let fts_match_expr = tokens.join(" AND ");
    let bounded_limit = limit.clamp(1, 200);

    let sql = match resolved_scope.as_sql_tag() {
        Some(_) => String::from(
            "SELECT v.blob_id, v.app_scope, v.timestamp_ms, v.actor_or_from, v.title_or_subject, \
             snippet(vault_fts, 3, '[', ']', '…', 18) AS preview, \
             bm25(vault_fts, 10.0, 6.0, 4.0, 1.0) AS rank \
             FROM vault_fts JOIN vault_items v ON v.rowid = vault_fts.rowid \
             WHERE vault_fts MATCH ?1 AND v.app_scope = ?2 \
             ORDER BY rank ASC, v.timestamp_ms DESC LIMIT ?3",
        ),
        None => String::from(
            "SELECT v.blob_id, v.app_scope, v.timestamp_ms, v.actor_or_from, v.title_or_subject, \
             snippet(vault_fts, 3, '[', ']', '…', 18) AS preview, \
             bm25(vault_fts, 10.0, 6.0, 4.0, 1.0) AS rank \
             FROM vault_fts JOIN vault_items v ON v.rowid = vault_fts.rowid \
             WHERE vault_fts MATCH ?1 \
             ORDER BY rank ASC, v.timestamp_ms DESC LIMIT ?2",
        ),
    };

    Ok(PreparedOmnibarQuery {
        sql,
        fts_match_expr,
        scope_param: resolved_scope.as_sql_tag(),
        limit: bounded_limit,
    })
}
