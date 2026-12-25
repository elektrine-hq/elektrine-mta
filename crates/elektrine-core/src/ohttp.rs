use alloc::string::String;
use alloc::vec::Vec;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

pub const OHTTP_KEM_DHKEM_X25519_HKDF_SHA256: u16 = 0x0020;
pub const OHTTP_KDF_HKDF_SHA256: u16 = 0x0001;
pub const OHTTP_AEAD_AES128_GCM: u16 = 0x0001;

pub const OHTTP_X25519_KEY_LEN: usize = 32;
pub const OHTTP_AES128_KEY_LEN: usize = 16;
pub const OHTTP_AES128_NONCE_LEN: usize = 12;
pub const OHTTP_RESPONSE_NONCE_LEN: usize = 16;
pub const OHTTP_KEY_CONFIG_LEN: usize = 41;

const HPKE_VERSION: &[u8] = b"HPKE-v1";
const KEM_SUITE_ID: [u8; 5] = [b'K', b'E', b'M', 0x00, 0x20];
const HPKE_SUITE_ID: [u8; 10] = [b'H', b'P', b'K', b'E', 0x00, 0x20, 0x00, 0x01, 0x00, 0x01];
const REQUEST_INFO_PREFIX: &[u8] = b"message/bhttp request\x00";
const RESPONSE_EXPORTER_CONTEXT: &[u8] = b"message/bhttp response";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OhttpError {
    InvalidInput,
    UnsupportedSuite,
    KeyIdMismatch,
    DecapsulationFailed,
    EncryptionFailed,
    DecryptionFailed,
    InvalidBhttp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OhttpKeyConfig {
    pub key_id: u8,
    pub public_key: [u8; OHTTP_X25519_KEY_LEN],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OhttpRequestContext {
    enc: [u8; OHTTP_X25519_KEY_LEN],
    response_secret: Zeroizing<[u8; OHTTP_RESPONSE_NONCE_LEN]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BhttpRequest {
    pub method: String,
    pub scheme: String,
    pub authority: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BhttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl OhttpKeyConfig {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(OHTTP_KEY_CONFIG_LEN);
        out.push(self.key_id);
        out.extend_from_slice(&OHTTP_KEM_DHKEM_X25519_HKDF_SHA256.to_be_bytes());
        out.extend_from_slice(&self.public_key);
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&OHTTP_KDF_HKDF_SHA256.to_be_bytes());
        out.extend_from_slice(&OHTTP_AEAD_AES128_GCM.to_be_bytes());
        out
    }

    pub fn to_key_config_list_bytes(&self) -> Vec<u8> {
        let cfg = self.to_bytes();
        let mut out = Vec::with_capacity(2 + cfg.len());
        out.extend_from_slice(&(cfg.len() as u16).to_be_bytes());
        out.extend_from_slice(&cfg);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, OhttpError> {
        if bytes.len() < 37 {
            return Err(OhttpError::InvalidInput);
        }
        let key_id = bytes[0];
        let kem_id = u16::from_be_bytes([bytes[1], bytes[2]]);
        if kem_id != OHTTP_KEM_DHKEM_X25519_HKDF_SHA256 {
            return Err(OhttpError::UnsupportedSuite);
        }
        let mut pk = [0u8; OHTTP_X25519_KEY_LEN];
        pk.copy_from_slice(&bytes[3..35]);
        let suites_len = u16::from_be_bytes([bytes[35], bytes[36]]) as usize;
        if suites_len == 0 || !suites_len.is_multiple_of(4) || 37 + suites_len != bytes.len() {
            return Err(OhttpError::InvalidInput);
        }
        let mut supports_mandatory = false;
        for chunk in bytes[37..].as_chunks::<4>().0 {
            let kdf_id = u16::from_be_bytes([chunk[0], chunk[1]]);
            let aead_id = u16::from_be_bytes([chunk[2], chunk[3]]);
            if kdf_id == OHTTP_KDF_HKDF_SHA256 && aead_id == OHTTP_AEAD_AES128_GCM {
                supports_mandatory = true;
                break;
            }
        }
        if !supports_mandatory {
            return Err(OhttpError::UnsupportedSuite);
        }
        Ok(Self {
            key_id,
            public_key: pk,
        })
    }

    pub fn parse_key_config_list(list_bytes: &[u8]) -> Result<Vec<Self>, OhttpError> {
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos < list_bytes.len() {
            if pos + 2 > list_bytes.len() {
                return Err(OhttpError::InvalidInput);
            }
            let item_len = u16::from_be_bytes([list_bytes[pos], list_bytes[pos + 1]]) as usize;
            pos += 2;
            if item_len == 0 || pos + item_len > list_bytes.len() {
                return Err(OhttpError::InvalidInput);
            }
            if let Ok(cfg) = Self::from_bytes(&list_bytes[pos..pos + item_len]) {
                out.push(cfg);
            }
            pos += item_len;
        }
        if out.is_empty() {
            return Err(OhttpError::UnsupportedSuite);
        }
        Ok(out)
    }
}

pub fn x25519_public_key_from_secret(sk: &[u8; 32]) -> [u8; 32] {
    let secret = X25519StaticSecret::from(*sk);
    X25519PublicKey::from(&secret).to_bytes()
}

pub fn x25519_diffie_hellman(
    sk: &[u8; 32],
    peer_pk: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, OhttpError> {
    let secret = X25519StaticSecret::from(*sk);
    let peer = X25519PublicKey::from(*peer_pk);
    let shared = secret.diffie_hellman(&peer);
    if shared.as_bytes().iter().all(|&b| b == 0) {
        return Err(OhttpError::DecapsulationFailed);
    }
    Ok(Zeroizing::new(*shared.as_bytes()))
}

pub fn pad_to_bucket(data: &[u8], min_bucket: usize) -> Vec<u8> {
    let min_b = min_bucket.max(64).next_power_of_two();
    let target = data.len().max(min_b).next_power_of_two();
    let mut out = Vec::with_capacity(target);
    out.extend_from_slice(data);
    out.resize(target, 0);
    out
}

pub fn encapsulate_request_deterministic(
    config: &OhttpKeyConfig,
    ephemeral_sk: &[u8; 32],
    plaintext: &[u8],
) -> Result<(Vec<u8>, OhttpRequestContext), OhttpError> {
    let eph = X25519StaticSecret::from(*ephemeral_sk);
    let enc = X25519PublicKey::from(&eph).to_bytes();
    let pk_r = X25519PublicKey::from(config.public_key);
    let dh = Zeroizing::new(*eph.diffie_hellman(&pk_r).as_bytes());
    if dh.iter().all(|&b| b == 0) {
        return Err(OhttpError::DecapsulationFailed);
    }

    let shared = dhkem_extract_and_expand(&*dh, &enc, &config.public_key)?;
    let hdr = request_header(config.key_id);
    let mut info = Vec::with_capacity(REQUEST_INFO_PREFIX.len() + hdr.len());
    info.extend_from_slice(REQUEST_INFO_PREFIX);
    info.extend_from_slice(&hdr);

    let (key, base_nonce, exporter_secret) = hpke_key_schedule(&shared, &info)?;
    let cipher = Aes128Gcm::new_from_slice(&*key).map_err(|_| OhttpError::EncryptionFailed)?;
    let ct = cipher
        .encrypt(&Nonce::from(*base_nonce), plaintext)
        .map_err(|_| OhttpError::EncryptionFailed)?;

    let response_secret = hpke_export_response_secret(&exporter_secret)?;

    let mut out = Vec::with_capacity(hdr.len() + OHTTP_X25519_KEY_LEN + ct.len());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&enc);
    out.extend_from_slice(&ct);

    Ok((
        out,
        OhttpRequestContext {
            enc,
            response_secret,
        },
    ))
}

pub fn decapsulate_request(
    expected_key_id: u8,
    recipient_sk: &[u8; 32],
    encapsulated_req: &[u8],
) -> Result<(Vec<u8>, OhttpRequestContext), OhttpError> {
    if encapsulated_req.len() < 7 + OHTTP_X25519_KEY_LEN + 16 {
        return Err(OhttpError::InvalidInput);
    }
    let key_id = encapsulated_req[0];
    if key_id != expected_key_id {
        return Err(OhttpError::KeyIdMismatch);
    }
    let kem_id = u16::from_be_bytes([encapsulated_req[1], encapsulated_req[2]]);
    let kdf_id = u16::from_be_bytes([encapsulated_req[3], encapsulated_req[4]]);
    let aead_id = u16::from_be_bytes([encapsulated_req[5], encapsulated_req[6]]);
    if kem_id != OHTTP_KEM_DHKEM_X25519_HKDF_SHA256
        || kdf_id != OHTTP_KDF_HKDF_SHA256
        || aead_id != OHTTP_AEAD_AES128_GCM
    {
        return Err(OhttpError::UnsupportedSuite);
    }

    let hdr = &encapsulated_req[..7];
    let mut enc = [0u8; OHTTP_X25519_KEY_LEN];
    enc.copy_from_slice(&encapsulated_req[7..39]);
    let ct = &encapsulated_req[39..];

    let sk_r = X25519StaticSecret::from(*recipient_sk);
    let pk_rm = X25519PublicKey::from(&sk_r).to_bytes();
    let pk_e = X25519PublicKey::from(enc);
    let dh = Zeroizing::new(*sk_r.diffie_hellman(&pk_e).as_bytes());
    if dh.iter().all(|&b| b == 0) {
        return Err(OhttpError::DecapsulationFailed);
    }

    let shared = dhkem_extract_and_expand(&*dh, &enc, &pk_rm)?;
    let mut info = Vec::with_capacity(REQUEST_INFO_PREFIX.len() + hdr.len());
    info.extend_from_slice(REQUEST_INFO_PREFIX);
    info.extend_from_slice(hdr);

    let (key, base_nonce, exporter_secret) = hpke_key_schedule(&shared, &info)?;
    let cipher = Aes128Gcm::new_from_slice(&*key).map_err(|_| OhttpError::DecryptionFailed)?;
    let pt = cipher
        .decrypt(&Nonce::from(*base_nonce), ct)
        .map_err(|_| OhttpError::DecryptionFailed)?;

    let response_secret = hpke_export_response_secret(&exporter_secret)?;

    Ok((
        pt,
        OhttpRequestContext {
            enc,
            response_secret,
        },
    ))
}

pub fn encapsulate_response_deterministic(
    ctx: &OhttpRequestContext,
    response_nonce: &[u8; OHTTP_RESPONSE_NONCE_LEN],
    plaintext: &[u8],
) -> Result<Vec<u8>, OhttpError> {
    let (aead_key, aead_nonce) = response_key_nonce(ctx, response_nonce)?;
    let cipher = Aes128Gcm::new_from_slice(&*aead_key).map_err(|_| OhttpError::EncryptionFailed)?;
    let ct = cipher
        .encrypt(&Nonce::from(*aead_nonce), plaintext)
        .map_err(|_| OhttpError::EncryptionFailed)?;

    let mut out = Vec::with_capacity(OHTTP_RESPONSE_NONCE_LEN + ct.len());
    out.extend_from_slice(response_nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn decapsulate_response(
    ctx: &OhttpRequestContext,
    encapsulated_res: &[u8],
) -> Result<Vec<u8>, OhttpError> {
    if encapsulated_res.len() < OHTTP_RESPONSE_NONCE_LEN + 16 {
        return Err(OhttpError::InvalidInput);
    }
    let mut response_nonce = [0u8; OHTTP_RESPONSE_NONCE_LEN];
    response_nonce.copy_from_slice(&encapsulated_res[..OHTTP_RESPONSE_NONCE_LEN]);
    let ct = &encapsulated_res[OHTTP_RESPONSE_NONCE_LEN..];

    let (aead_key, aead_nonce) = response_key_nonce(ctx, &response_nonce)?;
    let cipher = Aes128Gcm::new_from_slice(&*aead_key).map_err(|_| OhttpError::DecryptionFailed)?;
    cipher
        .decrypt(&Nonce::from(*aead_nonce), ct)
        .map_err(|_| OhttpError::DecryptionFailed)
}

pub fn encode_bhttp_request(req: &BhttpRequest) -> Result<Vec<u8>, OhttpError> {
    let mut out = Vec::new();
    encode_varint(0, &mut out)?;
    encode_len_bytes(req.method.as_bytes(), &mut out)?;
    encode_len_bytes(req.scheme.as_bytes(), &mut out)?;
    encode_len_bytes(req.authority.as_bytes(), &mut out)?;
    encode_len_bytes(req.path.as_bytes(), &mut out)?;
    encode_headers(&req.headers, &mut out)?;
    encode_len_bytes(&req.body, &mut out)?;
    encode_varint(0, &mut out)?; // trailers length = 0
    Ok(out)
}

fn is_valid_http_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn is_valid_bhttp_authority(s: &str) -> bool {
    if s.is_empty() || s.len() > 260 {
        return false;
    }
    if s.bytes()
        .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#'))
    {
        return false;
    }
    if s.starts_with('[') {
        let Some(end) = s.find(']') else {
            return false;
        };
        let rest = &s[end + 1..];
        if !rest.is_empty() {
            let Some(port_str) = rest.strip_prefix(':') else {
                return false;
            };
            if port_str.parse::<u16>().is_err() {
                return false;
            }
        }
    } else if let Some((_host, port_str)) = s.rsplit_once(':')
        && port_str.parse::<u16>().is_err()
    {
        return false;
    }
    true
}

fn is_valid_bhttp_path(s: &str) -> bool {
    if s.is_empty() || s.len() > 8192 {
        return false;
    }
    if !(s.starts_with('/') || s == "*") {
        return false;
    }
    !s.bytes().any(|b| b <= 0x20 || b == 0x7f)
}

pub fn decode_bhttp_request(bytes: &[u8]) -> Result<BhttpRequest, OhttpError> {
    let mut pos = 0usize;
    let framing = decode_varint(bytes, &mut pos)?;
    if framing != 0 {
        return Err(OhttpError::InvalidBhttp);
    }
    let method = decode_utf8(bytes, &mut pos)?;
    let scheme = decode_utf8(bytes, &mut pos)?;
    let authority = decode_utf8(bytes, &mut pos)?;
    let path = decode_utf8(bytes, &mut pos)?;
    if method.len() > 16
        || !is_valid_http_token(&method)
        || !matches!(scheme.as_str(), "http" | "https")
        || !is_valid_bhttp_authority(&authority)
        || !is_valid_bhttp_path(&path)
    {
        return Err(OhttpError::InvalidBhttp);
    }
    let headers = decode_headers(bytes, &mut pos)?;
    for (k, v) in &headers {
        if !is_valid_http_token(k) || v.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
            return Err(OhttpError::InvalidBhttp);
        }
    }
    let body = decode_len_bytes(bytes, &mut pos)?;
    if pos < bytes.len() {
        let _trailers = decode_headers(bytes, &mut pos)?;
    }
    verify_trailing_zero_padding(bytes, pos)?;

    Ok(BhttpRequest {
        method,
        scheme,
        authority,
        path,
        headers,
        body,
    })
}

pub fn encode_bhttp_response(res: &BhttpResponse) -> Result<Vec<u8>, OhttpError> {
    if !(200..=599).contains(&res.status) {
        return Err(OhttpError::InvalidBhttp);
    }
    let mut out = Vec::new();
    encode_varint(1, &mut out)?;
    encode_varint(u64::from(res.status), &mut out)?;
    encode_headers(&res.headers, &mut out)?;
    encode_len_bytes(&res.body, &mut out)?;
    encode_varint(0, &mut out)?; // trailers length = 0
    Ok(out)
}

pub fn decode_bhttp_response(bytes: &[u8]) -> Result<BhttpResponse, OhttpError> {
    let mut pos = 0usize;
    let framing = decode_varint(bytes, &mut pos)?;
    if framing != 1 {
        return Err(OhttpError::InvalidBhttp);
    }
    let mut status = decode_varint(bytes, &mut pos)?;
    while (100..=199).contains(&status) {
        let _info_headers = decode_headers(bytes, &mut pos)?;
        status = decode_varint(bytes, &mut pos)?;
    }
    if !(200..=599).contains(&status) {
        return Err(OhttpError::InvalidBhttp);
    }
    let headers = decode_headers(bytes, &mut pos)?;
    let body = decode_len_bytes(bytes, &mut pos)?;
    if pos < bytes.len() {
        let _trailers = decode_headers(bytes, &mut pos)?;
    }
    verify_trailing_zero_padding(bytes, pos)?;

    Ok(BhttpResponse {
        status: status as u16,
        headers,
        body,
    })
}

fn request_header(key_id: u8) -> [u8; 7] {
    let [k1, k2] = OHTTP_KEM_DHKEM_X25519_HKDF_SHA256.to_be_bytes();
    let [d1, d2] = OHTTP_KDF_HKDF_SHA256.to_be_bytes();
    let [a1, a2] = OHTTP_AEAD_AES128_GCM.to_be_bytes();
    [key_id, k1, k2, d1, d2, a1, a2]
}

fn dhkem_extract_and_expand(
    dh: &[u8],
    enc: &[u8; 32],
    pk_r: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, OhttpError> {
    let mut kem_context = [0u8; 64];
    kem_context[..32].copy_from_slice(enc);
    kem_context[32..].copy_from_slice(pk_r);

    let eae_prk = labeled_extract(&KEM_SUITE_ID, None, b"eae_prk", dh);
    let mut shared = Zeroizing::new([0u8; 32]);
    labeled_expand(
        &KEM_SUITE_ID,
        &eae_prk,
        b"shared_secret",
        &kem_context,
        &mut *shared,
    )?;
    Ok(shared)
}

#[allow(clippy::type_complexity)]
fn hpke_key_schedule(
    shared_secret: &[u8; 32],
    info: &[u8],
) -> Result<
    (
        Zeroizing<[u8; OHTTP_AES128_KEY_LEN]>,
        Zeroizing<[u8; OHTTP_AES128_NONCE_LEN]>,
        Zeroizing<[u8; 32]>,
    ),
    OhttpError,
> {
    let psk_id_hash = labeled_extract(&HPKE_SUITE_ID, None, b"psk_id_hash", &[]);
    let info_hash = labeled_extract(&HPKE_SUITE_ID, None, b"info_hash", info);

    let mut ks_context = [0u8; 65];
    ks_context[0] = 0x00;
    ks_context[1..33].copy_from_slice(&*psk_id_hash);
    ks_context[33..65].copy_from_slice(&*info_hash);

    let secret = labeled_extract(&HPKE_SUITE_ID, Some(shared_secret), b"secret", &[]);

    let mut key = Zeroizing::new([0u8; OHTTP_AES128_KEY_LEN]);
    let mut base_nonce = Zeroizing::new([0u8; OHTTP_AES128_NONCE_LEN]);
    let mut exporter_secret = Zeroizing::new([0u8; 32]);

    labeled_expand(&HPKE_SUITE_ID, &secret, b"key", &ks_context, &mut *key)?;
    labeled_expand(
        &HPKE_SUITE_ID,
        &secret,
        b"base_nonce",
        &ks_context,
        &mut *base_nonce,
    )?;
    labeled_expand(
        &HPKE_SUITE_ID,
        &secret,
        b"exp",
        &ks_context,
        &mut *exporter_secret,
    )?;

    Ok((key, base_nonce, exporter_secret))
}

fn hpke_export_response_secret(
    exporter_secret: &[u8; 32],
) -> Result<Zeroizing<[u8; OHTTP_RESPONSE_NONCE_LEN]>, OhttpError> {
    let mut secret = Zeroizing::new([0u8; OHTTP_RESPONSE_NONCE_LEN]);
    labeled_expand(
        &HPKE_SUITE_ID,
        exporter_secret,
        b"sec",
        RESPONSE_EXPORTER_CONTEXT,
        &mut *secret,
    )?;
    Ok(secret)
}

#[allow(clippy::type_complexity)]
fn response_key_nonce(
    ctx: &OhttpRequestContext,
    response_nonce: &[u8; OHTTP_RESPONSE_NONCE_LEN],
) -> Result<
    (
        Zeroizing<[u8; OHTTP_AES128_KEY_LEN]>,
        Zeroizing<[u8; OHTTP_AES128_NONCE_LEN]>,
    ),
    OhttpError,
> {
    let mut salt = [0u8; OHTTP_X25519_KEY_LEN + OHTTP_RESPONSE_NONCE_LEN];
    salt[..OHTTP_X25519_KEY_LEN].copy_from_slice(&ctx.enc);
    salt[OHTTP_X25519_KEY_LEN..].copy_from_slice(response_nonce);

    let hk = Hkdf::<Sha256>::new(Some(&salt), &*ctx.response_secret);
    let mut key = Zeroizing::new([0u8; OHTTP_AES128_KEY_LEN]);
    let mut nonce = Zeroizing::new([0u8; OHTTP_AES128_NONCE_LEN]);
    hk.expand(b"key", &mut *key)
        .map_err(|_| OhttpError::EncryptionFailed)?;
    hk.expand(b"nonce", &mut *nonce)
        .map_err(|_| OhttpError::EncryptionFailed)?;
    Ok((key, nonce))
}

fn labeled_extract(
    suite_id: &[u8],
    salt: Option<&[u8]>,
    label: &[u8],
    ikm: &[u8],
) -> Zeroizing<[u8; 32]> {
    let mut labeled_ikm = Zeroizing::new(Vec::with_capacity(
        HPKE_VERSION.len() + suite_id.len() + label.len() + ikm.len(),
    ));
    labeled_ikm.extend_from_slice(HPKE_VERSION);
    labeled_ikm.extend_from_slice(suite_id);
    labeled_ikm.extend_from_slice(label);
    labeled_ikm.extend_from_slice(ikm);
    let (prk, _) = Hkdf::<Sha256>::extract(salt, &labeled_ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(prk.as_slice());
    out
}

fn labeled_expand(
    suite_id: &[u8],
    prk: &[u8; 32],
    label: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), OhttpError> {
    let hk = Hkdf::<Sha256>::from_prk(prk).map_err(|_| OhttpError::EncryptionFailed)?;
    let mut labeled_info =
        Vec::with_capacity(2 + HPKE_VERSION.len() + suite_id.len() + label.len() + info.len());
    labeled_info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    labeled_info.extend_from_slice(HPKE_VERSION);
    labeled_info.extend_from_slice(suite_id);
    labeled_info.extend_from_slice(label);
    labeled_info.extend_from_slice(info);
    hk.expand(&labeled_info, out)
        .map_err(|_| OhttpError::EncryptionFailed)
}

fn encode_varint(val: u64, out: &mut Vec<u8>) -> Result<(), OhttpError> {
    if val < 64 {
        out.push(val as u8);
    } else if val < 16_384 {
        out.extend_from_slice(&((0x4000 | val as u16).to_be_bytes()));
    } else if val < 1_073_741_824 {
        out.extend_from_slice(&((0x8000_0000 | val as u32).to_be_bytes()));
    } else if val < (1u64 << 62) {
        out.extend_from_slice(&((0xC000_0000_0000_0000 | val).to_be_bytes()));
    } else {
        return Err(OhttpError::InvalidBhttp);
    }
    Ok(())
}

fn decode_varint(bytes: &[u8], pos: &mut usize) -> Result<u64, OhttpError> {
    if *pos >= bytes.len() {
        return Err(OhttpError::InvalidBhttp);
    }
    let first = bytes[*pos];
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if *pos + len > bytes.len() {
        return Err(OhttpError::InvalidBhttp);
    }
    let mut val = u64::from(first & 0x3f);
    for &b in &bytes[*pos + 1..*pos + len] {
        val = (val << 8) | u64::from(b);
    }
    *pos += len;
    Ok(val)
}

fn encode_len_bytes(val: &[u8], out: &mut Vec<u8>) -> Result<(), OhttpError> {
    encode_varint(val.len() as u64, out)?;
    out.extend_from_slice(val);
    Ok(())
}

fn decode_len_bytes(bytes: &[u8], pos: &mut usize) -> Result<Vec<u8>, OhttpError> {
    let len = usize::try_from(decode_varint(bytes, pos)?).map_err(|_| OhttpError::InvalidBhttp)?;
    let end = pos.checked_add(len).ok_or(OhttpError::InvalidBhttp)?;
    if end > bytes.len() {
        return Err(OhttpError::InvalidBhttp);
    }
    let slice = bytes[*pos..end].to_vec();
    *pos = end;
    Ok(slice)
}

fn decode_utf8(bytes: &[u8], pos: &mut usize) -> Result<String, OhttpError> {
    let raw = decode_len_bytes(bytes, pos)?;
    String::from_utf8(raw).map_err(|_| OhttpError::InvalidBhttp)
}

fn encode_headers(headers: &[(String, String)], out: &mut Vec<u8>) -> Result<(), OhttpError> {
    let mut section = Vec::new();
    for (name, value) in headers {
        let lower = name.to_ascii_lowercase();
        encode_len_bytes(lower.as_bytes(), &mut section)?;
        encode_len_bytes(value.as_bytes(), &mut section)?;
    }
    encode_len_bytes(&section, out)
}

fn decode_headers(bytes: &[u8], pos: &mut usize) -> Result<Vec<(String, String)>, OhttpError> {
    let section = decode_len_bytes(bytes, pos)?;
    let mut spos = 0usize;
    let mut out = Vec::new();
    while spos < section.len() {
        let name = decode_utf8(&section, &mut spos)?;
        let value = decode_utf8(&section, &mut spos)?;
        out.push((name, value));
    }
    Ok(out)
}

fn verify_trailing_zero_padding(bytes: &[u8], pos: usize) -> Result<(), OhttpError> {
    if bytes[pos..].iter().all(|&b| b == 0) {
        Ok(())
    } else {
        Err(OhttpError::InvalidBhttp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::string::ToString;
    use alloc::vec;

    fn hex(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            s.push(HEX[(b >> 4) as usize] as char);
            s.push(HEX[(b & 0x0f) as usize] as char);
        }
        s
    }

    #[test]
    fn rfc9458_key_config_and_request_response_roundtrip() {
        let recipient_sk: [u8; 32] = [0x11; 32];
        let eph_sk: [u8; 32] = [0x22; 32];
        let resp_nonce: [u8; 16] = [0x33; 16];

        let cfg = OhttpKeyConfig {
            key_id: 7,
            public_key: x25519_public_key_from_secret(&recipient_sk),
        };
        let list_bytes = cfg.to_key_config_list_bytes();
        let parsed = OhttpKeyConfig::parse_key_config_list(&list_bytes).unwrap();
        assert_eq!(parsed, vec![cfg.clone()]);

        let bhttp_req = encode_bhttp_request(&BhttpRequest {
            method: "GET".to_string(),
            scheme: "https".to_string(),
            authority: "elektrine.com".to_string(),
            path: "/api/kt/head".to_string(),
            headers: vec![("accept".to_string(), "application/json".to_string())],
            body: Vec::new(),
        })
        .unwrap();
        let padded_req = pad_to_bucket(&bhttp_req, 128);
        assert_eq!(padded_req.len(), 128);

        let (enc_req, client_ctx) =
            encapsulate_request_deterministic(&cfg, &eph_sk, &padded_req).unwrap();
        let (dec_req_bytes, server_ctx) = decapsulate_request(7, &recipient_sk, &enc_req).unwrap();
        let dec_req = decode_bhttp_request(&dec_req_bytes).unwrap();
        assert_eq!(dec_req.method, "GET");
        assert_eq!(dec_req.path, "/api/kt/head");
        assert_eq!(
            dec_req.headers,
            vec![("accept".to_string(), "application/json".to_string())]
        );

        let bhttp_res = encode_bhttp_response(&BhttpResponse {
            status: 200,
            headers: vec![("content-type".to_string(), "application/json".to_string())],
            body: br#"{"ok":true}"#.to_vec(),
        })
        .unwrap();
        let padded_res = pad_to_bucket(&bhttp_res, 128);
        let enc_res =
            encapsulate_response_deterministic(&server_ctx, &resp_nonce, &padded_res).unwrap();

        let dec_res_bytes = decapsulate_response(&client_ctx, &enc_res).unwrap();
        let dec_res = decode_bhttp_response(&dec_res_bytes).unwrap();
        assert_eq!(dec_res.status, 200);
        assert_eq!(dec_res.body, br#"{"ok":true}"#);

        // Wrong key_id & tampered ciphertext must fail closed.
        assert_eq!(
            decapsulate_request(8, &recipient_sk, &enc_req),
            Err(OhttpError::KeyIdMismatch)
        );
        let mut tampered_req = enc_req.clone();
        let last = tampered_req.len() - 1;
        tampered_req[last] ^= 0xff;
        assert_eq!(
            decapsulate_request(7, &recipient_sk, &tampered_req),
            Err(OhttpError::DecryptionFailed)
        );

        let mut tampered_res = enc_res.clone();
        let rlast = tampered_res.len() - 1;
        tampered_res[rlast] ^= 0xff;
        assert_eq!(
            decapsulate_response(&client_ctx, &tampered_res),
            Err(OhttpError::DecryptionFailed)
        );

        // Cross-language golden vector assertion (checked identically in Elixir & JS).
        assert_eq!(
            hex(&cfg.public_key),
            "7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13"
        );
        // Pin exact golden wire prefix & length so cross-language ports stay byte-exact.
        assert_eq!(
            hex(&cfg.to_key_config_list_bytes()),
            "00290700207b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13000400010001"
        );
        assert!(enc_req.len() == 7 + 32 + 128 + 16);
        assert!(enc_res.len() == 16 + 128 + 16);
    }

    #[test]
    fn golden_cross_language_vector() {
        let recipient_sk = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c,
            0x1d, 0x1e, 0x1f, 0x20,
        ];
        let eph_sk = [
            0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae,
            0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc,
            0xbd, 0xbe, 0xbf, 0xc0,
        ];
        let resp_nonce = [
            0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd, 0xce,
            0xcf, 0xd0,
        ];
        let cfg = OhttpKeyConfig {
            key_id: 1,
            public_key: x25519_public_key_from_secret(&recipient_sk),
        };
        let bhttp_req = encode_bhttp_request(&BhttpRequest {
            method: "GET".to_string(),
            scheme: "https".to_string(),
            authority: "elektrine.com".to_string(),
            path: "/api/kt/head".to_string(),
            headers: vec![],
            body: vec![],
        })
        .unwrap();
        let (enc_req, client_ctx) =
            encapsulate_request_deterministic(&cfg, &eph_sk, &bhttp_req).unwrap();
        let (dec_req, server_ctx) = decapsulate_request(1, &recipient_sk, &enc_req).unwrap();
        assert_eq!(dec_req, bhttp_req);
        let enc_res = encapsulate_response_deterministic(&server_ctx, &resp_nonce, b"ok").unwrap();
        let dec_res = decapsulate_response(&client_ctx, &enc_res).unwrap();
        assert_eq!(dec_res, b"ok");
        assert_eq!(
            hex(&enc_req),
            "01002000010001ad438bfae31f6c093d61d4339255ea798092c9fadd07b97827f4b0ae9dee7c1c517b84fd58b42820580a65a7a50a7308a5a39d0c63db95a810f6dadbd66cc71a7b5b966f07f60f500d5c758cf184e1bbaef0da08623c00f095"
        );
        assert_eq!(
            hex(&enc_res),
            "c1c2c3c4c5c6c7c8c9cacbcccdcecfd06a734fcf48527f8f4b9eaf49e412dfff7074"
        );
        assert_eq!(
            hex(&cfg.to_key_config_list_bytes()),
            format!("0029010020{}000400010001", hex(&cfg.public_key))
        );
    }

    #[test]
    fn decode_len_bytes_rejects_overflow_without_panicking() {
        // 8-byte QUIC varint encoding 2^62 - 1 (0x3fff_ffff_ffff_ffff)
        let malicious = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        let mut pos = 0usize;
        assert_eq!(
            decode_len_bytes(&malicious, &mut pos),
            Err(OhttpError::InvalidBhttp)
        );
    }
}
