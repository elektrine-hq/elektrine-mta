use data_encoding::{HEXLOWER, HEXLOWER_PERMISSIVE};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const MIN_SHARES: usize = 2;
pub const MAX_SHARES: usize = 16;
pub const DEFAULT_AUTH_WINDOW_SECS: u64 = 300;
pub const FXR1_MAGIC: &[u8; 4] = b"FXR1";
pub const FXW1_MAGIC: &[u8; 4] = b"FXW1";

const SPLIT_EDGE_KDF_SALT: &[u8] = b"elektrine-split-edge-kdf-v2";
const SPLIT_EDGE_KDF_INFO_PREFIX: &[u8] = b"split-edge-key-v2:";
const SPLIT_EDGE_PREKEY_PREFIX: &str = "edgek2:";

const FXR1_KEY_DOMAIN: &[u8] = b"elektrine-fission-xor-key-v1\0";
const FXR1_REQ_DOMAIN: &[u8] = b"elektrine-fission-xor-v1:req\0";
const FXR1_RESP_DOMAIN: &[u8] = b"elektrine-fission-xor-v1:resp\0";

const FXW1_KEY_DOMAIN: &[u8] = b"elektrine-fission-ws-key-v1\0";
const FXW1_FRAME_DOMAIN: &[u8] = b"elektrine-fission-ws-v1\0";

/// Returns lowercase hex SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    HEXLOWER.encode(&digest)
}

/// Split `plaintext` into `m` information-theoretically secure XOR shares (`2 <= m <= 16`).
///
/// Shares `0..m-1` are fresh CSPRNG random masks; share `m-1` is
/// `plaintext XOR mask_0 XOR ... XOR mask_{m-2}`.
pub fn split_shares(plaintext: &[u8], m: usize) -> Result<Vec<Vec<u8>>, &'static str> {
    if !(MIN_SHARES..=MAX_SHARES).contains(&m) {
        return Err("invalid_share_count");
    }
    let len = plaintext.len();
    let mut shares = Vec::with_capacity(m);
    let mut final_share = plaintext.to_vec();

    for _ in 0..(m - 1) {
        let mut mask = vec![0u8; len];
        if len > 0 {
            getrandom::fill(&mut mask).map_err(|_| "csprng_failed")?;
        }
        for (dst, &b) in final_share.iter_mut().zip(mask.iter()) {
            *dst ^= b;
        }
        shares.push(mask);
    }
    shares.push(final_share);
    Ok(shares)
}

/// Recombine `m` equal-length XOR shares back into plaintext.
pub fn recombine_shares(shares: &[Vec<u8>]) -> Result<Vec<u8>, &'static str> {
    let m = shares.len();
    if !(MIN_SHARES..=MAX_SHARES).contains(&m) {
        return Err("invalid_share_count");
    }
    let len = shares[0].len();
    if shares.iter().any(|s| s.len() != len) {
        return Err("share_length_mismatch");
    }
    let mut out = vec![0u8; len];
    for share in shares {
        for (dst, &b) in out.iter_mut().zip(share.iter()) {
            *dst ^= b;
        }
    }
    Ok(out)
}

/// Derives the 32-byte `FXR1` MAC key from `sid` and the 32-byte CSPRNG `mac_seed`.
pub fn derive_fxr1_mac_key(sid: &str, mac_seed: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha256::new();
    hasher.update(FXR1_KEY_DOMAIN);
    hasher.update(sid.as_bytes());
    hasher.update(mac_seed);
    let digest = hasher.finalize();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&digest);
    out
}

fn compute_fxr1_tag(mac_key: &[u8; 32], is_req: bool, sid: &str, payload: &[u8]) -> [u8; 32] {
    let domain = if is_req {
        FXR1_REQ_DOMAIN
    } else {
        FXR1_RESP_DOMAIN
    };
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(mac_key)
        .expect("HMAC-SHA256 accepts 32-byte key");
    mac.update(domain);
    mac.update(sid.as_bytes());
    mac.update(payload);
    let mut out = [0u8; 32];
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

/// Wraps an HTTP inner payload in an authenticated `FXR1` XOR envelope:
/// `<<"FXR1", mac_seed::32, tag::32, payload::binary>>`.
pub fn wrap_fxr1_request(
    sid: &str,
    payload: &[u8],
) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), &'static str> {
    let mut mac_seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *mac_seed).map_err(|_| "csprng_failed")?;
    let mac_key = derive_fxr1_mac_key(sid, &mac_seed);
    let tag = compute_fxr1_tag(&mac_key, true, sid, payload);

    let mut out = Vec::with_capacity(4 + 32 + 32 + payload.len());
    out.extend_from_slice(FXR1_MAGIC);
    out.extend_from_slice(&*mac_seed);
    out.extend_from_slice(&tag);
    out.extend_from_slice(payload);
    Ok((out, mac_key))
}

/// Unwraps and verifies an `FXR1` HTTP request envelope in constant time.
/// Rejects raw/unframed payloads and any single-edge bit-flip.
pub fn unwrap_fxr1_request(
    sid: &str,
    framed: &[u8],
) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), &'static str> {
    if framed.len() < 4 + 32 + 32 || &framed[0..4] != FXR1_MAGIC {
        return Err("invalid_fxr1_envelope");
    }
    let mut mac_seed = Zeroizing::new([0u8; 32]);
    mac_seed.copy_from_slice(&framed[4..36]);
    let provided_tag = &framed[36..68];
    let payload = &framed[68..];

    let mac_key = derive_fxr1_mac_key(sid, &mac_seed);
    let expected_tag = compute_fxr1_tag(&mac_key, true, sid, payload);
    if !bool::from(provided_tag.ct_eq(&expected_tag)) {
        return Err("fxr1_mac_mismatch");
    }
    Ok((payload.to_vec(), mac_key))
}

/// Wraps an HTTP inner response payload in `<<"FXR1", tag::32, resp_payload::binary>>`.
pub fn wrap_fxr1_response(mac_key: &[u8; 32], sid: &str, resp_payload: &[u8]) -> Vec<u8> {
    let tag = compute_fxr1_tag(mac_key, false, sid, resp_payload);
    let mut out = Vec::with_capacity(4 + 32 + resp_payload.len());
    out.extend_from_slice(FXR1_MAGIC);
    out.extend_from_slice(&tag);
    out.extend_from_slice(resp_payload);
    out
}

/// Unwraps and verifies an `FXR1` HTTP response envelope in constant time.
pub fn unwrap_fxr1_response(
    mac_key: &[u8; 32],
    sid: &str,
    framed: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if framed.len() < 4 + 32 || &framed[0..4] != FXR1_MAGIC {
        return Err("invalid_fxr1_response");
    }
    let provided_tag = &framed[4..36];
    let payload = &framed[36..];
    let expected_tag = compute_fxr1_tag(mac_key, false, sid, payload);
    if !bool::from(provided_tag.ct_eq(&expected_tag)) {
        return Err("fxr1_response_mac_mismatch");
    }
    Ok(payload.to_vec())
}

/// Derives the 32-byte `FXW1` WebSocket MAC key from `sid` and the 32-byte CSPRNG `mac_seed`.
pub fn derive_fxw1_mac_key(sid: &str, mac_seed: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha256::new();
    hasher.update(FXW1_KEY_DOMAIN);
    hasher.update(sid.as_bytes());
    hasher.update(mac_seed);
    let digest = hasher.finalize();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&digest);
    out
}

fn compute_fxw1_tag(
    mac_key: &[u8; 32],
    sid: &str,
    dir: u8,
    seq: u32,
    flag: u8,
    plain: &[u8],
) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(mac_key)
        .expect("HMAC-SHA256 accepts 32-byte key");
    mac.update(FXW1_FRAME_DOMAIN);
    mac.update(sid.as_bytes());
    mac.update(&[dir]);
    mac.update(&seq.to_be_bytes());
    mac.update(&[flag]);
    mac.update(plain);
    let mut out = [0u8; 32];
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

/// Wraps the initial client WebSocket frame in `<<"FXW1", mac_seed::32, tag::32, plain::binary>>`.
pub fn wrap_fxw1_init(
    sid: &str,
    seq: u32,
    flag: u8,
    plain: &[u8],
) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), &'static str> {
    let mut mac_seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *mac_seed).map_err(|_| "csprng_failed")?;
    let mac_key = derive_fxw1_mac_key(sid, &mac_seed);
    let tag = compute_fxw1_tag(&mac_key, sid, 1, seq, flag, plain);

    let mut out = Vec::with_capacity(4 + 32 + 32 + plain.len());
    out.extend_from_slice(FXW1_MAGIC);
    out.extend_from_slice(&*mac_seed);
    out.extend_from_slice(&tag);
    out.extend_from_slice(plain);
    Ok((out, mac_key))
}

/// Unwraps and verifies the initial client `FXW1` WebSocket frame in constant time.
pub fn unwrap_fxw1_init(
    sid: &str,
    seq: u32,
    flag: u8,
    framed: &[u8],
) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), &'static str> {
    if framed.len() < 4 + 32 + 32 || &framed[0..4] != FXW1_MAGIC {
        return Err("invalid_fxw1_init");
    }
    let mut mac_seed = Zeroizing::new([0u8; 32]);
    mac_seed.copy_from_slice(&framed[4..36]);
    let provided_tag = &framed[36..68];
    let plain = &framed[68..];

    let mac_key = derive_fxw1_mac_key(sid, &mac_seed);
    let expected_tag = compute_fxw1_tag(&mac_key, sid, 1, seq, flag, plain);
    if !bool::from(provided_tag.ct_eq(&expected_tag)) {
        return Err("fxw1_init_mac_mismatch");
    }
    Ok((plain.to_vec(), mac_key))
}

/// Wraps a subsequent `FXW1` WebSocket frame (`dir=1` c2s, `dir=2` s2c).
pub fn wrap_fxw1_frame(
    mac_key: &[u8; 32],
    sid: &str,
    dir: u8,
    seq: u32,
    flag: u8,
    plain: &[u8],
) -> Vec<u8> {
    let tag = compute_fxw1_tag(mac_key, sid, dir, seq, flag, plain);
    let mut out = Vec::with_capacity(4 + 32 + plain.len());
    out.extend_from_slice(FXW1_MAGIC);
    out.extend_from_slice(&tag);
    out.extend_from_slice(plain);
    out
}

/// Unwraps and verifies a subsequent `FXW1` WebSocket frame (`dir=1` c2s, `dir=2` s2c).
pub fn unwrap_fxw1_frame(
    mac_key: &[u8; 32],
    sid: &str,
    dir: u8,
    seq: u32,
    flag: u8,
    framed: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if framed.len() < 4 + 32 || &framed[0..4] != FXW1_MAGIC {
        return Err("invalid_fxw1_frame");
    }
    let provided_tag = &framed[4..36];
    let plain = &framed[36..];
    let expected_tag = compute_fxw1_tag(mac_key, sid, dir, seq, flag, plain);
    if !bool::from(provided_tag.ct_eq(&expected_tag)) {
        return Err("fxw1_frame_mac_mismatch");
    }
    Ok(plain.to_vec())
}

/// Resolves the 32-byte per-edge signing key `K_edge` matching
/// `elektrine-edge::proxy::derive_split_edge_key`.
pub fn derive_split_edge_key(secret: &str, edge_id: &str) -> Option<Zeroizing<[u8; 32]>> {
    let trimmed = secret.trim();
    if trimmed.is_empty() || edge_id.is_empty() {
        return None;
    }
    if let Some(hex_key) = trimmed.strip_prefix(SPLIT_EDGE_PREKEY_PREFIX) {
        if hex_key.len() != 64 {
            return None;
        }
        let decoded = HEXLOWER_PERMISSIVE.decode(hex_key.as_bytes()).ok()?;
        let arr: [u8; 32] = decoded.try_into().ok()?;
        return Some(Zeroizing::new(arr));
    }

    let mut extract = <Hmac<Sha256> as KeyInit>::new_from_slice(SPLIT_EDGE_KDF_SALT)
        .expect("HMAC-SHA256 accepts any key length");
    extract.update(trimmed.as_bytes());
    let mut prk = Zeroizing::new([0u8; 32]);
    prk.copy_from_slice(&extract.finalize().into_bytes());

    let mut expand = <Hmac<Sha256> as KeyInit>::new_from_slice(&*prk)
        .expect("HMAC-SHA256 accepts 32-byte PRK");
    expand.update(SPLIT_EDGE_KDF_INFO_PREFIX);
    expand.update(edge_id.as_bytes());
    expand.update(&[0x01]);
    let okm = expand.finalize().into_bytes();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&okm);
    Some(out)
}

/// Sign `X-Elektrine-Origin-Auth` matching `elektrine-edge::proxy::sign_origin_auth_header`.
pub fn sign_origin_auth(
    secret: &str,
    method: &str,
    host: &str,
    path: &str,
    now_secs: u64,
) -> String {
    let canonical = format!("{method}\n{host}\n{path}\n{now_secs}");
    sign_v1(secret, &canonical, now_secs)
}

/// Sign `X-Elektrine-Split-Edge-Auth` v2 with an explicit nonce.
#[allow(clippy::too_many_arguments)]
pub fn sign_split_edge_auth_with_nonce(
    secret: &str,
    edge_id: &str,
    method: &str,
    host: &str,
    path: &str,
    body_sha256_hex: &str,
    now_secs: u64,
    nonce_hex: &str,
) -> Option<String> {
    let k_edge = derive_split_edge_key(secret, edge_id)?;
    let method_upper = method.to_ascii_uppercase();
    let canonical = format!(
        "split-edge-v2\n{edge_id}\n{method_upper}\n{host}\n{path}\n{now_secs}\n{nonce_hex}\n{body_sha256_hex}"
    );
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&*k_edge)
        .expect("HMAC-SHA256 accepts 32-byte key");
    mac.update(canonical.as_bytes());
    let hex_sig = HEXLOWER.encode(&mac.finalize().into_bytes());
    Some(format!("v2={now_secs}.{nonce_hex}.{hex_sig}"))
}

/// Sign `X-Elektrine-Split-Edge-Auth` v2 with a fresh 16-byte CSPRNG nonce.
pub fn sign_split_edge_auth(
    secret: &str,
    edge_id: &str,
    method: &str,
    host: &str,
    path: &str,
    body_sha256_hex: &str,
    now_secs: u64,
) -> Option<String> {
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).ok()?;
    let nonce_hex = HEXLOWER.encode(&nonce);
    sign_split_edge_auth_with_nonce(
        secret,
        edge_id,
        method,
        host,
        path,
        body_sha256_hex,
        now_secs,
        &nonce_hex,
    )
}

/// Verify `X-Elektrine-Split-Edge-Auth` v2 in constant time, returning the verified
/// canonical lowercase nonce on success for replay-cache tracking. Rejects legacy `v1=`.
#[allow(clippy::too_many_arguments)]
pub fn verify_split_edge_auth(
    secret: &str,
    edge_id: &str,
    method: &str,
    host: &str,
    path: &str,
    body_sha256_hex: &str,
    header_val: &str,
    now_secs: u64,
    max_skew_secs: u64,
) -> Option<String> {
    let (ts, nonce_hex, provided_hex) = parse_v2_header(header_val)?;
    if now_secs.abs_diff(ts) > max_skew_secs {
        return None;
    }
    let k_edge = derive_split_edge_key(secret, edge_id)?;
    let Ok(provided_bytes) = HEXLOWER.decode(provided_hex.as_bytes()) else {
        return None;
    };
    let method_upper = method.to_ascii_uppercase();
    let canonical = format!(
        "split-edge-v2\n{edge_id}\n{method_upper}\n{host}\n{path}\n{ts}\n{nonce_hex}\n{body_sha256_hex}"
    );
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&*k_edge)
        .expect("HMAC-SHA256 accepts 32-byte key");
    mac.update(canonical.as_bytes());
    let computed = mac.finalize().into_bytes();
    if provided_bytes.len() == computed.len()
        && bool::from(provided_bytes.as_slice().ct_eq(&computed))
    {
        Some(nonce_hex.to_string())
    } else {
        None
    }
}

pub fn verify_origin_auth(
    secret: &str,
    method: &str,
    host: &str,
    path: &str,
    header_val: &str,
    now_secs: u64,
    max_skew_secs: u64,
) -> bool {
    let Some((ts, expected_hex)) = parse_v1_header(header_val) else {
        return false;
    };
    if now_secs.abs_diff(ts) > max_skew_secs {
        return false;
    }
    let canonical = format!("{method}\n{host}\n{path}\n{ts}");
    verify_v1_sig(secret, &canonical, expected_hex)
}

fn sign_v1(secret: &str, canonical: &str, ts: u64) -> String {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes())
        .expect("HMAC-SHA256 accepts any key length");
    mac.update(canonical.as_bytes());
    let hex_sig = HEXLOWER.encode(&mac.finalize().into_bytes());
    format!("v1={ts}.{hex_sig}")
}

fn verify_v1_sig(secret: &str, canonical: &str, provided_hex: &str) -> bool {
    let Ok(provided_bytes) = HEXLOWER.decode(provided_hex.as_bytes()) else {
        return false;
    };
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes())
        .expect("HMAC-SHA256 accepts any key length");
    mac.update(canonical.as_bytes());
    let computed = mac.finalize().into_bytes();
    provided_bytes.len() == computed.len() && bool::from(provided_bytes.as_slice().ct_eq(&computed))
}

fn parse_v1_header(val: &str) -> Option<(u64, &str)> {
    let rest = val.trim().strip_prefix("v1=")?;
    let (ts_str, hex_sig) = rest.split_once('.')?;
    if hex_sig.len() != 64 {
        return None;
    }
    let ts: u64 = ts_str.parse().ok()?;
    Some((ts, hex_sig))
}

fn parse_v2_header(val: &str) -> Option<(u64, &str, &str)> {
    let rest = val.trim().strip_prefix("v2=")?;
    let mut parts = rest.split('.');
    let ts_str = parts.next()?;
    let nonce_hex = parts.next()?;
    let mac_hex = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if !(16..=64).contains(&nonce_hex.len())
        || !nonce_hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    if mac_hex.len() != 64
        || !mac_hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let ts: u64 = ts_str.parse().ok()?;
    Some((ts, nonce_hex, mac_hex))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_m_of_m_shares_from_2_to_5() {
        let payload = b"{\"method\":\"POST\",\"path\":\"/login\",\"body\":\"hunter2\"}";
        for m in 2..=5 {
            let shares = split_shares(payload, m).unwrap();
            assert_eq!(shares.len(), m);
            for s in &shares {
                assert_eq!(s.len(), payload.len());
                assert_ne!(s.as_slice(), payload.as_slice());
            }
            let recovered = recombine_shares(&shares).unwrap();
            assert_eq!(recovered, payload);
        }
    }

    #[test]
    fn rejects_invalid_share_counts_and_mismatched_lengths() {
        assert!(split_shares(b"hi", 1).is_err());
        assert!(split_shares(b"hi", 17).is_err());
        assert!(recombine_shares(&[vec![1, 2], vec![1]]).is_err());
    }

    #[test]
    fn split_edge_auth_v2_verifies_binds_body_and_isolates_per_edge_keys() {
        let now = 1_750_000_000;
        let master = "origin-secret-123";
        let body_hash = sha256_hex(b"{\"sid\":\"abc\",\"slot\":1}");
        let other_body_hash = sha256_hex(b"{\"sid\":\"abc\",\"slot\":2}");

        // Provision Edge A with ONLY its HKDF-derived per-edge key (edgek2:<hex>).
        let k_edge_a = derive_split_edge_key(master, "ca-edge-01").unwrap();
        let edge_a_prekey = format!("edgek2:{}", HEXLOWER.encode(&*k_edge_a));

        let hdr = sign_split_edge_auth(
            &edge_a_prekey,
            "ca-edge-01",
            "POST",
            "edge1.shop.test",
            "/api/split-xor/v1/exchange",
            &body_hash,
            now,
        )
        .unwrap();
        assert!(hdr.starts_with("v2="));

        // Origin verifies Edge A using master secret.
        assert!(verify_split_edge_auth(
            master,
            "ca-edge-01",
            "POST",
            "edge1.shop.test",
            "/api/split-xor/v1/exchange",
            &body_hash,
            &hdr,
            now + 10,
            300,
        )
        .is_some());

        // Body modification breaks MAC.
        assert!(verify_split_edge_auth(
            master,
            "ca-edge-01",
            "POST",
            "edge1.shop.test",
            "/api/split-xor/v1/exchange",
            &other_body_hash,
            &hdr,
            now + 10,
            300,
        )
        .is_none());

        // Compromised Edge A cannot forge Edge B even if it tries to sign for nl-edge-01 with its key.
        let forged_b = sign_split_edge_auth(
            &edge_a_prekey,
            "nl-edge-01",
            "POST",
            "edge1.shop.test",
            "/api/split-xor/v1/exchange",
            &body_hash,
            now,
        )
        .unwrap();
        assert!(verify_split_edge_auth(
            master,
            "nl-edge-01",
            "POST",
            "edge1.shop.test",
            "/api/split-xor/v1/exchange",
            &body_hash,
            &forged_b,
            now + 10,
            300,
        )
        .is_none());

        // Skew outside window fails.
        assert!(verify_split_edge_auth(
            master,
            "ca-edge-01",
            "POST",
            "edge1.shop.test",
            "/api/split-xor/v1/exchange",
            &body_hash,
            &hdr,
            now + 600,
            300,
        )
        .is_none());

        // Legacy v1 header is rejected.
        let legacy_v1 = sign_origin_auth(master, "POST", "edge1.shop.test", "/api/split-xor/v1/exchange", now);
        assert!(verify_split_edge_auth(
            master,
            "ca-edge-01",
            "POST",
            "edge1.shop.test",
            "/api/split-xor/v1/exchange",
            &body_hash,
            &legacy_v1,
            now,
            300,
        )
        .is_none());
    }

    #[test]
    fn fxr1_envelope_roundtrips_and_rejects_raw_or_bit_flipped_shares() {
        let sid = "aabbccddeeff00112233445566778899";
        let payload = br#"{"method":"POST","path":"/login","headers":[],"body_b64":""}"#;
        let (framed, key) = wrap_fxr1_request(sid, payload).unwrap();
        let shares = split_shares(&framed, 2).unwrap();

        let recombined = recombine_shares(&shares).unwrap();
        let (unwrapped, server_key) = unwrap_fxr1_request(sid, &recombined).unwrap();
        assert_eq!(unwrapped, payload);
        assert_eq!(&*server_key, &*key);

        // Wrong sid fails.
        assert!(unwrap_fxr1_request("11111111111111111111111111111111", &recombined).is_err());

        // Raw unframed payload fails.
        assert!(unwrap_fxr1_request(sid, payload).is_err());

        // Single-edge bit-flip anywhere in share 0 fails.
        for flip_pos in [0, 4, 36, 68, framed.len() - 1] {
            let mut tampered = shares.clone();
            tampered[0][flip_pos] ^= 0x01;
            let bad_recombined = recombine_shares(&tampered).unwrap();
            assert!(
                unwrap_fxr1_request(sid, &bad_recombined).is_err(),
                "bit-flip at offset {flip_pos} must be detected"
            );
        }

        // Response roundtrip and bit-flip detection.
        let resp = br#"{"status":200}"#;
        let framed_resp = wrap_fxr1_response(&server_key, sid, resp);
        assert_eq!(unwrap_fxr1_response(&key, sid, &framed_resp).unwrap(), resp);
        let mut flipped_resp = framed_resp.clone();
        *flipped_resp.last_mut().unwrap() ^= 0x80;
        assert!(unwrap_fxr1_response(&key, sid, &flipped_resp).is_err());
    }

    #[test]
    fn fxw1_ws_envelope_roundtrips_and_rejects_tampering_or_reordering() {
        let sid = "0123456789abcdef0123456789abcdef";
        let (init_framed, key) = wrap_fxw1_init(sid, 0, 0x2, b"hello-ws").unwrap();
        let (plain, server_key) = unwrap_fxw1_init(sid, 0, 0x2, &init_framed).unwrap();
        assert_eq!(plain, b"hello-ws");
        assert_eq!(&*server_key, &*key);

        // Next frame c2s seq=1.
        let f1 = wrap_fxw1_frame(&key, sid, 1, 1, 0x2, b"msg-2");
        assert_eq!(unwrap_fxw1_frame(&server_key, sid, 1, 1, 0x2, &f1).unwrap(), b"msg-2");
        // Reordered seq=2 fails.
        assert!(unwrap_fxw1_frame(&server_key, sid, 1, 2, 0x2, &f1).is_err());
        // Wrong direction fails.
        assert!(unwrap_fxw1_frame(&server_key, sid, 2, 1, 0x2, &f1).is_err());
        // Raw unframed WS message fails.
        assert!(unwrap_fxw1_init(sid, 0, 0x2, b"hello-ws").is_err());
    }
}
