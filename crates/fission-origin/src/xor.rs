use data_encoding::HEXLOWER;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

pub const MIN_SHARES: usize = 2;
pub const MAX_SHARES: usize = 16;
pub const DEFAULT_AUTH_WINDOW_SECS: u64 = 300;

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

/// Sign `X-Elektrine-Split-Edge-Auth` matching `elektrine-edge::proxy::sign_split_edge_auth_header`.
pub fn sign_split_edge_auth(
    secret: &str,
    edge_id: &str,
    method: &str,
    host: &str,
    path: &str,
    now_secs: u64,
) -> String {
    let canonical = format!("split-edge\n{edge_id}\n{method}\n{host}\n{path}\n{now_secs}");
    sign_v1(secret, &canonical, now_secs)
}

/// Verify `X-Elektrine-Split-Edge-Auth` (or fallback `X-Elektrine-Origin-Auth`) in constant time.
pub fn verify_split_edge_auth(
    secret: &str,
    edge_id: &str,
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
    let canonical = format!("split-edge\n{edge_id}\n{method}\n{host}\n{path}\n{ts}");
    verify_v1_sig(secret, &canonical, expected_hex)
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
    fn split_edge_auth_verifies_and_rejects_tampered_edge_id() {
        let now = 1_750_000_000;
        let hdr = sign_split_edge_auth(
            "origin-secret-123",
            "ca-edge-01",
            "POST",
            "edge1.shop.test",
            "/api/split-xor/v1/exchange",
            now,
        );
        assert!(verify_split_edge_auth(
            "origin-secret-123",
            "ca-edge-01",
            "POST",
            "edge1.shop.test",
            "/api/split-xor/v1/exchange",
            &hdr,
            now + 10,
            300,
        ));
        assert!(!verify_split_edge_auth(
            "origin-secret-123",
            "nl-edge-01",
            "POST",
            "edge1.shop.test",
            "/api/split-xor/v1/exchange",
            &hdr,
            now + 10,
            300,
        ));
        assert!(!verify_split_edge_auth(
            "origin-secret-123",
            "ca-edge-01",
            "POST",
            "edge1.shop.test",
            "/api/split-xor/v1/exchange",
            &hdr,
            now + 600,
            300,
        ));
    }
}
