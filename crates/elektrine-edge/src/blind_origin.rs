//! Blind Control Plane origin unsealer for `elektrine-edge`.
//!
//! Customer origin IPs, ports, backup origin URLs, and origin auth secrets can be
//! sealed client-side in the browser directly to Monarch's 2-of-N P-256 sealing
//! public key (`key_id = "origin_seal_p256"`). The control-plane Postgres DB only
//! stores the opaque `sealed_origin` envelope and a non-routable sentinel
//! (`sealed.elektrine.invalid`).
//!
//! On `ConfigBundle` sync, this unsealer computes a content digest of each sealed
//! envelope, hits its bounded in-RAM cache on steady-state polls (zero per-request
//! overhead), and on cache miss fetches two partial P-256 ECDH shares over
//! WireGuard from Monarch (`/api/v1/p256/ecdh-share`), decrypts AES-256-GCM in
//! RAM, and validates every decrypted target against SSRF rules before inserting
//! into `OriginTable`.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use data_encoding::{BASE64, HEXLOWER, HEXLOWER_PERMISSIVE};
use elektrine_core::{open_blind_origin_p256, p256_ecdh_combine_partial_shares};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config_sync::OriginEntry;
use crate::ssrf;
use crate::threshold_tls::{MonarchConnPool, MonarchThresholdP256TlsConfig};

const MAX_SEALED_ORIGIN_CACHE_ENTRIES: usize = 4_096;
const MAX_SEALED_ORIGIN_CIPHERTEXT_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct SealedOriginEnvelope {
    pub v: u8,
    pub key_id: String,
    pub epk_hex: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    #[serde(default)]
    pub owner_envelope: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DecryptedOriginSecrets {
    #[serde(default)]
    pub origin_scheme: Option<String>,
    pub origin_host: String,
    #[serde(default)]
    pub origin_port: Option<u16>,
    #[serde(default)]
    pub origin_host_header: Option<String>,
    #[serde(default)]
    pub origin_auth_secret: Option<String>,
    #[serde(default)]
    pub origin_tls_spki_sha256: Option<String>,
    #[serde(default)]
    pub backup_origin_urls: Vec<String>,
}

impl SealedOriginEnvelope {
    pub fn digest_hex(&self, host: &str) -> String {
        let mut h = Sha256::new();
        h.update(b"elektrine-blind-origin-cache-v1\0");
        h.update(host.trim().to_ascii_lowercase().as_bytes());
        h.update(b"\0");
        h.update([self.v]);
        h.update(self.key_id.as_bytes());
        h.update(b"\0");
        h.update(self.epk_hex.as_bytes());
        h.update(b"\0");
        h.update(self.nonce_b64.as_bytes());
        h.update(b"\0");
        h.update(self.ciphertext_b64.as_bytes());
        HEXLOWER.encode(&h.finalize())
    }
}

pub struct BlindOriginUnsealer {
    monarch_cfg: MonarchThresholdP256TlsConfig,
    conn_pool: MonarchConnPool,
    cache: Mutex<HashMap<String, DecryptedOriginSecrets>>,
}

impl BlindOriginUnsealer {
    pub fn new(monarch_cfg: MonarchThresholdP256TlsConfig) -> Self {
        Self {
            monarch_cfg,
            conn_pool: MonarchConnPool::default(),
            cache: Mutex::new(HashMap::new()),
        }
    }

    pub fn from_env(site_name: &str, platform_domain: &str) -> Option<Self> {
        let cfg = MonarchThresholdP256TlsConfig::from_env(site_name, platform_domain)?;
        Some(Self::new(cfg))
    }

    pub fn unseal_entry_sync(
        &self,
        host: &str,
        envelope: &SealedOriginEnvelope,
        blocked_edge_ips: &[IpAddr],
    ) -> Result<DecryptedOriginSecrets, String> {
        if envelope.v != 1 {
            return Err("unsupported sealed_origin version".to_string());
        }
        let key_id = envelope.key_id.trim();
        if !(key_id.starts_with("origin_seal") || key_id.starts_with("blind_seal")) {
            return Err("sealed_origin key_id must start with origin_seal or blind_seal".to_string());
        }
        let cache_key = envelope.digest_hex(host);
        if let Ok(cache) = self.cache.lock()
            && let Some(hit) = cache.get(&cache_key)
        {
            return Ok(hit.clone());
        }

        let epk_vec = HEXLOWER_PERMISSIVE
            .decode(envelope.epk_hex.trim().as_bytes())
            .map_err(|_| "invalid sealed_origin epk_hex".to_string())?;
        if epk_vec.len() != 65 {
            return Err("sealed_origin epk_hex must be 65 bytes uncompressed P-256 point".to_string());
        }
        let nonce_vec = BASE64
            .decode(envelope.nonce_b64.trim().as_bytes())
            .map_err(|_| "invalid sealed_origin nonce_b64".to_string())?;
        if nonce_vec.len() != 12 {
            return Err("sealed_origin nonce_b64 must be 12 bytes".to_string());
        }
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&nonce_vec);

        let ciphertext = BASE64
            .decode(envelope.ciphertext_b64.trim().as_bytes())
            .map_err(|_| "invalid sealed_origin ciphertext_b64".to_string())?;
        if ciphertext.len() < 16 || ciphertext.len() > MAX_SEALED_ORIGIN_CIPHERTEXT_BYTES {
            return Err("invalid sealed_origin ciphertext size".to_string());
        }

        let shared_x = self.fetch_threshold_ecdh_shared_x(key_id, &envelope.epk_hex, host)?;
        let plaintext = open_blind_origin_p256(&shared_x, host, &nonce, &ciphertext)
            .map_err(|e| format!("failed decrypting sealed_origin: {e}"))?;
        let secrets: DecryptedOriginSecrets = serde_json::from_slice(&plaintext)
            .map_err(|e| format!("invalid decrypted sealed_origin JSON: {e}"))?;
        validate_decrypted_origin_secrets(&secrets, blocked_edge_ips)?;

        if let Ok(mut cache) = self.cache.lock() {
            if cache.len() >= MAX_SEALED_ORIGIN_CACHE_ENTRIES {
                cache.clear();
            }
            cache.insert(cache_key, secrets.clone());
        }
        Ok(secrets)
    }

    fn fetch_threshold_ecdh_shared_x(
        &self,
        key_id: &str,
        epk_hex: &str,
        host: &str,
    ) -> Result<zeroize::Zeroizing<[u8; 32]>, String> {
        let urls = &self.monarch_cfg.monarch_urls;
        if urls.len() < 2 {
            return Err("blind origin unsealing requires >= 2 Monarch URLs".to_string());
        }
        // Discover active node_ids for this key_id from available Monarch nodes.
        let mut ready: Vec<(&str, u16)> = Vec::new();
        for url in urls {
            if let Ok(node_id) = query_monarch_key_node_id(
                &self.conn_pool,
                url,
                &self.monarch_cfg.api_key,
                key_id,
            ) {
                ready.push((url.as_str(), node_id));
                if ready.len() == 2 {
                    break;
                }
            }
        }
        if ready.len() < 2 {
            return Err(format!(
                "fewer than 2 Monarch nodes hold key_id={key_id} for blind origin unsealing"
            ));
        }
        let (url_a, id_a) = ready[0];
        let (url_b, id_b) = ready[1];
        let share_a = request_monarch_ecdh_share(
            &self.conn_pool,
            url_a,
            &self.monarch_cfg.api_key,
            key_id,
            id_b,
            epk_hex,
            host,
        )?;
        let share_b = request_monarch_ecdh_share(
            &self.conn_pool,
            url_b,
            &self.monarch_cfg.api_key,
            key_id,
            id_a,
            epk_hex,
            host,
        )?;
        p256_ecdh_combine_partial_shares(&share_a, &share_b)
            .map_err(|e| format!("failed combining Monarch ECDH shares: {e}"))
    }
}

/// Validates decrypted blind-origin targets strictly against SSRF (loopback,
/// RFC1918, link-local, CGNAT/WireGuard `100.64.0.0/10`, and edge pool IPs).
pub fn validate_decrypted_origin_secrets(
    secrets: &DecryptedOriginSecrets,
    blocked_edge_ips: &[IpAddr],
) -> Result<(), String> {
    let origin_host = secrets.origin_host.trim();
    if origin_host.is_empty()
        || origin_host.len() > 253
        || origin_host.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err("invalid decrypted origin_host".to_string());
    }
    if ssrf::is_forbidden_hostname(origin_host) {
        return Err(format!(
            "decrypted origin_host {origin_host} rejected by SSRF filter"
        ));
    }
    let norm_origin = ssrf::normalize_host(origin_host);
    if let Ok(ip) = norm_origin.parse::<IpAddr>() {
        let canon = ssrf::canonicalize_ip(ip);
        if ssrf::is_forbidden_ip(canon) || ssrf::is_ip_blocked(canon, blocked_edge_ips) {
            return Err(format!(
                "decrypted origin_host IP {ip} rejected by SSRF filter"
            ));
        }
    }
    if let Some(ref hh) = secrets.origin_host_header {
        let trimmed_hh = hh.trim();
        if !trimmed_hh.is_empty() && !crate::config_sync::is_valid_rfc9110_host_header(trimmed_hh) {
            return Err("invalid decrypted origin_host_header".to_string());
        }
    }
    if let Some(ref scheme) = secrets.origin_scheme
        && !matches!(scheme.trim().to_ascii_lowercase().as_str(), "http" | "https")
    {
        return Err("invalid decrypted origin_scheme".to_string());
    }
    if let Some(port) = secrets.origin_port
        && port == 0
    {
        return Err("invalid decrypted origin_port".to_string());
    }
    for backup in &secrets.backup_origin_urls {
        let trimmed = backup.trim();
        let Some((_, rest)) = trimmed.split_once("://") else {
            return Err("invalid decrypted backup_origin_url".to_string());
        };
        let authority = rest.split('/').next().unwrap_or(rest).trim();
        let host_part = if let Some(b) = authority.strip_prefix('[') {
            b.split(']').next().unwrap_or("")
        } else {
            authority.split(':').next().unwrap_or("")
        };
        if host_part.is_empty() || ssrf::is_forbidden_hostname(host_part) {
            return Err("decrypted backup_origin_url rejected by SSRF filter".to_string());
        }
        let norm_backup = ssrf::normalize_host(host_part);
        if let Ok(ip) = norm_backup.parse::<IpAddr>() {
            let canon = ssrf::canonicalize_ip(ip);
            if ssrf::is_forbidden_ip(canon) || ssrf::is_ip_blocked(canon, blocked_edge_ips) {
                return Err("decrypted backup_origin_url IP rejected by SSRF filter".to_string());
            }
        }
    }
    Ok(())
}

pub fn apply_decrypted_secrets_to_entry(entry: &mut OriginEntry, secrets: DecryptedOriginSecrets) {
    entry.origin_host = Some(secrets.origin_host.trim().to_string());
    if let Some(scheme) = secrets.origin_scheme {
        entry.origin_scheme = Some(scheme.trim().to_ascii_lowercase());
    }
    if let Some(port) = secrets.origin_port {
        entry.origin_port = Some(port);
    }
    if let Some(hh) = crate::config_sync::sanitize_origin_host_header(
        secrets.origin_host_header.as_deref(),
    ) {
        entry.origin_host_header = Some(hh);
    }
    if let Some(auth) = secrets.origin_auth_secret {
        let trimmed = auth.trim();
        if trimmed.len() >= 16 && trimmed.len() <= 256 {
            entry.origin_auth_secret = Some(trimmed.to_string());
        }
    }
    if let Some(pin) = secrets.origin_tls_spki_sha256 {
        let trimmed = pin.trim().to_ascii_lowercase();
        if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            entry.origin_tls_spki_sha256 = Some(trimmed);
        }
    }
    if !secrets.backup_origin_urls.is_empty() {
        entry.backup_origin_urls = secrets.backup_origin_urls.into_iter().take(4).collect();
    }
}

fn query_monarch_key_node_id(
    pool: &MonarchConnPool,
    url: &str,
    api_key: &str,
    key_id: &str,
) -> Result<u16, String> {
    let (status, json) = pool.get_json(url, "/api/v1/p256/keys", api_key, true)?;
    if status != 200 {
        return Err(format!("Monarch /api/v1/p256/keys returned HTTP {status}"));
    }
    let keys = json
        .get("keys")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "missing keys array".to_string())?;
    for item in keys {
        if item.get("key_id").and_then(|v| v.as_str()) == Some(key_id)
            && let Some(nid) = item.get("node_id").and_then(|v| v.as_u64())
            && let Ok(nid_u16) = u16::try_from(nid)
        {
            return Ok(nid_u16);
        }
    }
    Err(format!("key_id {key_id} not loaded on {url}"))
}

fn request_monarch_ecdh_share(
    pool: &MonarchConnPool,
    url: &str,
    api_key: &str,
    key_id: &str,
    peer_node_id: u16,
    epk_hex: &str,
    host: &str,
) -> Result<[u8; 65], String> {
    let body = serde_json::json!({
        "key_id": key_id,
        "peer_node_id": peer_node_id,
        "epk_hex": epk_hex,
        "host": host,
    })
    .to_string();
    let (status, json) = pool.post_json(
        url,
        "/api/v1/p256/ecdh-share",
        api_key,
        body.as_bytes(),
        true,
    )?;
    if status != 200 {
        return Err(format!("Monarch ecdh-share returned HTTP {status}: {json}"));
    }
    let pt_hex = json
        .get("partial_point_hex")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "missing partial_point_hex".to_string())?;
    let pt = HEXLOWER_PERMISSIVE
        .decode(pt_hex.as_bytes())
        .map_err(|_| "invalid partial_point_hex".to_string())?;
    pt.try_into()
        .map_err(|_| "partial_point_hex must be 65 bytes".to_string())
}

pub fn unseal_origins_in_place(
    unsealer: Option<&Arc<BlindOriginUnsealer>>,
    origins: &mut [OriginEntry],
    blocked_edge_ips: &[IpAddr],
) {
    let Some(unsealer) = unsealer else {
        return;
    };
    for entry in origins.iter_mut() {
        if entry.is_platform() {
            continue;
        }
        let Some(ref envelope) = entry.sealed_origin else {
            continue;
        };
        match unsealer.unseal_entry_sync(&entry.host, envelope, blocked_edge_ips) {
            Ok(secrets) => apply_decrypted_secrets_to_entry(entry, secrets),
            Err(err) => {
                eprintln!(
                    "WARNING: [elektrine-edge] failed unsealing blind origin for {}: {err}",
                    entry.host
                );
                // Fail closed: clear sentinel so edge never dials a bogus hostname.
                entry.origin_host = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn ssrf_validator_blocks_loopback_private_and_wireguard_cgnat_ips() {
        let blocked = vec![IpAddr::V4(Ipv4Addr::new(40, 160, 159, 164))];
        let ok = DecryptedOriginSecrets {
            origin_scheme: Some("https".to_string()),
            origin_host: "198.51.100.42".to_string(),
            origin_port: Some(443),
            origin_host_header: None,
            origin_auth_secret: None,
            origin_tls_spki_sha256: None,
            backup_origin_urls: vec!["https://203.0.113.10:443".to_string()],
        };
        assert!(validate_decrypted_origin_secrets(&ok, &blocked).is_ok());

        for evil in [
            "127.0.0.1",
            "10.0.0.1",
            "100.127.250.1",
            "169.254.169.254",
            "40.160.159.164",
            "::ffff:40.160.159.164",
            "[::ffff:40.160.159.164]",
            "::40.160.159.164",
            "localhost",
            "origin.internal",
        ] {
            let mut bad = ok.clone();
            bad.origin_host = evil.to_string();
            assert!(
                validate_decrypted_origin_secrets(&bad, &blocked).is_err(),
                "expected SSRF rejection for {evil}"
            );
        }

        // MED-15: backup_origin_urls must also reject IPv4-mapped IPv6 blocked edge IPs.
        let mut bad_backup = ok.clone();
        bad_backup.backup_origin_urls = vec!["https://[::ffff:40.160.159.164]:443".to_string()];
        assert!(validate_decrypted_origin_secrets(&bad_backup, &blocked).is_err());

        // LOW-09: decrypted origin_host_header with CRLF must be rejected.
        let mut bad_hh = ok;
        bad_hh.origin_host_header = Some("evil.example\r\nX-Injected: 1".to_string());
        assert!(validate_decrypted_origin_secrets(&bad_hh, &blocked).is_err());
    }
}
