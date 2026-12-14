use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use data_encoding::{BASE64, HEXLOWER_PERMISSIVE};
use ed25519_dalek::{Signature, VerifyingKey};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::attest::sha256_hex;
use crate::attested_rln::{AttestedRlnKeySet, RlnTrustedKeyEntry};
use crate::privacy_pass::PrivacyPassKeySet;
use crate::rules::EdgeRuleEntry;

#[derive(Debug, Default)]
pub struct EdgeMetrics {
    pub requests_total: AtomicU64,
    pub status_2xx: AtomicU64,
    pub status_4xx: AtomicU64,
    pub status_5xx: AtomicU64,
    pub bytes_total: AtomicU64,
    pub atomine_issued: AtomicU64,
    pub atomine_passed: AtomicU64,
    pub atomine_blocked: AtomicU64,
}

impl EdgeMetrics {
    pub fn record_response(&self, status: u16, bytes: usize) {
        self.requests_total.fetch_add(1, Ordering::Relaxed);
        self.bytes_total.fetch_add(bytes as u64, Ordering::Relaxed);
        match status {
            200..=299 => {
                self.status_2xx.fetch_add(1, Ordering::Relaxed);
            }
            400..=499 => {
                self.status_4xx.fetch_add(1, Ordering::Relaxed);
            }
            500..=599 => {
                self.status_5xx.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }

    pub fn snapshot(&self) -> serde_json::Value {
        serde_json::json!({
            "requests_total": self.requests_total.load(Ordering::Relaxed),
            "status_2xx": self.status_2xx.load(Ordering::Relaxed),
            "status_4xx": self.status_4xx.load(Ordering::Relaxed),
            "status_5xx": self.status_5xx.load(Ordering::Relaxed),
            "bytes_total": self.bytes_total.load(Ordering::Relaxed),
            "atomine_issued": self.atomine_issued.load(Ordering::Relaxed),
            "atomine_passed": self.atomine_passed.load(Ordering::Relaxed),
            "atomine_blocked": self.atomine_blocked.load(Ordering::Relaxed),
        })
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct OriginEntry {
    pub host: String,
    #[serde(rename = "type")]
    pub origin_type: String,
    #[serde(default)]
    pub origin_scheme: Option<String>,
    #[serde(default)]
    pub origin_host: Option<String>,
    #[serde(default)]
    pub origin_port: Option<u16>,
    #[serde(default)]
    pub origin_host_header: Option<String>,
    #[serde(default = "default_true")]
    pub atomine_gate: bool,
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default = "default_true")]
    pub strip_client_ip: bool,
    #[serde(default = "default_true")]
    pub origin_tls_verify: bool,
    #[serde(default)]
    pub send_edge_source_token: bool,
}

fn default_true() -> bool {
    true
}

fn default_mode() -> String {
    "confidential_l7".to_string()
}

#[derive(Debug, Default, Clone, Deserialize)]
pub struct EdgeIps {
    #[serde(default)]
    pub ipv4: Vec<String>,
    #[serde(default)]
    pub ipv6: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct OhttpRelayEntry {
    pub hostname: String,
    pub url: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ConfigBundle {
    pub site_id: u64,
    pub exp: String,
    pub etag: String,
    #[serde(default)]
    pub origins: Vec<OriginEntry>,
    #[serde(default)]
    pub rules: Vec<EdgeRuleEntry>,
    #[serde(default)]
    pub edge_ips: EdgeIps,
    #[serde(default)]
    pub atomine_secret_hex: Option<String>,
    #[serde(default)]
    pub privacy_pass_keys: Vec<String>,
    #[serde(default)]
    pub attested_rln_keys: Vec<RlnTrustedKeyEntry>,
    #[serde(default)]
    pub wasm_integrity_json: Option<String>,
    #[serde(default)]
    pub ohttp_relays: Vec<OhttpRelayEntry>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PlatformCertBundle {
    pub site_id: u64,
    pub domain: String,
    pub etag: String,
    #[serde(default)]
    pub exp: Option<String>,
    pub fullchain_pem: String,
    pub key_pem: String,
}

#[derive(Debug, Default, Clone)]
pub struct OriginTable {
    by_host: HashMap<String, OriginEntry>,
    rules: Vec<EdgeRuleEntry>,
    blocked_edge_ips: Vec<IpAddr>,
    atomine_secret: Option<Zeroizing<[u8; 32]>>,
    privacy_pass_keys: PrivacyPassKeySet,
    privacy_pass_keys_b64url: Vec<String>,
    attested_rln_keys: AttestedRlnKeySet,
    wasm_integrity_json: Option<String>,
    ohttp_relays: HashMap<String, String>,
    pub etag: Option<String>,
}

impl OriginTable {
    pub fn from_bundle(bundle: &ConfigBundle) -> Self {
        let mut by_host = HashMap::with_capacity(bundle.origins.len());
        for origin in &bundle.origins {
            let mut sanitized = origin.clone();
            let lower_host = sanitized.host.to_ascii_lowercase();
            let is_platform = sanitized.origin_type == "platform"
                || matches!(
                    lower_host.as_str(),
                    "elektrine.com" | "elektrine.net" | "elektrine.org"
                )
                || lower_host.ends_with(".elektrine.com")
                || lower_host.ends_with(".elektrine.net")
                || lower_host.ends_with(".elektrine.org");
            if is_platform {
                // Platform privacy, TLS, and routing invariants cannot be downgraded or
                // redirected dynamically by a signed ConfigBundle.
                sanitized.origin_type = "platform".to_string();
                sanitized.origin_scheme = Some("https".to_string());
                sanitized.origin_host = None;
                sanitized.origin_port = None;
                sanitized.origin_host_header = None;
                sanitized.strip_client_ip = true;
                sanitized.origin_tls_verify = true;
            }
            by_host.insert(lower_host, sanitized);
        }
        let mut rules = bundle.rules.clone();
        rules.sort_by_key(|r| (r.priority, r.id));
        let mut blocked_edge_ips = Vec::new();
        for raw in bundle.edge_ips.ipv4.iter().chain(bundle.edge_ips.ipv6.iter()) {
            if let Ok(ip) = raw.trim().parse::<IpAddr>()
                && !blocked_edge_ips.contains(&ip)
            {
                blocked_edge_ips.push(ip);
            }
        }
        let atomine_secret = bundle
            .atomine_secret_hex
            .as_deref()
            .and_then(parse_secret_32);
        let privacy_pass_keys = PrivacyPassKeySet::from_spki_b64url_list(&bundle.privacy_pass_keys);
        let attested_rln_keys = AttestedRlnKeySet::from_entries(&bundle.attested_rln_keys, 1);
        let wasm_integrity_json = bundle
            .wasm_integrity_json
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "{}")
            .map(str::to_string);
        let mut ohttp_relays = HashMap::with_capacity(bundle.ohttp_relays.len());
        for relay in &bundle.ohttp_relays {
            let host = normalize_host_header(&relay.hostname);
            let url = relay.url.trim();
            let parsed_url_host = url
                .strip_prefix("https://")
                .and_then(|rest| rest.split('/').next())
                .map(normalize_host_header)
                .unwrap_or_default();
            if !host.is_empty()
                && !parsed_url_host.is_empty()
                && parsed_url_host == host
                && url.starts_with("https://")
                && url.ends_with("/ohttp/relay")
                && !url.bytes().any(|b| b <= 0x20 || b == 0x7f)
                && !crate::ssrf::is_forbidden_hostname(&host)
                && !crate::ssrf::is_forbidden_hostname(&parsed_url_host)
            {
                ohttp_relays.insert(host, url.to_string());
            }
        }
        Self {
            by_host,
            rules,
            blocked_edge_ips,
            atomine_secret,
            privacy_pass_keys,
            privacy_pass_keys_b64url: bundle.privacy_pass_keys.clone(),
            attested_rln_keys,
            wasm_integrity_json,
            ohttp_relays,
            etag: Some(bundle.etag.clone()),
        }
    }

    pub fn lookup(&self, host_header: &str) -> Option<&OriginEntry> {
        let bare = normalize_host_header(host_header);
        if let Some(exact) = self.by_host.get(&bare) {
            return Some(exact);
        }
        if let Some((label, parent)) = bare.split_once('.')
            && !label.is_empty()
            && label != "*"
            && parent.contains('.')
        {
            let wildcard = format!("*.{parent}");
            if let Some(entry) = self.by_host.get(&wildcard) {
                return Some(entry);
            }
        }
        None
    }

    pub fn rules(&self) -> &[EdgeRuleEntry] {
        &self.rules
    }

    pub fn insert_rule_for_test(&mut self, rule: EdgeRuleEntry) {
        self.rules.push(rule);
        self.rules.sort_by_key(|r| (r.priority, r.id));
    }

    pub fn blocked_edge_ips(&self) -> &[IpAddr] {
        &self.blocked_edge_ips
    }

    pub fn atomine_secret(&self) -> Option<&[u8; 32]> {
        self.atomine_secret.as_deref()
    }

    pub fn privacy_pass_keys(&self) -> &PrivacyPassKeySet {
        &self.privacy_pass_keys
    }

    pub fn first_privacy_pass_key_b64url(&self) -> Option<&str> {
        self.privacy_pass_keys_b64url.first().map(String::as_str)
    }

    pub fn set_privacy_pass_keys_for_test(&mut self, keys: Vec<String>) {
        self.privacy_pass_keys = PrivacyPassKeySet::from_spki_b64url_list(&keys);
        self.privacy_pass_keys_b64url = keys;
    }

    pub fn attested_rln_keys(&self) -> &AttestedRlnKeySet {
        &self.attested_rln_keys
    }

    pub fn lookup_ohttp_relay(&self, authority: &str) -> Option<&str> {
        let host = normalize_host_header(authority);
        self.ohttp_relays.get(&host).map(String::as_str)
    }

    #[cfg(test)]
    pub fn insert_ohttp_relay_for_test(&mut self, hostname: &str, url: &str) {
        self.ohttp_relays
            .insert(normalize_host_header(hostname), url.trim().to_string());
    }

    pub fn set_attested_rln_keys_for_test(
        &mut self,
        entries: Vec<RlnTrustedKeyEntry>,
        min_signatures: usize,
    ) {
        self.attested_rln_keys = AttestedRlnKeySet::from_entries(&entries, min_signatures);
    }

    pub fn wasm_integrity_json(&self) -> Option<&str> {
        self.wasm_integrity_json.as_deref()
    }

    pub fn set_wasm_integrity_json_for_test(&mut self, json: Option<String>) {
        self.wasm_integrity_json = json
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "{}")
            .map(str::to_string);
    }

    pub fn allows_l7_tls(&self, host: &str) -> bool {
        matches!(self.lookup(host), Some(entry) if entry.mode != "blind_l4")
    }

    pub fn insert_for_test(&mut self, entry: OriginEntry) {
        self.by_host.insert(entry.host.to_ascii_lowercase(), entry);
    }
}

fn parse_secret_32(raw: &str) -> Option<Zeroizing<[u8; 32]>> {
    let bytes = HEXLOWER_PERMISSIVE.decode(raw.trim().as_bytes()).ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    Some(Zeroizing::new(arr))
}

fn normalize_host_header(host_header: &str) -> String {
    let trimmed = host_header.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#'))
    {
        return String::new();
    }
    let without_port = if trimmed.starts_with('[') {
        trimmed
            .rsplit_once("]:")
            .map(|(h, _)| h)
            .unwrap_or(trimmed)
    } else {
        trimmed.split(':').next().unwrap_or("")
    };
    without_port
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

pub fn verify_bundle_ed25519(pubkey_bytes: &[u8; 32], bundle: &ConfigBundle, sig_b64: &str) -> bool {
    let payload = format!("{}|{}|{}", bundle.etag, bundle.exp, bundle.site_id);
    verify_ed25519_payload(pubkey_bytes, payload.as_bytes(), sig_b64)
}

pub fn verify_bundle_body_ed25519(
    pubkey_bytes: &[u8; 32],
    bundle: &ConfigBundle,
    raw_body: &[u8],
    sig_b64: &str,
) -> bool {
    let payload = format!(
        "config-bundle-body-v1|{}|{}|{}|{}",
        sha256_hex(raw_body),
        bundle.etag,
        bundle.exp,
        bundle.site_id
    );
    verify_ed25519_payload(pubkey_bytes, payload.as_bytes(), sig_b64)
}

pub type SharedOriginTable = Arc<RwLock<OriginTable>>;

pub fn verify_bundle_hmac(secret: &Zeroizing<String>, bundle: &ConfigBundle, sig_header: &str) -> bool {
    let payload = format!("{}|{}|{}", bundle.etag, bundle.exp, bundle.site_id);
    verify_hmac_payload(secret, payload.as_bytes(), sig_header)
}

pub fn verify_bundle_body_hmac(
    secret: &Zeroizing<String>,
    bundle: &ConfigBundle,
    raw_body: &[u8],
    sig_header: &str,
) -> bool {
    let payload = format!(
        "config-bundle-body-v1|{}|{}|{}|{}",
        sha256_hex(raw_body),
        bundle.etag,
        bundle.exp,
        bundle.site_id
    );
    verify_hmac_payload(secret, payload.as_bytes(), sig_header)
}

pub fn verify_platform_cert_hmac(
    secret: &Zeroizing<String>,
    bundle: &PlatformCertBundle,
    sig_header: &str,
) -> bool {
    let payload = format!("platform-cert-v1|{}|{}", bundle.etag, bundle.site_id);
    verify_hmac_payload(secret, payload.as_bytes(), sig_header)
}

pub fn verify_platform_cert_body_hmac(
    secret: &Zeroizing<String>,
    bundle: &PlatformCertBundle,
    raw_body: &[u8],
    sig_header: &str,
) -> bool {
    let payload = format!(
        "platform-cert-body-v1|{}|{}|{}",
        sha256_hex(raw_body),
        bundle.etag,
        bundle.site_id
    );
    verify_hmac_payload(secret, payload.as_bytes(), sig_header)
}

pub fn verify_platform_cert_ed25519(
    pubkey_bytes: &[u8; 32],
    bundle: &PlatformCertBundle,
    sig_b64: &str,
) -> bool {
    let payload = format!("platform-cert-v1|{}|{}", bundle.etag, bundle.site_id);
    verify_ed25519_payload(pubkey_bytes, payload.as_bytes(), sig_b64)
}

pub fn verify_platform_cert_body_ed25519(
    pubkey_bytes: &[u8; 32],
    bundle: &PlatformCertBundle,
    raw_body: &[u8],
    sig_b64: &str,
) -> bool {
    let payload = format!(
        "platform-cert-body-v1|{}|{}|{}",
        sha256_hex(raw_body),
        bundle.etag,
        bundle.site_id
    );
    verify_ed25519_payload(pubkey_bytes, payload.as_bytes(), sig_b64)
}

fn verify_hmac_payload(secret: &Zeroizing<String>, payload: &[u8], sig_header: &str) -> bool {
    let Some(hex_sig) = sig_header.trim().strip_prefix("v1=") else {
        return false;
    };
    let Ok(provided) = hex_decode(hex_sig) else {
        return false;
    };
    let Ok(mut mac) = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(payload);
    mac.verify_slice(&provided).is_ok()
}

fn verify_ed25519_payload(pubkey_bytes: &[u8; 32], payload: &[u8], sig_b64: &str) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(pubkey_bytes) else {
        return false;
    };
    let Ok(sig_raw) = BASE64.decode(sig_b64.trim().as_bytes()) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(&sig_raw) else {
        return false;
    };
    key.verify_strict(payload, &sig).is_ok()
}

/// Parses a config bundle `exp` field as either an integer UNIX epoch timestamp
/// or an RFC 3339 / ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SS[.fff]Z` or `+00:00`).
pub fn parse_exp_unix(exp: &str) -> Option<u64> {
    let trimmed = exp.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return trimmed.parse::<u64>().ok();
    }
    let body = trimmed
        .strip_suffix('Z')
        .or_else(|| trimmed.strip_suffix('z'))
        .or_else(|| trimmed.strip_suffix("+00:00"))
        .or_else(|| trimmed.strip_suffix("-00:00"))?;
    let main_part = match body.split_once('.') {
        Some((prefix, frac)) => {
            if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            prefix
        }
        None => body,
    };
    let b = main_part.as_bytes();
    if b.len() != 19
        || b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't' | b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let year: i64 = std::str::from_utf8(&b[0..4]).ok()?.parse().ok()?;
    let month: u32 = std::str::from_utf8(&b[5..7]).ok()?.parse().ok()?;
    let day: u32 = std::str::from_utf8(&b[8..10]).ok()?.parse().ok()?;
    let hour: u64 = std::str::from_utf8(&b[11..13]).ok()?.parse().ok()?;
    let minute: u64 = std::str::from_utf8(&b[14..16]).ok()?.parse().ok()?;
    let second: u64 = std::str::from_utf8(&b[17..19]).ok()?.parse().ok()?;
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            if leap { 29 } else { 28 }
        }
        _ => return None,
    };
    if day < 1 || day > max_day {
        return None;
    }
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + u64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    if days < 0 {
        return None;
    }
    Some((days as u64) * 86_400 + hour * 3600 + minute * 60 + second.min(59))
}

/// Returns true when the bundle `exp` is expired relative to `now_unix`, zero, or unparseable.
pub fn is_bundle_expired(exp: &str, now_unix: u64) -> bool {
    match parse_exp_unix(exp) {
        Some(exp_unix) if exp_unix > 0 => now_unix > exp_unix,
        _ => true,
    }
}

fn find_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// Verifies `site_id` pin, expiration, metadata signatures, AND raw-body-bound
/// signatures on a fetched config bundle response.
pub fn verify_config_bundle_response(
    bundle: &ConfigBundle,
    raw_body: &[u8],
    headers: &[(String, String)],
    site_hmac_secret: Option<&Zeroizing<String>>,
    control_plane_ed25519_pubkey: Option<&[u8; 32]>,
    expected_site_id: Option<u64>,
    now_unix: u64,
) -> Result<(), String> {
    let pubkeys = control_plane_ed25519_pubkey.map(std::slice::from_ref).unwrap_or(&[]);
    verify_config_bundle_response_with_keys(
        bundle,
        raw_body,
        headers,
        site_hmac_secret,
        pubkeys,
        expected_site_id,
        now_unix,
    )
}

/// Verifies `site_id` pin, expiration (`exp`), HMAC, and Ed25519 metadata+body signatures
/// against any one pinned key in `control_plane_ed25519_pubkeys` (for zero-downtime rotation).
/// Both metadata and raw-body signatures must verify under the SAME pinned key.
pub fn verify_config_bundle_response_with_keys(
    bundle: &ConfigBundle,
    raw_body: &[u8],
    headers: &[(String, String)],
    site_hmac_secret: Option<&Zeroizing<String>>,
    control_plane_ed25519_pubkeys: &[[u8; 32]],
    expected_site_id: Option<u64>,
    now_unix: u64,
) -> Result<(), String> {
    if let Some(expected_id) = expected_site_id
        && bundle.site_id != expected_id
    {
        return Err(format!(
            "site_id mismatch (expected {expected_id}, got {})",
            bundle.site_id
        ));
    }
    if is_bundle_expired(&bundle.exp, now_unix) {
        return Err(format!("config bundle expired or invalid exp ({})", bundle.exp));
    }
    if let Some(secret) = site_hmac_secret {
        let meta_ok = find_header(headers, "x-elektrine-edge-sig")
            .is_some_and(|sig| verify_bundle_hmac(secret, bundle, sig));
        let body_ok = find_header(headers, "x-elektrine-edge-body-sig")
            .is_some_and(|sig| verify_bundle_body_hmac(secret, bundle, raw_body, sig));
        if !(meta_ok && body_ok) {
            return Err(format!(
                "HMAC verification failed (meta_ok={meta_ok}, body_ok={body_ok})"
            ));
        }
    }
    if !control_plane_ed25519_pubkeys.is_empty() {
        let meta_sig = find_header(headers, "x-elektrine-edge-ed25519-sig");
        let body_sig = find_header(headers, "x-elektrine-edge-body-ed25519-sig");
        let ok = match (meta_sig, body_sig) {
            (Some(ms), Some(bs)) => control_plane_ed25519_pubkeys.iter().any(|pk| {
                verify_bundle_ed25519(pk, bundle, ms)
                    && verify_bundle_body_ed25519(pk, bundle, raw_body, bs)
            }),
            _ => false,
        };
        if !ok {
            return Err(format!(
                "Ed25519 verification failed (meta_present={}, body_present={})",
                meta_sig.is_some(),
                body_sig.is_some()
            ));
        }
    }
    Ok(())
}

/// Verifies `site_id` pin, expiration (`exp`), metadata signatures, AND raw-body-bound
/// signatures on a fetched platform certificate bundle response.
pub fn verify_platform_cert_response(
    bundle: &PlatformCertBundle,
    raw_body: &[u8],
    headers: &[(String, String)],
    site_hmac_secret: Option<&Zeroizing<String>>,
    control_plane_ed25519_pubkey: Option<&[u8; 32]>,
    expected_site_id: Option<u64>,
    now_unix: u64,
) -> Result<(), String> {
    let pubkeys = control_plane_ed25519_pubkey.map(std::slice::from_ref).unwrap_or(&[]);
    verify_platform_cert_response_with_keys(
        bundle,
        raw_body,
        headers,
        site_hmac_secret,
        pubkeys,
        expected_site_id,
        now_unix,
    )
}

/// Verifies platform cert bundle metadata+body signatures against any single pinned key
/// in `control_plane_ed25519_pubkeys` (supports zero-downtime key rotation).
pub fn verify_platform_cert_response_with_keys(
    bundle: &PlatformCertBundle,
    raw_body: &[u8],
    headers: &[(String, String)],
    site_hmac_secret: Option<&Zeroizing<String>>,
    control_plane_ed25519_pubkeys: &[[u8; 32]],
    expected_site_id: Option<u64>,
    now_unix: u64,
) -> Result<(), String> {
    if let Some(expected_id) = expected_site_id
        && bundle.site_id != expected_id
    {
        return Err(format!(
            "platform cert site_id mismatch (expected {expected_id}, got {})",
            bundle.site_id
        ));
    }
    let exp = bundle
        .exp
        .as_deref()
        .ok_or_else(|| "platform cert bundle missing exp".to_string())?;
    match parse_exp_unix(exp) {
        Some(exp_unix) if exp_unix > 0 && now_unix <= exp_unix => {}
        _ => {
            return Err(format!(
                "platform cert bundle expired or invalid exp ({exp})"
            ));
        }
    }
    if let Some(secret) = site_hmac_secret {
        let meta_ok = find_header(headers, "x-elektrine-edge-sig")
            .is_some_and(|sig| verify_platform_cert_hmac(secret, bundle, sig));
        let body_ok = find_header(headers, "x-elektrine-edge-body-sig")
            .is_some_and(|sig| verify_platform_cert_body_hmac(secret, bundle, raw_body, sig));
        if !(meta_ok && body_ok) {
            return Err(format!(
                "platform cert HMAC verification failed (meta_ok={meta_ok}, body_ok={body_ok})"
            ));
        }
    }
    if !control_plane_ed25519_pubkeys.is_empty() {
        let meta_sig = find_header(headers, "x-elektrine-edge-ed25519-sig");
        let body_sig = find_header(headers, "x-elektrine-edge-body-ed25519-sig");
        let ok = match (meta_sig, body_sig) {
            (Some(ms), Some(bs)) => control_plane_ed25519_pubkeys.iter().any(|pk| {
                verify_platform_cert_ed25519(pk, bundle, ms)
                    && verify_platform_cert_body_ed25519(pk, bundle, raw_body, bs)
            }),
            _ => false,
        };
        if !ok {
            return Err(format!(
                "platform cert Ed25519 verification failed (meta_present={}, body_present={})",
                meta_sig.is_some(),
                body_sig.is_some()
            ));
        }
    }
    Ok(())
}

/// Validates and atomically writes the synced platform wildcard cert, private
/// key (`0640`), and Caddy wildcard site snippet (`platform-tls.caddy`) into
/// `cert_dir` (RAM tmpfs). Writing `platform-tls.caddy` last ensures systemd's
/// `PathChanged=` reload fires only after both PEM files are in place.
pub fn write_platform_cert_and_caddy_snippet(
    cert_dir: &Path,
    bundle: &PlatformCertBundle,
) -> Result<(), String> {
    let domain = bundle.domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let is_elektrine_domain = matches!(
        domain.as_str(),
        "elektrine.com" | "elektrine.net" | "elektrine.org"
    ) || domain.ends_with(".elektrine.com")
        || domain.ends_with(".elektrine.net")
        || domain.ends_with(".elektrine.org");
    if domain.is_empty()
        || domain.len() > 253
        || !domain.contains('.')
        || !domain
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        || !is_elektrine_domain
    {
        return Err("invalid platform cert domain".to_string());
    }
    if !bundle.fullchain_pem.contains("-----BEGIN CERTIFICATE-----")
        || !bundle.key_pem.contains("-----BEGIN ")
    {
        return Err("invalid PEM payload".to_string());
    }

    fs::create_dir_all(cert_dir).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    fs::set_permissions(cert_dir, fs::Permissions::from_mode(0o750)).map_err(|e| e.to_string())?;

    let cert_path = cert_dir.join("fullchain.pem");
    let key_path = cert_dir.join("key.pem");
    let caddy_path = cert_dir.join("platform-tls.caddy");

    let snippet = format!(
        "https://{domain}:18443, https://*.{domain}:18443 {{\n\
  bind 127.0.0.1\n\
  tls {} {}\n\
  log {{\n\
    output discard\n\
  }}\n\
  @internal_edge path /_edge/tls/allow /_edge/tls/allow/*\n\
  respond @internal_edge 403\n\
  reverse_proxy 127.0.0.1:18082 {{\n\
    header_up Host {{host}}\n\
    header_up X-Forwarded-Proto https\n\
    header_up X-Elektrine-Edge-Local-Port {{remote_port}}\n\
    header_up -X-Elektrine-Edge-Proxy\n\
    header_up -X-Elektrine-Edge-Source\n\
    header_up -X-Elektrine-Edge-Source-Auth\n\
  }}\n\
}}\n",
        cert_path.display(),
        key_path.display()
    );

    if fs::read(&cert_path).ok().as_deref() == Some(bundle.fullchain_pem.as_bytes())
        && fs::read(&key_path).ok().as_deref() == Some(bundle.key_pem.as_bytes())
        && fs::read(&caddy_path).ok().as_deref() == Some(snippet.as_bytes())
    {
        return Ok(());
    }

    atomic_write(&cert_path, bundle.fullchain_pem.as_bytes(), 0o644)?;
    atomic_write(&key_path, bundle.key_pem.as_bytes(), 0o640)?;
    atomic_write(&caddy_path, snippet.as_bytes(), 0o644)?;
    Ok(())
}

/// Writes an ACME-in-RAM Caddy wildcard snippet (`platform-tls.caddy`) that mints
/// the platform TLS keypair exclusively inside the edge UKI's SEV-SNP encrypted RAM
/// via DNS-01 (`dns elektrine`), removing any synced shared private key files so the
/// main server never possesses the edge node's TLS private key.
pub fn write_platform_acme_caddy_snippet(cert_dir: &Path, raw_domain: &str) -> Result<(), String> {
    let domain = raw_domain
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let is_elektrine_domain = matches!(
        domain.as_str(),
        "elektrine.com" | "elektrine.net" | "elektrine.org"
    ) || domain.ends_with(".elektrine.com")
        || domain.ends_with(".elektrine.net")
        || domain.ends_with(".elektrine.org");
    if domain.is_empty()
        || domain.len() > 253
        || !domain.contains('.')
        || !domain
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        || !is_elektrine_domain
    {
        return Err("invalid platform cert domain".to_string());
    }

    fs::create_dir_all(cert_dir).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    fs::set_permissions(cert_dir, fs::Permissions::from_mode(0o750)).map_err(|e| e.to_string())?;

    // Purge any legacy synced shared key/cert material from RAM.
    let _ = fs::remove_file(cert_dir.join("key.pem"));
    let _ = fs::remove_file(cert_dir.join("fullchain.pem"));

    let caddy_path = cert_dir.join("platform-tls.caddy");
    let snippet = format!(
        "https://{domain}:18443, https://*.{domain}:18443 {{\n\
  bind 127.0.0.1\n\
  tls {{\n\
    issuer acme {{\n\
      dns elektrine\n\
      propagation_delay 5s\n\
      propagation_timeout 90s\n\
    }}\n\
  }}\n\
  log {{\n\
    output discard\n\
  }}\n\
  @internal_edge path /_edge/tls/allow /_edge/tls/allow/*\n\
  respond @internal_edge 403\n\
  reverse_proxy 127.0.0.1:18082 {{\n\
    header_up Host {{host}}\n\
    header_up X-Forwarded-Proto https\n\
    header_up X-Elektrine-Edge-Local-Port {{remote_port}}\n\
    header_up -X-Elektrine-Edge-Proxy\n\
    header_up -X-Elektrine-Edge-Source\n\
    header_up -X-Elektrine-Edge-Source-Auth\n\
  }}\n\
}}\n"
    );

    if fs::read(&caddy_path).ok().as_deref() == Some(snippet.as_bytes()) {
        return Ok(());
    }

    atomic_write(&caddy_path, snippet.as_bytes(), 0o644)?;
    Ok(())
}

fn atomic_write(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    use std::io::Write;
    let parent = path
        .parent()
        .ok_or_else(|| "atomic_write path missing parent".to_string())?;
    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "atomic_write path missing filename".to_string())?;
    let mut rand_bytes = [0u8; 8];
    getrandom::fill(&mut rand_bytes).map_err(|e| format!("getrandom failed: {e}"))?;
    let mut suffix = String::with_capacity(16);
    for b in rand_bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut suffix, "{b:02x}");
    }
    let tmp = parent.join(format!(".{base_name}.tmp.{suffix}"));

    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)
            .map_err(|e| e.to_string())?
    };
    #[cfg(not(unix))]
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| e.to_string())?;

    if let Err(err) = file.write_all(bytes) {
        let _ = fs::remove_file(&tmp);
        return Err(err.to_string());
    }
    #[cfg(unix)]
    if let Err(err) = fs::set_permissions(&tmp, fs::Permissions::from_mode(mode)) {
        let _ = fs::remove_file(&tmp);
        return Err(err.to_string());
    }
    drop(file);
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err.to_string());
    }
    Ok(())
}

fn hex_decode(hex: &str) -> Result<Vec<u8>, ()> {
    if !hex.len().is_multiple_of(2) {
        return Err(());
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().as_chunks::<2>().0 {
        let hi = hex_val(pair[0])?;
        let lo = hex_val(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_val(b: u8) -> Result<u8, ()> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_valid_bundle_hmac_and_rejects_tampering() {
        let secret = Zeroizing::new("super-secret-hmac-key".to_string());
        let bundle = ConfigBundle {
            site_id: 7,
            exp: "2026-12-07T00:00:00Z".to_string(),
            etag: "sha256-deadbeef".to_string(),
            edge_ips: EdgeIps {
                ipv4: vec!["203.0.113.10".to_string()],
                ipv6: vec![],
            },
            atomine_secret_hex: Some("ab".repeat(32)),
            privacy_pass_keys: Vec::new(),
            attested_rln_keys: Vec::new(),
            wasm_integrity_json: None,
            ohttp_relays: Vec::new(),
            rules: Vec::new(),
            origins: vec![OriginEntry {
                host: "app.example.com".to_string(),
                origin_type: "public".to_string(),
                origin_scheme: Some("http".to_string()),
                origin_host: Some("198.51.100.10".to_string()),
                origin_port: Some(8080),
                origin_host_header: Some("app.example.com".to_string()),
                atomine_gate: true,
                mode: "confidential_l7".to_string(),
                strip_client_ip: true,
                origin_tls_verify: true,
                send_edge_source_token: false,
            }],
        };

        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(b"sha256-deadbeef|2026-12-07T00:00:00Z|7");
        let expected_hex: String = mac
            .finalize()
            .into_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        assert!(verify_bundle_hmac(&secret, &bundle, &format!("v1={expected_hex}")));
        assert!(!verify_bundle_hmac(&secret, &bundle, "v1=0000"));

        let mut table = OriginTable::from_bundle(&bundle);
        assert_eq!(table.lookup("APP.example.com:443").unwrap().origin_port, Some(8080));
        assert!(table.allows_l7_tls("app.example.com"));
        assert_eq!(
            table.blocked_edge_ips(),
            &["203.0.113.10".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(table.atomine_secret(), Some(&[0xabu8; 32]));
        assert!(table.lookup("unknown.example").is_none());
        let _ = &mut table;
    }

    #[test]
    fn verifies_bundle_ed25519_and_blind_l4_tls_exclusion() {
        use ed25519_dalek::{Signer, SigningKey};

        let sk = SigningKey::from_bytes(&[0x55u8; 32]);
        let pk_bytes = sk.verifying_key().to_bytes();

        let bundle = ConfigBundle {
            site_id: 9,
            exp: "2026-12-07T00:00:00Z".to_string(),
            etag: "sha256-feedface".to_string(),
            edge_ips: EdgeIps::default(),
            atomine_secret_hex: None,
            privacy_pass_keys: Vec::new(),
            attested_rln_keys: Vec::new(),
            wasm_integrity_json: None,
            ohttp_relays: Vec::new(),
            rules: Vec::new(),
            origins: vec![OriginEntry {
                host: "blind.example.com".to_string(),
                origin_type: "public".to_string(),
                origin_scheme: Some("https".to_string()),
                origin_host: Some("198.51.100.90".to_string()),
                origin_port: Some(443),
                origin_host_header: Some("blind.example.com".to_string()),
                atomine_gate: false,
                mode: "blind_l4".to_string(),
                strip_client_ip: true,
                origin_tls_verify: true,
                send_edge_source_token: false,
            }],
        };

        let sig = sk.sign(b"sha256-feedface|2026-12-07T00:00:00Z|9");
        let sig_b64 = BASE64.encode(&sig.to_bytes());
        assert!(verify_bundle_ed25519(&pk_bytes, &bundle, &sig_b64));
        assert!(!verify_bundle_ed25519(&[0u8; 32], &bundle, &sig_b64));

        let table = OriginTable::from_bundle(&bundle);
        assert!(!table.allows_l7_tls("blind.example.com"));
    }

    #[test]
    fn matches_single_label_wildcard_origins_with_exact_precedence() {
        let mut table = OriginTable::default();
        table.insert_for_test(OriginEntry {
            host: "*.elektrine.com".to_string(),
            origin_type: "platform".to_string(),
            origin_scheme: None,
            origin_host: None,
            origin_port: None,
            origin_host_header: None,
            atomine_gate: true,
            mode: "confidential_l7".to_string(),
            strip_client_ip: true,
            origin_tls_verify: true,
            send_edge_source_token: true,
        });
        table.insert_for_test(OriginEntry {
            host: "git.elektrine.com".to_string(),
            origin_type: "platform".to_string(),
            origin_scheme: None,
            origin_host: None,
            origin_port: None,
            origin_host_header: None,
            atomine_gate: false,
            mode: "confidential_l7".to_string(),
            strip_client_ip: true,
            origin_tls_verify: true,
            send_edge_source_token: false,
        });

        let wild = table.lookup("mta-sts.elektrine.com").expect("wildcard hit");
        assert_eq!(wild.host, "*.elektrine.com");
        assert!(table.allows_l7_tls("alice.elektrine.com"));

        let exact = table.lookup("git.elektrine.com").expect("exact hit");
        assert_eq!(exact.host, "git.elektrine.com");
        assert!(!exact.atomine_gate);

        // Apex and multi-label hosts must not match single-label *.elektrine.com
        assert!(table.lookup("elektrine.com").is_none());
        assert!(table.lookup("a.b.elektrine.com").is_none());
    }

    #[test]
    fn verifies_platform_cert_signatures_and_writes_wildcard_caddy_snippet() {
        use ed25519_dalek::{Signer, SigningKey};

        let secret = Zeroizing::new("cert-hmac-secret".to_string());
        let signing = SigningKey::from_bytes(&[0x5Au8; 32]);
        let pubkey = signing.verifying_key().to_bytes();

        let bundle = PlatformCertBundle {
            site_id: 9,
            domain: "elektrine.com".to_string(),
            etag: "sha256-cert123".to_string(),
            exp: Some("2026-12-10T00:00:00Z".to_string()),
            fullchain_pem: "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n"
                .to_string(),
            key_pem: "-----BEGIN PRIVATE KEY-----\nBBB\n-----END PRIVATE KEY-----\n".to_string(),
        };

        let payload = format!("platform-cert-v1|{}|{}", bundle.etag, bundle.site_id);
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(payload.as_bytes());
        let hmac_hdr = format!(
            "v1={}",
            mac.finalize()
                .into_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        let ed_sig = BASE64.encode(signing.sign(payload.as_bytes()).to_bytes().as_slice());

        assert!(verify_platform_cert_hmac(&secret, &bundle, &hmac_hdr));
        assert!(verify_platform_cert_ed25519(&pubkey, &bundle, &ed_sig));
        assert!(!verify_platform_cert_hmac(&secret, &bundle, "v1=0000"));

        let tmp = std::env::temp_dir().join(format!(
            "elektrine-edge-cert-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        write_platform_cert_and_caddy_snippet(&tmp, &bundle).expect("write cert");
        let caddy_path = tmp.join("platform-tls.caddy");
        let caddy = fs::read_to_string(&caddy_path).unwrap();
        assert!(caddy.contains("https://elektrine.com:18443, https://*.elektrine.com:18443"));
        assert!(caddy.contains("respond @internal_edge 403"));
        assert!(caddy.contains("fullchain.pem"));
        assert!(caddy.contains("key.pem"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let ino_before = fs::metadata(&caddy_path).unwrap().ino();
            write_platform_cert_and_caddy_snippet(&tmp, &bundle).expect("idempotent write");
            let ino_after = fs::metadata(&caddy_path).unwrap().ino();
            assert_eq!(
                ino_before, ino_after,
                "unchanged cert bundle must not rewrite platform-tls.caddy and trigger Caddy restart"
            );
        }
        let _ = fs::remove_dir_all(&tmp);
    }

    fn sign_hmac_v1(secret: &Zeroizing<String>, payload: &str) -> String {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(payload.as_bytes());
        format!(
            "v1={}",
            mac.finalize()
                .into_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        )
    }

    #[test]
    fn body_bound_config_bundle_signatures_reject_tampered_origins_rules_missing_headers_expiry_and_site_mismatch() {
        use ed25519_dalek::{Signer, SigningKey};

        let secret = Zeroizing::new("body-hmac-secret".to_string());
        let sk = SigningKey::from_bytes(&[0x33u8; 32]);
        let pk = sk.verifying_key().to_bytes();

        let original_json = serde_json::json!({
            "site_id": 42,
            "exp": "2026-12-10T00:00:00Z",
            "etag": "sha256-fixed-etag",
            "origins": [{
                "host": "app.example.com",
                "type": "public",
                "origin_scheme": "https",
                "origin_host": "198.51.100.10",
                "origin_port": 443,
                "atomine_gate": true
            }],
            "rules": [{
                "id": 1,
                "zone_id": 1,
                "zone_domain": "example.com",
                "name": "waf",
                "priority": 10,
                "match": {},
                "action": {"type": "waf_basic"}
            }]
        });
        let raw_body = serde_json::to_vec(&original_json).unwrap();
        let bundle: ConfigBundle = serde_json::from_slice(&raw_body).unwrap();

        let meta_payload = format!("{}|{}|{}", bundle.etag, bundle.exp, bundle.site_id);
        let body_payload = format!(
            "config-bundle-body-v1|{}|{}|{}|{}",
            sha256_hex(&raw_body),
            bundle.etag,
            bundle.exp,
            bundle.site_id
        );
        let meta_hmac = sign_hmac_v1(&secret, &meta_payload);
        let body_hmac = sign_hmac_v1(&secret, &body_payload);
        let meta_ed = BASE64.encode(sk.sign(meta_payload.as_bytes()).to_bytes().as_slice());
        let body_ed = BASE64.encode(sk.sign(body_payload.as_bytes()).to_bytes().as_slice());

        let valid_headers = vec![
            ("x-elektrine-edge-sig".to_string(), meta_hmac.clone()),
            ("x-elektrine-edge-body-sig".to_string(), body_hmac.clone()),
            ("x-elektrine-edge-ed25519-sig".to_string(), meta_ed.clone()),
            ("x-elektrine-edge-body-ed25519-sig".to_string(), body_ed.clone()),
        ];

        // 2026-12-09T00:00:00Z < 2026-12-10T00:00:00Z
        let now_before_exp = parse_exp_unix("2026-12-09T00:00:00Z").unwrap();
        let now_after_exp = parse_exp_unix("2026-12-10T00:00:01Z").unwrap();

        assert!(verify_bundle_body_hmac(&secret, &bundle, &raw_body, &body_hmac));
        assert!(verify_bundle_body_ed25519(&pk, &bundle, &raw_body, &body_ed));
        assert!(verify_config_bundle_response(
            &bundle,
            &raw_body,
            &valid_headers,
            Some(&secret),
            Some(&pk),
            Some(42),
            now_before_exp,
        )
        .is_ok());

        // Tampering with `origins` while preserving (etag, exp, site_id) MUST be rejected.
        let mut tampered_origins_json = original_json.clone();
        tampered_origins_json["origins"][0]["origin_host"] = serde_json::json!("203.0.113.99");
        let tampered_origins_raw = serde_json::to_vec(&tampered_origins_json).unwrap();
        let tampered_origins_bundle: ConfigBundle =
            serde_json::from_slice(&tampered_origins_raw).unwrap();
        assert!(verify_bundle_hmac(&secret, &tampered_origins_bundle, &meta_hmac));
        assert!(!verify_bundle_body_hmac(
            &secret,
            &tampered_origins_bundle,
            &tampered_origins_raw,
            &body_hmac
        ));
        assert!(!verify_bundle_body_ed25519(
            &pk,
            &tampered_origins_bundle,
            &tampered_origins_raw,
            &body_ed
        ));
        assert!(verify_config_bundle_response(
            &tampered_origins_bundle,
            &tampered_origins_raw,
            &valid_headers,
            Some(&secret),
            Some(&pk),
            Some(42),
            now_before_exp,
        )
        .is_err());

        // Tampering with `rules` while preserving (etag, exp, site_id) MUST be rejected.
        let mut tampered_rules_json = original_json.clone();
        tampered_rules_json["rules"][0]["action"] = serde_json::json!({"type": "redirect", "location": "https://evil.example"});
        let tampered_rules_raw = serde_json::to_vec(&tampered_rules_json).unwrap();
        let tampered_rules_bundle: ConfigBundle =
            serde_json::from_slice(&tampered_rules_raw).unwrap();
        assert!(!verify_bundle_body_hmac(
            &secret,
            &tampered_rules_bundle,
            &tampered_rules_raw,
            &body_hmac
        ));
        assert!(!verify_bundle_body_ed25519(
            &pk,
            &tampered_rules_bundle,
            &tampered_rules_raw,
            &body_ed
        ));
        assert!(verify_config_bundle_response(
            &tampered_rules_bundle,
            &tampered_rules_raw,
            &valid_headers,
            Some(&secret),
            Some(&pk),
            Some(42),
            now_before_exp,
        )
        .is_err());

        // Missing body-signature headers MUST be rejected when verify keys are configured.
        let meta_only_headers = vec![
            ("x-elektrine-edge-sig".to_string(), meta_hmac),
            ("x-elektrine-edge-ed25519-sig".to_string(), meta_ed),
        ];
        assert!(verify_config_bundle_response(
            &bundle,
            &raw_body,
            &meta_only_headers,
            Some(&secret),
            None,
            Some(42),
            now_before_exp,
        )
        .is_err());
        assert!(verify_config_bundle_response(
            &bundle,
            &raw_body,
            &meta_only_headers,
            None,
            Some(&pk),
            Some(42),
            now_before_exp,
        )
        .is_err());

        // Expired config bundle MUST be rejected.
        assert!(verify_config_bundle_response(
            &bundle,
            &raw_body,
            &valid_headers,
            Some(&secret),
            Some(&pk),
            Some(42),
            now_after_exp,
        )
        .is_err());

        // Site ID mismatch MUST be rejected.
        assert!(verify_config_bundle_response(
            &bundle,
            &raw_body,
            &valid_headers,
            Some(&secret),
            Some(&pk),
            Some(99),
            now_before_exp,
        )
        .is_err());

        // Numeric unix exp handling: exp=0 never expires; exp>0 expires when now > exp.
        assert!(is_bundle_expired("0", now_after_exp));
        assert!(!is_bundle_expired("2000000000", 1_999_999_999));
        assert!(is_bundle_expired("2000000000", 2_000_000_001));
        assert!(is_bundle_expired("not-a-timestamp", now_before_exp));
    }

    #[test]
    fn body_bound_platform_cert_signatures_reject_tampered_fullchain_and_key_pem() {
        use ed25519_dalek::{Signer, SigningKey};

        let secret = Zeroizing::new("cert-body-secret".to_string());
        let sk = SigningKey::from_bytes(&[0x44u8; 32]);
        let pk = sk.verifying_key().to_bytes();

        let original_json = serde_json::json!({
            "site_id": 9,
            "domain": "elektrine.com",
            "etag": "sha256-cert-fixed",
            "exp": "2026-12-10T00:00:00Z",
            "fullchain_pem": "-----BEGIN CERTIFICATE-----\nGOODCERT\n-----END CERTIFICATE-----\n",
            "key_pem": "-----BEGIN PRIVATE KEY-----\nGOODKEY\n-----END PRIVATE KEY-----\n"
        });
        let raw_body = serde_json::to_vec(&original_json).unwrap();
        let bundle: PlatformCertBundle = serde_json::from_slice(&raw_body).unwrap();
        let now_before_exp = parse_exp_unix("2026-12-09T23:30:00Z").unwrap();
        let now_after_exp = parse_exp_unix("2026-12-10T00:00:01Z").unwrap();

        let meta_payload = format!("platform-cert-v1|{}|{}", bundle.etag, bundle.site_id);
        let body_payload = format!(
            "platform-cert-body-v1|{}|{}|{}",
            sha256_hex(&raw_body),
            bundle.etag,
            bundle.site_id
        );
        let meta_hmac = sign_hmac_v1(&secret, &meta_payload);
        let body_hmac = sign_hmac_v1(&secret, &body_payload);
        let meta_ed = BASE64.encode(sk.sign(meta_payload.as_bytes()).to_bytes().as_slice());
        let body_ed = BASE64.encode(sk.sign(body_payload.as_bytes()).to_bytes().as_slice());

        let valid_headers = vec![
            ("x-elektrine-edge-sig".to_string(), meta_hmac.clone()),
            ("x-elektrine-edge-body-sig".to_string(), body_hmac.clone()),
            ("x-elektrine-edge-ed25519-sig".to_string(), meta_ed.clone()),
            ("x-elektrine-edge-body-ed25519-sig".to_string(), body_ed.clone()),
        ];

        assert!(verify_platform_cert_body_hmac(&secret, &bundle, &raw_body, &body_hmac));
        assert!(verify_platform_cert_body_ed25519(&pk, &bundle, &raw_body, &body_ed));
        assert!(verify_platform_cert_response(
            &bundle,
            &raw_body,
            &valid_headers,
            Some(&secret),
            Some(&pk),
            Some(9),
            now_before_exp,
        )
        .is_ok());

        // Expired platform cert bundle MUST fail to prevent replay of revoked/old certs.
        assert!(verify_platform_cert_response(
            &bundle,
            &raw_body,
            &valid_headers,
            Some(&secret),
            Some(&pk),
            Some(9),
            now_after_exp,
        )
        .is_err());

        // Missing or zero `exp` MUST fail even if signed.
        for bad_exp_val in [None, Some("0")] {
            let mut no_exp_json = original_json.clone();
            if let Some(v) = bad_exp_val {
                no_exp_json["exp"] = serde_json::json!(v);
            } else {
                no_exp_json.as_object_mut().unwrap().remove("exp");
            }
            let no_exp_raw = serde_json::to_vec(&no_exp_json).unwrap();
            let no_exp_bundle: PlatformCertBundle = serde_json::from_slice(&no_exp_raw).unwrap();
            let no_exp_body_payload = format!(
                "platform-cert-body-v1|{}|{}|{}",
                sha256_hex(&no_exp_raw),
                no_exp_bundle.etag,
                no_exp_bundle.site_id
            );
            let no_exp_headers = vec![
                ("x-elektrine-edge-sig".to_string(), meta_hmac.clone()),
                (
                    "x-elektrine-edge-body-sig".to_string(),
                    sign_hmac_v1(&secret, &no_exp_body_payload),
                ),
                ("x-elektrine-edge-ed25519-sig".to_string(), meta_ed.clone()),
                (
                    "x-elektrine-edge-body-ed25519-sig".to_string(),
                    BASE64.encode(
                        sk.sign(no_exp_body_payload.as_bytes())
                            .to_bytes()
                            .as_slice(),
                    ),
                ),
            ];
            assert!(verify_platform_cert_response(
                &no_exp_bundle,
                &no_exp_raw,
                &no_exp_headers,
                Some(&secret),
                Some(&pk),
                Some(9),
                now_before_exp,
            )
            .is_err());
        }

        // Tampering with `fullchain_pem` while keeping (etag, site_id) intact MUST fail.
        let mut bad_cert_json = original_json.clone();
        bad_cert_json["fullchain_pem"] =
            serde_json::json!("-----BEGIN CERTIFICATE-----\nEVILCERT\n-----END CERTIFICATE-----\n");
        let bad_cert_raw = serde_json::to_vec(&bad_cert_json).unwrap();
        let bad_cert_bundle: PlatformCertBundle = serde_json::from_slice(&bad_cert_raw).unwrap();
        assert!(!verify_platform_cert_body_hmac(&secret, &bad_cert_bundle, &bad_cert_raw, &body_hmac));
        assert!(!verify_platform_cert_body_ed25519(&pk, &bad_cert_bundle, &bad_cert_raw, &body_ed));
        assert!(verify_platform_cert_response(
            &bad_cert_bundle,
            &bad_cert_raw,
            &valid_headers,
            Some(&secret),
            Some(&pk),
            Some(9),
            now_before_exp,
        )
        .is_err());

        // Tampering with `key_pem` while keeping (etag, site_id) intact MUST fail.
        let mut bad_key_json = original_json.clone();
        bad_key_json["key_pem"] =
            serde_json::json!("-----BEGIN PRIVATE KEY-----\nEVILKEY\n-----END PRIVATE KEY-----\n");
        let bad_key_raw = serde_json::to_vec(&bad_key_json).unwrap();
        let bad_key_bundle: PlatformCertBundle = serde_json::from_slice(&bad_key_raw).unwrap();
        assert!(!verify_platform_cert_body_hmac(&secret, &bad_key_bundle, &bad_key_raw, &body_hmac));
        assert!(!verify_platform_cert_body_ed25519(&pk, &bad_key_bundle, &bad_key_raw, &body_ed));
        assert!(verify_platform_cert_response(
            &bad_key_bundle,
            &bad_key_raw,
            &valid_headers,
            Some(&secret),
            Some(&pk),
            Some(9),
            now_before_exp,
        )
        .is_err());

        // Missing body signatures MUST fail.
        let meta_only = vec![
            ("x-elektrine-edge-sig".to_string(), meta_hmac),
            ("x-elektrine-edge-ed25519-sig".to_string(), meta_ed),
        ];
        assert!(verify_platform_cert_response(
            &bundle,
            &raw_body,
            &meta_only,
            Some(&secret),
            Some(&pk),
            Some(9),
            now_before_exp,
        )
        .is_err());

        // Site ID mismatch MUST fail.
        assert!(verify_platform_cert_response(
            &bundle,
            &raw_body,
            &valid_headers,
            Some(&secret),
            Some(&pk),
            Some(10),
            now_before_exp,
        )
        .is_err());
    }

    #[test]
    fn config_bundle_parses_optional_wasm_integrity_json() {
        let json_with_meta = r#"{
            "site_id": 1,
            "exp": "2099-01-01T00:00:00Z",
            "etag": "sha256-abc",
            "origins": [],
            "wasm_integrity_json": "{\"\/wasm\/elektrine_wasm_bg.wasm\":\"sha384-ABC\"}"
        }"#;
        let bundle: ConfigBundle = serde_json::from_str(json_with_meta).unwrap();
        let table = OriginTable::from_bundle(&bundle);
        assert_eq!(
            table.wasm_integrity_json(),
            Some(r#"{"/wasm/elektrine_wasm_bg.wasm":"sha384-ABC"}"#)
        );

        let json_without_meta = r#"{
            "site_id": 1,
            "exp": "2099-01-01T00:00:00Z",
            "etag": "sha256-def",
            "origins": []
        }"#;
        let bundle_empty: ConfigBundle = serde_json::from_str(json_without_meta).unwrap();
        let table_empty = OriginTable::from_bundle(&bundle_empty);
        assert_eq!(table_empty.wasm_integrity_json(), None);
    }

    #[test]
    fn platform_acme_ram_snippet_purges_shared_key_and_rejects_foreign_domains() {
        let tmp = std::env::temp_dir().join(format!(
            "elektrine-edge-acme-ram-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        fs::write(tmp.join("key.pem"), "LEGACY-SHARED-KEY").unwrap();
        fs::write(tmp.join("fullchain.pem"), "LEGACY-CERT").unwrap();

        write_platform_acme_caddy_snippet(&tmp, "elektrine.com").expect("write acme snippet");
        assert!(!tmp.join("key.pem").exists());
        assert!(!tmp.join("fullchain.pem").exists());
        let caddy = fs::read_to_string(tmp.join("platform-tls.caddy")).unwrap();
        assert!(caddy.contains("https://elektrine.com:18443, https://*.elektrine.com:18443"));
        assert!(caddy.contains("dns elektrine"));
        assert!(!caddy.contains("key.pem"));

        assert!(write_platform_acme_caddy_snippet(&tmp, "evil.example").is_err());
        let _ = fs::remove_dir_all(&tmp);
    }
}
