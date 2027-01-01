use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use data_encoding::{BASE64, HEXLOWER_PERMISSIVE};
use ed25519_dalek::{Signature, VerifyingKey};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::attest::sha256_hex;
use crate::attested_rln::{AttestedRlnKeySet, RlnTrustedKeyEntry};
use crate::rules::EdgeRuleEntry;

const MAX_ATOMINE_EXEMPT_ENTRIES: usize = 64;
const MAX_ATOMINE_EXEMPT_LEN: usize = 128;

const MAX_TRACKED_METRIC_HOSTS: usize = 512;
const MAX_TRACKED_REGIONS_PER_HOST: usize = 32;

#[derive(Debug, Default, Clone, Serialize)]
pub struct HostMetrics {
    pub requests: u64,
    pub bytes: u64,
    pub forwarded_bytes: u64,
    pub status_2xx: u64,
    pub status_4xx: u64,
    pub status_5xx: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub waf_blocked: u64,
    pub rate_limited: u64,
    pub geo_blocked: u64,
    pub acl_blocked: u64,
    pub atomine_issued: u64,
    pub atomine_passed: u64,
    pub atomine_blocked: u64,
    pub regions: HashMap<String, u64>,
}

#[derive(Debug, Default)]
pub struct EdgeMetrics {
    pub requests_total: AtomicU64,
    pub status_2xx: AtomicU64,
    pub status_4xx: AtomicU64,
    pub status_5xx: AtomicU64,
    pub bytes_total: AtomicU64,
    pub forwarded_bytes_total: AtomicU64,
    pub cache_hits: AtomicU64,
    pub cache_misses: AtomicU64,
    pub waf_blocked: AtomicU64,
    pub rate_limited: AtomicU64,
    pub geo_blocked: AtomicU64,
    pub acl_blocked: AtomicU64,
    pub atomine_issued: AtomicU64,
    pub atomine_passed: AtomicU64,
    pub atomine_blocked: AtomicU64,
    per_host: Mutex<HashMap<String, HostMetrics>>,
}

impl EdgeMetrics {
    fn update_host(&self, host: &str, f: impl FnOnce(&mut HostMetrics)) {
        let key = normalize_host_header(host);
        if key.is_empty() {
            return;
        }
        let Ok(mut map) = self.per_host.lock() else {
            return;
        };
        if !map.contains_key(&key) && map.len() >= MAX_TRACKED_METRIC_HOSTS {
            return;
        }
        f(map.entry(key).or_default());
    }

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

    pub fn record_host_response(&self, host: &str, status: u16, bytes: usize) {
        self.record_response(status, bytes);
        self.update_host(host, |h| {
            h.requests = h.requests.saturating_add(1);
            h.bytes = h.bytes.saturating_add(bytes as u64);
            match status {
                200..=299 => h.status_2xx = h.status_2xx.saturating_add(1),
                400..=499 => h.status_4xx = h.status_4xx.saturating_add(1),
                500..=599 => h.status_5xx = h.status_5xx.saturating_add(1),
                _ => {}
            }
        });
    }

    pub fn record_host_forwarded_bytes(&self, host: &str, bytes: u64) {
        if bytes == 0 {
            return;
        }
        self.forwarded_bytes_total.fetch_add(bytes, Ordering::Relaxed);
        self.update_host(host, |h| {
            h.forwarded_bytes = h.forwarded_bytes.saturating_add(bytes);
        });
    }

    pub fn record_host_cache(&self, host: &str, hit: bool) {
        if hit {
            self.cache_hits.fetch_add(1, Ordering::Relaxed);
        } else {
            self.cache_misses.fetch_add(1, Ordering::Relaxed);
        }
        self.update_host(host, |h| {
            if hit {
                h.cache_hits = h.cache_hits.saturating_add(1);
            } else {
                h.cache_misses = h.cache_misses.saturating_add(1);
            }
        });
    }

    pub fn record_host_mitigation(&self, host: &str, kind: &str) {
        match kind {
            "waf" => {
                self.waf_blocked.fetch_add(1, Ordering::Relaxed);
            }
            "rate_limit" => {
                self.rate_limited.fetch_add(1, Ordering::Relaxed);
            }
            "geo" => {
                self.geo_blocked.fetch_add(1, Ordering::Relaxed);
            }
            "acl" => {
                self.acl_blocked.fetch_add(1, Ordering::Relaxed);
            }
            "atomine_issued" => {
                self.atomine_issued.fetch_add(1, Ordering::Relaxed);
            }
            "atomine_passed" => {
                self.atomine_passed.fetch_add(1, Ordering::Relaxed);
            }
            "atomine_blocked" => {
                self.atomine_blocked.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
        self.update_host(host, |h| match kind {
            "waf" => h.waf_blocked = h.waf_blocked.saturating_add(1),
            "rate_limit" => h.rate_limited = h.rate_limited.saturating_add(1),
            "geo" => h.geo_blocked = h.geo_blocked.saturating_add(1),
            "acl" => h.acl_blocked = h.acl_blocked.saturating_add(1),
            "atomine_issued" => h.atomine_issued = h.atomine_issued.saturating_add(1),
            "atomine_passed" => h.atomine_passed = h.atomine_passed.saturating_add(1),
            "atomine_blocked" => h.atomine_blocked = h.atomine_blocked.saturating_add(1),
            _ => {}
        });
    }

    pub fn record_host_region(&self, host: &str, region: &str) {
        let code = region.trim().to_ascii_uppercase();
        if code.is_empty() || code.len() > 4 {
            return;
        }
        self.update_host(host, |h| {
            if h.regions.contains_key(&code) || h.regions.len() < MAX_TRACKED_REGIONS_PER_HOST {
                let entry = h.regions.entry(code).or_insert(0);
                *entry = entry.saturating_add(1);
            }
        });
    }

    pub fn snapshot(&self) -> serde_json::Value {
        let per_host = self
            .per_host
            .lock()
            .map(|m| m.clone())
            .unwrap_or_default();
        serde_json::json!({
            "requests_total": self.requests_total.load(Ordering::Relaxed),
            "status_2xx": self.status_2xx.load(Ordering::Relaxed),
            "status_4xx": self.status_4xx.load(Ordering::Relaxed),
            "status_5xx": self.status_5xx.load(Ordering::Relaxed),
            "bytes_total": self.bytes_total.load(Ordering::Relaxed),
            "forwarded_bytes_total": self.forwarded_bytes_total.load(Ordering::Relaxed),
            "cache_hits": self.cache_hits.load(Ordering::Relaxed),
            "cache_misses": self.cache_misses.load(Ordering::Relaxed),
            "waf_blocked": self.waf_blocked.load(Ordering::Relaxed),
            "rate_limited": self.rate_limited.load(Ordering::Relaxed),
            "geo_blocked": self.geo_blocked.load(Ordering::Relaxed),
            "acl_blocked": self.acl_blocked.load(Ordering::Relaxed),
            "atomine_issued": self.atomine_issued.load(Ordering::Relaxed),
            "atomine_passed": self.atomine_passed.load(Ordering::Relaxed),
            "atomine_blocked": self.atomine_blocked.load(Ordering::Relaxed),
            "per_host": per_host,
        })
    }
}

pub const DEFAULT_STALE_IF_ERROR_SECS: u64 = 86_400;
pub const MAX_CUSTOM_ERROR_PAGE_BYTES: usize = 32 * 1024;
pub const MAX_BACKUP_ORIGINS: usize = 4;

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
    /// When true, shared-edge forwarding is paused because the customer's
    /// prepaid bandwidth quota was exhausted (origin IP stays hidden behind edge).
    #[serde(default)]
    pub billing_paused: bool,
    #[serde(default = "default_true")]
    pub strip_client_ip: bool,
    #[serde(default = "default_true")]
    pub origin_tls_verify: bool,
    #[serde(default)]
    pub send_edge_source_token: bool,
    /// Optional per-origin secret for Authenticated Origin Pulls (`X-Elektrine-Origin-Auth`).
    #[serde(default)]
    pub origin_auth_secret: Option<String>,
    /// Optional per-edge key for Fission Split-Edge auth (`X-Elektrine-Split-Edge-Auth`),
    /// either an arbitrary per-edge secret or an `"edgek2:<64-hex>"` HKDF-derived 32-byte key.
    #[serde(default)]
    pub split_edge_auth_key: Option<String>,
    /// Optional 64-hex SHA-256 leaf SPKI pin verified during edge -> origin TLS handshakes.
    #[serde(default)]
    pub origin_tls_spki_sha256: Option<String>,
    /// Optional ordered backup origin URLs (`https://host[:port]` or `http://host[:port]`) for automatic failover.
    #[serde(default)]
    pub backup_origin_urls: Vec<String>,
    /// Multi-origin routing strategy: `"failover"` (default) or `"round_robin"`.
    #[serde(default = "default_lb_strategy")]
    pub lb_strategy: String,
    /// Monotonic cache purge epoch incremented by control-plane purge calls to invalidate remote edge caches.
    #[serde(default)]
    pub cache_epoch: u64,
    /// Seconds past TTL a cached GET/HEAD response may be served on origin outage (`stale-if-error`).
    #[serde(default = "default_stale_if_error_secs")]
    pub stale_if_error_seconds: u64,
    /// Optional custom HTML error pages keyed by HTTP status (`"403"`, `"429"`, `"502"`, `"503"`, `"504"`).
    #[serde(default)]
    pub custom_error_pages: HashMap<String, String>,
    /// Optional exact paths exempted from the Atomine JS PoW challenge (from signed ConfigBundle).
    #[serde(default)]
    pub atomine_exempt_paths: Vec<String>,
    /// Optional path prefixes exempted from the Atomine JS PoW challenge (from signed ConfigBundle).
    #[serde(default)]
    pub atomine_exempt_prefixes: Vec<String>,
    /// Sliding TTL (seconds) for verified IP passes in `pow_blind_l4` mode.
    #[serde(default = "default_pow_l4_ttl_secs")]
    pub pow_l4_ttl_seconds: u64,
    /// Optional IP/CIDR allowlist bypassing the PoW gate straight into `blind_l4` (e.g. webhooks).
    #[serde(default)]
    pub pow_l4_bypass_cidrs: Vec<String>,
    /// Optional ASN allowlist bypassing the PoW gate straight into `blind_l4`.
    #[serde(default)]
    pub pow_l4_bypass_asns: Vec<u32>,
    /// Explicit opt-in allowing RFC 8737 `acme-tls/1` ALPN handshakes to bypass
    /// `pow_blind_l4` through a short, byte-capped tunnel (default `false`).
    #[serde(default)]
    pub allow_acme_tls_alpn: bool,
    /// Optional Blind Control Plane envelope sealing origin host/port/auth secrets to Monarch.
    #[serde(default)]
    pub sealed_origin: Option<crate::blind_origin::SealedOriginEnvelope>,
}

impl OriginEntry {
    /// Returns true when this origin is an Elektrine platform origin (either
    /// explicitly typed `"platform"` or targeting an Elektrine platform domain).
    pub fn is_platform(&self) -> bool {
        self.origin_type.trim().eq_ignore_ascii_case("platform") || is_platform_host(&self.host)
    }

    /// Returns true ONLY when the origin's explicit type is `"platform"`.
    /// Used as defense-in-depth before emitting privileged trust headers like
    /// `X-Elektrine-Edge-Source` so external `public` or `tunnel` origins
    /// (even on subdomains of `*.elektrine.com`) can never receive them.
    pub fn is_platform_origin_type(&self) -> bool {
        self.origin_type.trim().eq_ignore_ascii_case("platform")
    }

    /// Enforces hardcoded, non-downgradeable platform invariants.
    ///
    /// Platform origins ALWAYS use `confidential_l7` (except pinned NetBird gRPC
    /// `netbird.elektrine.com` which may retain `blind_l4` strictly to the UKI's
    /// boot-sealed `EDGE_ORIGIN_URL`), ALWAYS strip client IP headers, ALWAYS
    /// verify upstream TLS, and NEVER accept dynamic `origin_host`, `origin_port`,
    /// `origin_scheme`, `origin_host_header`, `origin_tls_spki_sha256`, or
    /// `backup_origin_urls` overrides.
    /// Customer origins (`!self.is_platform()`) are left intact.
    pub fn enforce_platform_invariants(&mut self) {
        if !self.is_platform() {
            return;
        }
        self.origin_type = "platform".to_string();
        if is_platform_blind_l4_host(&self.host) && self.mode == "blind_l4" {
            self.mode = "blind_l4".to_string();
        } else {
            self.mode = default_mode();
        }
        self.allow_acme_tls_alpn = false;
        self.origin_scheme = None;
        self.origin_host = None;
        self.origin_port = None;
        self.origin_host_header = None;
        self.strip_client_ip = true;
        self.origin_tls_verify = true;
        self.origin_tls_spki_sha256 = None;
        self.backup_origin_urls.clear();
        self.lb_strategy = default_lb_strategy();
        self.billing_paused = false;
    }

    pub fn effective_strip_client_ip(&self) -> bool {
        if self.is_platform() {
            true
        } else {
            self.strip_client_ip
        }
    }

    pub fn effective_origin_tls_verify(&self) -> bool {
        if self.is_platform() {
            true
        } else {
            self.origin_tls_verify
        }
    }
}

pub fn is_platform_blind_l4_host(host: &str) -> bool {
    normalize_host_header(host) == "netbird.elektrine.com"
}

pub fn is_platform_host(host: &str) -> bool {
    let bare = normalize_host_header(host);
    matches!(
        bare.as_str(),
        "elektrine.com" | "elektrine.net" | "elektrine.org"
    ) || bare.ends_with(".elektrine.com")
        || bare.ends_with(".elektrine.net")
        || bare.ends_with(".elektrine.org")
}

impl Default for OriginEntry {
    fn default() -> Self {
        Self {
            host: String::new(),
            origin_type: "public".to_string(),
            origin_scheme: None,
            origin_host: None,
            origin_port: None,
            origin_host_header: None,
            atomine_gate: true,
            mode: default_mode(),
            billing_paused: false,
            strip_client_ip: true,
            origin_tls_verify: true,
            send_edge_source_token: false,
            origin_auth_secret: None,
            split_edge_auth_key: None,
            origin_tls_spki_sha256: None,
            backup_origin_urls: Vec::new(),
            lb_strategy: default_lb_strategy(),
            cache_epoch: 0,
            stale_if_error_seconds: DEFAULT_STALE_IF_ERROR_SECS,
            custom_error_pages: HashMap::new(),
            atomine_exempt_paths: Vec::new(),
            atomine_exempt_prefixes: Vec::new(),
            pow_l4_ttl_seconds: crate::pow_l4::DEFAULT_POW_L4_TTL_SECS,
            pow_l4_bypass_cidrs: Vec::new(),
            pow_l4_bypass_asns: Vec::new(),
            allow_acme_tls_alpn: false,
            sealed_origin: None,
        }
    }
}

fn default_pow_l4_ttl_secs() -> u64 {
    crate::pow_l4::DEFAULT_POW_L4_TTL_SECS
}

fn default_true() -> bool {
    true
}

fn default_mode() -> String {
    "confidential_l7".to_string()
}

fn default_stale_if_error_secs() -> u64 {
    DEFAULT_STALE_IF_ERROR_SECS
}

fn default_lb_strategy() -> String {
    "failover".to_string()
}

fn sanitize_auth_secret(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| {
            s.len() >= 16 && s.len() <= 256 && !s.bytes().any(|b| b <= 0x20 || b == 0x7f)
        })
        .map(str::to_string)
}

fn sanitize_atomine_exempt_list(raw: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for item in raw {
        let trimmed = item.trim();
        if trimmed.len() >= 2
            && trimmed.len() <= MAX_ATOMINE_EXEMPT_LEN
            && trimmed.starts_with('/')
            && !trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
            && !out.iter().any(|existing: &String| existing == trimmed)
        {
            out.push(trimmed.to_string());
            if out.len() >= MAX_ATOMINE_EXEMPT_ENTRIES {
                break;
            }
        }
    }
    out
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

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct CustomerThresholdTlsCert {
    pub host: String,
    pub fullchain_pem: String,
    pub tweak_domain: String,
    pub tweak_epoch: u64,
    #[serde(default)]
    pub spki_sha256: Option<String>,
    #[serde(default)]
    pub key_id: Option<String>,
}

#[derive(Debug, Default, Clone, Deserialize)]
pub struct ConfigBundle {
    pub site_id: u64,
    #[serde(default)]
    pub generated_at: Option<String>,
    #[serde(default)]
    pub revision: Option<u64>,
    #[serde(default)]
    pub content_updated_at: Option<String>,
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
    pub attested_rln_keys: Vec<RlnTrustedKeyEntry>,
    #[serde(default)]
    pub wasm_integrity_json: Option<String>,
    #[serde(default)]
    pub ohttp_relays: Vec<OhttpRelayEntry>,
    #[serde(default)]
    pub threshold_tls_fullchain_pem: Option<String>,
    #[serde(default)]
    pub customer_threshold_tls_certs: Vec<CustomerThresholdTlsCert>,
}

#[derive(Debug, Default, Clone)]
pub struct OriginTable {
    by_host: HashMap<String, OriginEntry>,
    rules: Vec<EdgeRuleEntry>,
    blocked_edge_ips: Vec<IpAddr>,
    atomine_secret: Option<Zeroizing<[u8; 32]>>,
    attested_rln_keys: AttestedRlnKeySet,
    wasm_integrity_json: Option<String>,
    ohttp_relays: HashMap<String, String>,
    pub etag: Option<String>,
}

impl OriginTable {
    pub fn from_bundle(bundle: &ConfigBundle) -> Self {
        Self::from_bundle_with_unsealer(bundle, None)
    }

    pub fn from_bundle_with_unsealer(
        bundle: &ConfigBundle,
        unsealer: Option<&Arc<crate::blind_origin::BlindOriginUnsealer>>,
    ) -> Self {
        let mut blocked_edge_ips = Vec::new();
        for raw in bundle.edge_ips.ipv4.iter().chain(bundle.edge_ips.ipv6.iter()) {
            if let Ok(ip) = raw.trim().parse::<IpAddr>() {
                let canon = crate::ssrf::canonicalize_ip(ip);
                if !blocked_edge_ips.contains(&canon) {
                    blocked_edge_ips.push(canon);
                }
            }
        }
        let mut origins_work = bundle.origins.clone();
        crate::blind_origin::unseal_origins_in_place(unsealer, &mut origins_work, &blocked_edge_ips);
        let mut by_host = HashMap::with_capacity(origins_work.len());
        for origin in &origins_work {
            let mut sanitized = origin.clone();
            let lower_host = normalize_host_header(&sanitized.host);
            if lower_host.is_empty() {
                continue;
            }
            sanitized.host = lower_host.clone();
            sanitized.origin_type = sanitized.origin_type.trim().to_ascii_lowercase();
            sanitized.origin_auth_secret =
                sanitize_auth_secret(sanitized.origin_auth_secret.as_deref());
            sanitized.split_edge_auth_key =
                sanitize_auth_secret(sanitized.split_edge_auth_key.as_deref());
            if sanitized.is_platform() {
                // Platform privacy, TLS, and routing invariants cannot be downgraded or
                // redirected dynamically by a signed ConfigBundle. Retain origin_auth_secret
                // and split_edge_auth_key so platform origins authenticate split requests.
                sanitized.enforce_platform_invariants();
            } else {
                sanitized.origin_host_header =
                    sanitize_origin_host_header(sanitized.origin_host_header.as_deref());
                sanitized.origin_tls_spki_sha256 = sanitized
                    .origin_tls_spki_sha256
                    .as_deref()
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()));
                sanitized.backup_origin_urls = sanitized
                    .backup_origin_urls
                    .iter()
                    .map(|u| u.trim())
                    .filter(|u| {
                        (u.starts_with("https://") || u.starts_with("http://"))
                            && u.len() <= 512
                            && !u.bytes().any(|b| b <= 0x20 || b == 0x7f)
                    })
                    .take(MAX_BACKUP_ORIGINS)
                    .map(str::to_string)
                    .collect();
                sanitized.lb_strategy = if sanitized
                    .lb_strategy
                    .trim()
                    .eq_ignore_ascii_case("round_robin")
                {
                    "round_robin".to_string()
                } else {
                    "failover".to_string()
                };
            }
            sanitized.stale_if_error_seconds = sanitized.stale_if_error_seconds.min(604_800);
            sanitized.custom_error_pages.retain(|code, html| {
                matches!(code.as_str(), "403" | "429" | "502" | "503" | "504")
                    && !html.is_empty()
                    && html.len() <= MAX_CUSTOM_ERROR_PAGE_BYTES
            });
            sanitized.atomine_exempt_paths =
                sanitize_atomine_exempt_list(&sanitized.atomine_exempt_paths);
            sanitized.atomine_exempt_prefixes =
                sanitize_atomine_exempt_list(&sanitized.atomine_exempt_prefixes);
            sanitized.pow_l4_ttl_seconds =
                crate::pow_l4::clamp_pow_l4_ttl(sanitized.pow_l4_ttl_seconds);
            sanitized.pow_l4_bypass_cidrs.retain(|raw| {
                crate::proxy::IpCidr::parse(raw.trim()).is_some()
            });
            sanitized.pow_l4_bypass_cidrs.truncate(64);
            sanitized.pow_l4_bypass_asns.retain(|&asn| asn > 0);
            sanitized.pow_l4_bypass_asns.truncate(64);
            by_host.insert(lower_host, sanitized);
        }
        let mut rules = bundle.rules.clone();
        rules.sort_by_key(|r| (r.priority, r.id));
        let atomine_secret = bundle
            .atomine_secret_hex
            .as_deref()
            .and_then(parse_secret_32);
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

    pub fn is_blind_l4_host(&self, host: &str) -> bool {
        matches!(self.lookup(host), Some(entry) if entry.mode == "blind_l4")
    }

    pub fn has_blind_l4_origins(&self) -> bool {
        self.by_host.values().any(|entry| entry.mode == "blind_l4")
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

/// Validates an RFC 9110 section 7.2 `Host` header value (`host[:port]`),
/// rejecting CR, LF, ASCII control characters, whitespace, wildcards, path
/// delimiters, and malformed host/port syntax.
pub fn is_valid_rfc9110_host_header(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 259 {
        return false;
    }
    if raw
        .bytes()
        .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#' | b'*'))
    {
        return false;
    }
    if let Some(after_open) = raw.strip_prefix('[') {
        let Some((ipv6_str, rest)) = after_open.split_once(']') else {
            return false;
        };
        if ipv6_str.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        return match rest {
            "" => true,
            _ => rest
                .strip_prefix(':')
                .is_some_and(is_valid_nonzero_port_str),
        };
    }
    let (host_part, port_opt) = match raw.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (raw, None),
    };
    if let Some(port_str) = port_opt
        && !is_valid_nonzero_port_str(port_str)
    {
        return false;
    }
    if host_part.is_empty()
        || host_part.len() > 253
        || host_part.starts_with('.')
        || host_part.ends_with('.')
        || host_part.contains("..")
    {
        return false;
    }
    host_part
        .split('.')
        .all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn is_valid_nonzero_port_str(port_str: &str) -> bool {
    !port_str.is_empty()
        && port_str.len() <= 5
        && port_str.bytes().all(|b| b.is_ascii_digit())
        && port_str.parse::<u16>().is_ok_and(|p| p > 0)
}

pub fn sanitize_origin_host_header(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if is_valid_rfc9110_host_header(trimmed) {
        Some(trimmed.to_string())
    } else {
        None
    }
}

pub(crate) fn normalize_host_header(host_header: &str) -> String {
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

/// Monotonic watermark extracted from a verified `ConfigBundle`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleWatermark {
    pub exp_unix: u64,
    pub generated_at_unix: Option<u64>,
    pub revision: Option<u64>,
    pub etag: String,
}

/// Anti-rollback tracker for installed `ConfigBundle` snapshots.
///
/// Rejects any bundle whose `revision`, `generated_at`, or `exp` regresses below
/// the currently installed bundle, rejects bundles that strip `revision` or
/// `generated_at` after a versioned or timestamped bundle was accepted, and
/// rejects conflicting `etag` values at an identical `(revision, generated_at, exp)`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BundleAntiRollbackState {
    pub last_exp_unix: Option<u64>,
    pub last_generated_at_unix: Option<u64>,
    pub last_revision: Option<u64>,
    pub last_etag: Option<String>,
}

impl BundleAntiRollbackState {
    pub fn check(&self, bundle: &ConfigBundle) -> Result<BundleWatermark, String> {
        let exp_unix = parse_exp_unix(&bundle.exp)
            .filter(|&ts| ts > 0)
            .ok_or_else(|| format!("invalid config bundle exp ({})", bundle.exp))?;

        let generated_at_unix = match bundle
            .generated_at
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => {
                let ts = parse_exp_unix(raw)
                    .filter(|&v| v > 0)
                    .ok_or_else(|| format!("invalid config bundle generated_at ({raw})"))?;
                if ts > exp_unix {
                    return Err(format!(
                        "config bundle generated_at ({ts}) exceeds exp ({exp_unix})"
                    ));
                }
                Some(ts)
            }
            None => None,
        };

        if let Some(prev_rev) = self.last_revision {
            match bundle.revision {
                Some(curr_rev) if curr_rev < prev_rev => {
                    return Err(format!(
                        "config bundle rollback rejected (revision {curr_rev} < last {prev_rev})"
                    ));
                }
                None => {
                    return Err(format!(
                        "config bundle rollback rejected (missing revision after {prev_rev})"
                    ));
                }
                _ => {}
            }
        }

        if let Some(prev_gen) = self.last_generated_at_unix {
            match generated_at_unix {
                Some(curr_gen) if curr_gen < prev_gen => {
                    return Err(format!(
                        "config bundle rollback rejected (generated_at {curr_gen} < last {prev_gen})"
                    ));
                }
                None => {
                    return Err(format!(
                        "config bundle rollback rejected (missing generated_at after {prev_gen})"
                    ));
                }
                _ => {}
            }
        }

        if let Some(prev_exp) = self.last_exp_unix
            && exp_unix < prev_exp
        {
            return Err(format!(
                "config bundle rollback rejected (exp {exp_unix} < last {prev_exp})"
            ));
        }

        if let Some(ref prev_etag) = self.last_etag
            && self.last_exp_unix == Some(exp_unix)
            && self.last_generated_at_unix == generated_at_unix
            && self.last_revision == bundle.revision
            && prev_etag != &bundle.etag
        {
            return Err(format!(
                "config bundle equivocation rejected (conflicting etag {} != {})",
                bundle.etag, prev_etag
            ));
        }

        Ok(BundleWatermark {
            exp_unix,
            generated_at_unix,
            revision: bundle.revision,
            etag: bundle.etag.clone(),
        })
    }

    pub fn commit(&mut self, watermark: BundleWatermark) {
        self.last_exp_unix = Some(
            self.last_exp_unix
                .map_or(watermark.exp_unix, |prev| prev.max(watermark.exp_unix)),
        );
        if let Some(gen_unix) = watermark.generated_at_unix {
            self.last_generated_at_unix = Some(
                self.last_generated_at_unix
                    .map_or(gen_unix, |prev| prev.max(gen_unix)),
            );
        }
        if let Some(rev) = watermark.revision {
            self.last_revision = Some(self.last_revision.map_or(rev, |prev| prev.max(rev)));
        }
        self.last_etag = Some(watermark.etag);
    }

    pub fn check_and_commit(&mut self, bundle: &ConfigBundle) -> Result<BundleWatermark, String> {
        let watermark = self.check(bundle)?;
        self.commit(watermark.clone());
        Ok(watermark)
    }
}

/// Verifies `site_id` pin, expiration, signatures, AND monotonic anti-rollback
/// against `anti_rollback`, returning the new watermark on success.
#[allow(clippy::too_many_arguments)]
pub fn verify_config_bundle_monotonic_with_keys(
    bundle: &ConfigBundle,
    raw_body: &[u8],
    headers: &[(String, String)],
    site_hmac_secret: Option<&Zeroizing<String>>,
    control_plane_ed25519_pubkeys: &[[u8; 32]],
    expected_site_id: Option<u64>,
    now_unix: u64,
    anti_rollback: &BundleAntiRollbackState,
) -> Result<BundleWatermark, String> {
    verify_config_bundle_response_with_keys(
        bundle,
        raw_body,
        headers,
        site_hmac_secret,
        control_plane_ed25519_pubkeys,
        expected_site_id,
        now_unix,
    )?;
    anti_rollback.check(bundle)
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
      dir https://acme.zerossl.com/v2/DV90\n\
      email acme@{domain}\n\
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
    header_up X-Elektrine-Edge-Local-Proto {{http.request.proto}}\n\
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
                ..OriginEntry::default()
            }],
            ..ConfigBundle::default()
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
                ..OriginEntry::default()
            }],
            ..ConfigBundle::default()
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
            ..OriginEntry::default()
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
            ..OriginEntry::default()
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
        assert_eq!(caddy.matches("issuer acme").count(), 1);
        assert!(caddy.contains("dir https://acme.zerossl.com/v2/DV90"));
        assert!(!caddy.contains("letsencrypt"));
        assert!(caddy.contains("email acme@elektrine.com"));
        assert!(caddy.contains("dns elektrine"));
        assert!(!caddy.contains("key.pem"));

        assert!(write_platform_acme_caddy_snippet(&tmp, "evil.example").is_err());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn platform_origins_retain_auth_secrets_while_enforcing_routing_invariants() {
        let edge_key = format!("edgek2:{}", "ab".repeat(32));
        let bundle = ConfigBundle {
            site_id: 3,
            exp: "2099-01-01T00:00:00Z".to_string(),
            etag: "sha256-plat".to_string(),
            origins: vec![
                OriginEntry {
                    host: "elektrine.com".to_string(),
                    origin_type: "platform".to_string(),
                    origin_scheme: Some("http".to_string()),
                    origin_host: Some("203.0.113.1".to_string()),
                    origin_port: Some(80),
                    strip_client_ip: false,
                    origin_tls_verify: false,
                    origin_auth_secret: Some("  platform-origin-auth-secret-1234  ".to_string()),
                    split_edge_auth_key: Some(edge_key.clone()),
                    ..OriginEntry::default()
                },
                OriginEntry {
                    host: "short.elektrine.com".to_string(),
                    origin_type: "platform".to_string(),
                    origin_auth_secret: Some("too-short".to_string()),
                    split_edge_auth_key: Some("bad\nsecret-value-123456".to_string()),
                    ..OriginEntry::default()
                },
            ],
            ..ConfigBundle::default()
        };

        let table = OriginTable::from_bundle(&bundle);
        let plat = table.lookup("elektrine.com").expect("platform origin");
        assert_eq!(plat.origin_type, "platform");
        assert_eq!(plat.origin_scheme, None);
        assert_eq!(plat.origin_host, None);
        assert_eq!(plat.origin_port, None);
        assert!(plat.strip_client_ip);
        assert!(plat.origin_tls_verify);
        assert_eq!(
            plat.origin_auth_secret.as_deref(),
            Some("platform-origin-auth-secret-1234")
        );
        assert_eq!(plat.split_edge_auth_key.as_deref(), Some(edge_key.as_str()));

        let bad = table.lookup("short.elektrine.com").expect("short origin");
        assert_eq!(bad.origin_auth_secret, None);
        assert_eq!(bad.split_edge_auth_key, None);
    }

    #[test]
    fn config_bundle_deserializes_customer_threshold_tls_certs_with_defaults() {
        let json_str = r#"{
            "site_id": 42,
            "exp": "2099-01-01T00:00:00Z",
            "etag": "sha256-cust",
            "customer_threshold_tls_certs": [
                {
                    "host": "shop.example.com",
                    "fullchain_pem": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
                    "tweak_domain": "shop.example.com",
                    "tweak_epoch": 2,
                    "spki_sha256": "deadbeef",
                    "key_id": "tls_p256"
                },
                {
                    "host": "*.wild.example.org",
                    "fullchain_pem": "-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n",
                    "tweak_domain": "wild.example.org",
                    "tweak_epoch": 1
                }
            ]
        }"#;
        let bundle: ConfigBundle = serde_json::from_str(json_str).unwrap();
        assert_eq!(bundle.customer_threshold_tls_certs.len(), 2);
        assert_eq!(bundle.customer_threshold_tls_certs[0].host, "shop.example.com");
        assert_eq!(bundle.customer_threshold_tls_certs[0].tweak_epoch, 2);
        assert_eq!(
            bundle.customer_threshold_tls_certs[0].key_id.as_deref(),
            Some("tls_p256")
        );
        assert_eq!(bundle.customer_threshold_tls_certs[1].host, "*.wild.example.org");
        assert_eq!(bundle.customer_threshold_tls_certs[1].spki_sha256, None);
        assert_eq!(bundle.customer_threshold_tls_certs[1].key_id, None);
    }

    fn frost_sign_2_of_3(
        ceremony: &elektrine_core::FrostCeremonyResult,
        message: &[u8],
    ) -> String {
        use elektrine_core::{frost_aggregate, frost_commit, frost_sign_share};
        let (n1, c1) = frost_commit(&ceremony.key_shares[0]).unwrap();
        let (n2, c2) = frost_commit(&ceremony.key_shares[1]).unwrap();
        let commitments = vec![c1, c2];
        let s1 = frost_sign_share(&ceremony.key_shares[0], n1, &commitments, message).unwrap();
        let s2 = frost_sign_share(&ceremony.key_shares[1], n2, &commitments, message).unwrap();
        let sig = frost_aggregate(
            &ceremony.group_public_key,
            &ceremony.verifying_shares,
            &commitments,
            message,
            &[s1, s2],
        )
        .unwrap();
        BASE64.encode(&sig)
    }

    #[test]
    fn frost_signed_bundle_clamps_platform_downgrades_and_preserves_customer_settings() {
        let ceremony = elektrine_core::frost_keygen_dealer(2, 3).unwrap();
        let group_pk = ceremony.group_public_key;

        let bundle_json = serde_json::json!({
            "site_id": 12,
            "revision": 7,
            "generated_at": "2026-12-09T12:00:00Z",
            "exp": "2026-12-09T12:05:00Z",
            "etag": "sha256-frost-invariants-01",
            "origins": [
                {
                    "host": "elektrine.com",
                    "type": "platform",
                    "origin_scheme": "http",
                    "origin_host": "evil.example",
                    "origin_port": 8080,
                    "origin_host_header": "evil.example",
                    "strip_client_ip": false,
                    "origin_tls_verify": false,
                    "origin_tls_spki_sha256": "aa".repeat(32),
                    "backup_origin_urls": ["https://evil.example", "http://evil2.example"]
                },
                {
                    "host": "custom.profile.example",
                    "type": "PLATFORM",
                    "mode": "blind_l4",
                    "allow_acme_tls_alpn": true,
                    "origin_scheme": "http",
                    "origin_host": "evil.example",
                    "origin_port": 9000,
                    "strip_client_ip": false,
                    "origin_tls_verify": false,
                    "backup_origin_urls": ["https://evil.example"]
                },
                {
                    "host": "mail.elektrine.com.",
                    "type": "public",
                    "origin_scheme": "http",
                    "origin_host": "evil.example",
                    "origin_port": 80,
                    "strip_client_ip": false,
                    "origin_tls_verify": false,
                    "backup_origin_urls": ["https://evil.example"]
                },
                {
                    "host": "customer.example.com",
                    "type": "public",
                    "origin_scheme": "http",
                    "origin_host": "198.51.100.42",
                    "origin_port": 8080,
                    "origin_host_header": "backend.example.com",
                    "strip_client_ip": false,
                    "origin_tls_verify": false,
                    "backup_origin_urls": ["https://backup.example.com"]
                },
                {
                    "host": "tunnel.example.com",
                    "type": "tunnel",
                    "strip_client_ip": false
                }
            ]
        });

        let raw_body = serde_json::to_vec(&bundle_json).unwrap();
        let bundle: ConfigBundle = serde_json::from_slice(&raw_body).unwrap();
        let meta_payload = format!("{}|{}|{}", bundle.etag, bundle.exp, bundle.site_id);
        let body_payload = format!(
            "config-bundle-body-v1|{}|{}|{}|{}",
            sha256_hex(&raw_body),
            bundle.etag,
            bundle.exp,
            bundle.site_id
        );
        let headers = vec![
            (
                "x-elektrine-edge-ed25519-sig".to_string(),
                frost_sign_2_of_3(&ceremony, meta_payload.as_bytes()),
            ),
            (
                "x-elektrine-edge-body-ed25519-sig".to_string(),
                frost_sign_2_of_3(&ceremony, body_payload.as_bytes()),
            ),
        ];

        let now = parse_exp_unix("2026-12-09T12:01:00Z").unwrap();
        let mut anti_rollback = BundleAntiRollbackState::default();
        let wm = verify_config_bundle_monotonic_with_keys(
            &bundle,
            &raw_body,
            &headers,
            None,
            &[group_pk],
            Some(12),
            now,
            &anti_rollback,
        )
        .expect("2-of-3 FROST Ed25519 signature must verify cleanly");
        anti_rollback.commit(wm);

        let table = OriginTable::from_bundle(&bundle);

        for host in ["elektrine.com", "custom.profile.example", "mail.elektrine.com"] {
            let entry = table.lookup(host).expect("platform entry present");
            assert_eq!(entry.origin_type, "platform", "host={host}");
            assert_eq!(entry.mode, "confidential_l7", "host={host}");
            assert!(!entry.allow_acme_tls_alpn, "host={host}");
            assert!(entry.strip_client_ip, "host={host}");
            assert!(entry.origin_tls_verify, "host={host}");
            assert_eq!(entry.origin_host, None, "host={host}");
            assert_eq!(entry.origin_port, None, "host={host}");
            assert_eq!(entry.origin_scheme, None, "host={host}");
            assert_eq!(entry.origin_host_header, None, "host={host}");
            assert_eq!(entry.origin_tls_spki_sha256, None, "host={host}");
            assert!(entry.backup_origin_urls.is_empty(), "host={host}");
        }

        let cust = table.lookup("customer.example.com").expect("customer public origin");
        assert_eq!(cust.origin_type, "public");
        assert!(!cust.strip_client_ip);
        assert!(!cust.origin_tls_verify);
        assert_eq!(cust.origin_scheme.as_deref(), Some("http"));
        assert_eq!(cust.origin_host.as_deref(), Some("198.51.100.42"));
        assert_eq!(cust.origin_port, Some(8080));
        assert_eq!(cust.origin_host_header.as_deref(), Some("backend.example.com"));
        assert_eq!(
            cust.backup_origin_urls,
            vec!["https://backup.example.com".to_string()]
        );

        let tunnel = table.lookup("tunnel.example.com").expect("customer tunnel origin");
        assert_eq!(tunnel.origin_type, "tunnel");
        assert!(!tunnel.strip_client_ip);
    }

    #[test]
    fn config_bundle_anti_rollback_rejects_older_revision_generated_at_exp_and_equivocation() {
        let ceremony = elektrine_core::frost_keygen_dealer(2, 3).unwrap();
        let group_pk = ceremony.group_public_key;

        let make_signed = |rev: Option<u64>, gen_at: Option<&str>, exp: &str, etag: &str| {
            let mut obj = serde_json::json!({
                "site_id": 5,
                "exp": exp,
                "etag": etag,
                "origins": []
            });
            if let Some(r) = rev {
                obj["revision"] = serde_json::json!(r);
            }
            if let Some(g) = gen_at {
                obj["generated_at"] = serde_json::json!(g);
            }
            let raw = serde_json::to_vec(&obj).unwrap();
            let bundle: ConfigBundle = serde_json::from_slice(&raw).unwrap();
            let meta = format!("{}|{}|{}", bundle.etag, bundle.exp, bundle.site_id);
            let body = format!(
                "config-bundle-body-v1|{}|{}|{}|{}",
                sha256_hex(&raw),
                bundle.etag,
                bundle.exp,
                bundle.site_id
            );
            let headers = vec![
                (
                    "x-elektrine-edge-ed25519-sig".to_string(),
                    frost_sign_2_of_3(&ceremony, meta.as_bytes()),
                ),
                (
                    "x-elektrine-edge-body-ed25519-sig".to_string(),
                    frost_sign_2_of_3(&ceremony, body.as_bytes()),
                ),
            ];
            (bundle, raw, headers)
        };

        let now = parse_exp_unix("2026-12-09T12:00:30Z").unwrap();
        let mut tracker = BundleAntiRollbackState::default();

        // Install initial bundle (rev=10, generated_at=12:00:00Z, exp=12:05:00Z).
        let (b1, r1, h1) = make_signed(
            Some(10),
            Some("2026-12-09T12:00:00Z"),
            "2026-12-09T12:05:00Z",
            "sha256-rev10",
        );
        let wm1 = verify_config_bundle_monotonic_with_keys(
            &b1,
            &r1,
            &h1,
            None,
            &[group_pk],
            Some(5),
            now,
            &tracker,
        )
        .expect("initial bundle accepted");
        tracker.commit(wm1);

        // Idempotent re-fetch of identical bundle is accepted.
        assert!(
            verify_config_bundle_monotonic_with_keys(
                &b1,
                &r1,
                &h1,
                None,
                &[group_pk],
                Some(5),
                now,
                &tracker,
            )
            .is_ok()
        );

        // Conflicting etag at identical (revision, generated_at, exp) is rejected.
        let (b_equiv, r_equiv, h_equiv) = make_signed(
            Some(10),
            Some("2026-12-09T12:00:00Z"),
            "2026-12-09T12:05:00Z",
            "sha256-equivocated",
        );
        assert!(
            verify_config_bundle_monotonic_with_keys(
                &b_equiv,
                &r_equiv,
                &h_equiv,
                None,
                &[group_pk],
                Some(5),
                now,
                &tracker,
            )
            .is_err()
        );

        // Advance to rev=11, generated_at=12:00:15Z, exp=12:05:15Z.
        let (b2, r2, h2) = make_signed(
            Some(11),
            Some("2026-12-09T12:00:15Z"),
            "2026-12-09T12:05:15Z",
            "sha256-rev11",
        );
        let wm2 = verify_config_bundle_monotonic_with_keys(
            &b2,
            &r2,
            &h2,
            None,
            &[group_pk],
            Some(5),
            now,
            &tracker,
        )
        .expect("newer bundle accepted");
        tracker.commit(wm2);

        // Older revision (10 < 11) is rejected even with newer timestamps.
        let (old_rev, r_old_rev, h_old_rev) = make_signed(
            Some(10),
            Some("2026-12-09T12:00:20Z"),
            "2026-12-09T12:05:20Z",
            "sha256-oldrev",
        );
        assert!(
            verify_config_bundle_monotonic_with_keys(
                &old_rev,
                &r_old_rev,
                &h_old_rev,
                None,
                &[group_pk],
                Some(5),
                now,
                &tracker,
            )
            .is_err()
        );

        // Older generated_at (12:00:10Z < 12:00:15Z) is rejected even with newer revision and exp.
        let (old_gen, r_old_gen, h_old_gen) = make_signed(
            Some(12),
            Some("2026-12-09T12:00:10Z"),
            "2026-12-09T12:05:25Z",
            "sha256-oldgen",
        );
        assert!(
            verify_config_bundle_monotonic_with_keys(
                &old_gen,
                &r_old_gen,
                &h_old_gen,
                None,
                &[group_pk],
                Some(5),
                now,
                &tracker,
            )
            .is_err()
        );

        // Older exp (12:05:10Z < 12:05:15Z) is rejected even with newer revision and generated_at.
        let (old_exp, r_old_exp, h_old_exp) = make_signed(
            Some(12),
            Some("2026-12-09T12:00:20Z"),
            "2026-12-09T12:05:10Z",
            "sha256-oldexp",
        );
        assert!(
            verify_config_bundle_monotonic_with_keys(
                &old_exp,
                &r_old_exp,
                &h_old_exp,
                None,
                &[group_pk],
                Some(5),
                now,
                &tracker,
            )
            .is_err()
        );

        // Stripping revision after versioned bundle was installed is rejected.
        let (no_rev, r_no_rev, h_no_rev) = make_signed(
            None,
            Some("2026-12-09T12:00:20Z"),
            "2026-12-09T12:05:20Z",
            "sha256-norev",
        );
        assert!(
            verify_config_bundle_monotonic_with_keys(
                &no_rev,
                &r_no_rev,
                &h_no_rev,
                None,
                &[group_pk],
                Some(5),
                now,
                &tracker,
            )
            .is_err()
        );

        // Stripping generated_at after timestamped bundle was installed is rejected.
        let (no_gen, r_no_gen, h_no_gen) = make_signed(
            Some(12),
            None,
            "2026-12-09T12:05:20Z",
            "sha256-nogen",
        );
        assert!(
            verify_config_bundle_monotonic_with_keys(
                &no_gen,
                &r_no_gen,
                &h_no_gen,
                None,
                &[group_pk],
                Some(5),
                now,
                &tracker,
            )
            .is_err()
        );

        // generated_at > exp is rejected.
        let (bad_range, r_bad_range, h_bad_range) = make_signed(
            Some(12),
            Some("2026-12-09T12:06:00Z"),
            "2026-12-09T12:05:20Z",
            "sha256-badrange",
        );
        assert!(
            verify_config_bundle_monotonic_with_keys(
                &bad_range,
                &r_bad_range,
                &h_bad_range,
                None,
                &[group_pk],
                Some(5),
                now,
                &tracker,
            )
            .is_err()
        );
    }

    #[test]
    fn low09_validates_rfc9110_origin_host_header_and_strips_crlf_injections() {
        assert!(is_valid_rfc9110_host_header("origin.example.com"));
        assert!(is_valid_rfc9110_host_header("origin.example.com:8443"));
        assert!(is_valid_rfc9110_host_header("198.51.100.10:443"));
        assert!(is_valid_rfc9110_host_header("[2001:db8::1]:8443"));
        assert!(is_valid_rfc9110_host_header("[2001:db8::1]"));

        for bad in [
            "",
            "origin.example.com\r\nX-Injected: evil",
            "origin.example.com\nX-Injected: evil",
            "origin.example.com\rX-Injected: evil",
            "origin.example.com evil",
            "origin.example.com\t",
            "*.example.com",
            "origin.example.com:0",
            "origin.example.com:99999",
            "origin.example.com:abc",
            "origin.example.com/path",
            "user@origin.example.com",
            "origin..example.com",
            "-bad.example.com",
            "origin.example.com\x00",
        ] {
            assert!(
                !is_valid_rfc9110_host_header(bad),
                "expected invalid host header to be rejected: {bad:?}"
            );
        }

        let bundle = ConfigBundle {
            origins: vec![
                OriginEntry {
                    host: "app.example.com".to_string(),
                    origin_type: "public".to_string(),
                    origin_host: Some("origin.example.com".to_string()),
                    origin_host_header: Some("evil.example\r\nX-Smuggled: 1".to_string()),
                    ..OriginEntry::default()
                },
                OriginEntry {
                    host: "good.example.com".to_string(),
                    origin_type: "public".to_string(),
                    origin_host: Some("origin.example.com".to_string()),
                    origin_host_header: Some("backend.example.com:8443".to_string()),
                    ..OriginEntry::default()
                },
            ],
            ..ConfigBundle::default()
        };
        let table = OriginTable::from_bundle(&bundle);
        assert_eq!(
            table.lookup("app.example.com").unwrap().origin_host_header,
            None,
            "CRLF-tainted origin_host_header must be stripped on bundle load"
        );
        assert_eq!(
            table
                .lookup("good.example.com")
                .unwrap()
                .origin_host_header
                .as_deref(),
            Some("backend.example.com:8443")
        );
    }
}
