use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use data_encoding::{BASE64, HEXLOWER_PERMISSIVE};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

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
}

#[derive(Debug, Clone, Deserialize)]
pub struct PlatformCertBundle {
    pub site_id: u64,
    pub domain: String,
    pub etag: String,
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
    pub etag: Option<String>,
}

impl OriginTable {
    pub fn from_bundle(bundle: &ConfigBundle) -> Self {
        let mut by_host = HashMap::with_capacity(bundle.origins.len());
        for origin in &bundle.origins {
            by_host.insert(origin.host.to_ascii_lowercase(), origin.clone());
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
        Self {
            by_host,
            rules,
            blocked_edge_ips,
            atomine_secret,
            privacy_pass_keys,
            privacy_pass_keys_b64url: bundle.privacy_pass_keys.clone(),
            attested_rln_keys,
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

    pub fn set_attested_rln_keys_for_test(
        &mut self,
        entries: Vec<RlnTrustedKeyEntry>,
        min_signatures: usize,
    ) {
        self.attested_rln_keys = AttestedRlnKeySet::from_entries(&entries, min_signatures);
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
    let Ok(key) = VerifyingKey::from_bytes(pubkey_bytes) else {
        return false;
    };
    let Ok(sig_raw) = BASE64.decode(sig_b64.trim().as_bytes()) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(&sig_raw) else {
        return false;
    };
    let payload = format!("{}|{}|{}", bundle.etag, bundle.exp, bundle.site_id);
    key.verify(payload.as_bytes(), &sig).is_ok()
}

pub type SharedOriginTable = Arc<RwLock<OriginTable>>;

pub fn verify_bundle_hmac(secret: &Zeroizing<String>, bundle: &ConfigBundle, sig_header: &str) -> bool {
    let Some(hex_sig) = sig_header.trim().strip_prefix("v1=") else {
        return false;
    };
    let Ok(provided) = hex_decode(hex_sig) else {
        return false;
    };
    let Ok(mut mac) = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    let payload = format!("{}|{}|{}", bundle.etag, bundle.exp, bundle.site_id);
    mac.update(payload.as_bytes());
    mac.verify_slice(&provided).is_ok()
}

pub fn verify_platform_cert_hmac(
    secret: &Zeroizing<String>,
    bundle: &PlatformCertBundle,
    sig_header: &str,
) -> bool {
    let Some(hex_sig) = sig_header.trim().strip_prefix("v1=") else {
        return false;
    };
    let Ok(provided) = hex_decode(hex_sig) else {
        return false;
    };
    let Ok(mut mac) = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    let payload = format!("platform-cert-v1|{}|{}", bundle.etag, bundle.site_id);
    mac.update(payload.as_bytes());
    mac.verify_slice(&provided).is_ok()
}

pub fn verify_platform_cert_ed25519(
    pubkey_bytes: &[u8; 32],
    bundle: &PlatformCertBundle,
    sig_b64: &str,
) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(pubkey_bytes) else {
        return false;
    };
    let Ok(sig_raw) = BASE64.decode(sig_b64.trim().as_bytes()) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(&sig_raw) else {
        return false;
    };
    let payload = format!("platform-cert-v1|{}|{}", bundle.etag, bundle.site_id);
    key.verify(payload.as_bytes(), &sig).is_ok()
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
    if domain.is_empty()
        || domain.len() > 253
        || !domain.contains('.')
        || !domain
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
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
    let _ = fs::set_permissions(cert_dir, fs::Permissions::from_mode(0o750));

    let cert_path = cert_dir.join("fullchain.pem");
    let key_path = cert_dir.join("key.pem");
    let caddy_path = cert_dir.join("platform-tls.caddy");

    atomic_write(&cert_path, bundle.fullchain_pem.as_bytes(), 0o644)?;
    atomic_write(&key_path, bundle.key_pem.as_bytes(), 0o640)?;

    let snippet = format!(
        "https://{domain}:18443, https://*.{domain}:18443 {{\n\
  bind 127.0.0.1\n\
  tls {} {}\n\
  log {{\n\
    output discard\n\
  }}\n\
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
    atomic_write(&caddy_path, snippet.as_bytes(), 0o644)?;
    Ok(())
}

fn atomic_write(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode)).map_err(|e| e.to_string())?;
    fs::rename(&tmp, path).map_err(|e| e.to_string())?;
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
        let caddy = fs::read_to_string(tmp.join("platform-tls.caddy")).unwrap();
        assert!(caddy.contains("https://elektrine.com:18443, https://*.elektrine.com:18443"));
        assert!(caddy.contains("fullchain.pem"));
        assert!(caddy.contains("key.pem"));
        let _ = fs::remove_dir_all(&tmp);
    }
}
