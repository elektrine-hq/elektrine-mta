//! Strict compiled-Rust verifier for `/run/elektrine/node.env`.
//!
//! Runs before `elektrine-node-bootstrap.sh` parses `node.env` so untrusted
//! files, symlinks, shell metacharacters, unknown keys, disallowed control-plane
//! URLs, invalid roles, or tampered `NODE_ROLE_MASK_DIGEST` values are rejected
//! in compiled Rust with constant-time digest comparison before root bash reads
//! a single line.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::Ipv6Addr;
use std::path::Path;

use data_encoding::{BASE64, BASE64URL, BASE64URL_NOPAD, HEXLOWER};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

const MAX_NODE_ENV_BYTES: u64 = 384 * 1024;
const MAX_THEME_JSON_BYTES: usize = 8 * 1024;
const MAX_THEME_B64_BYTES: usize = 256 * 1024;
const MAX_THEME_DECODED_BYTES: usize = 192 * 1024;

const ALLOWED_ROLES: &[&str] = &[
    "ap_relay",
    "arblarg_node",
    "dns_secondary",
    "edge_proxy",
    "kt_witness",
    "maid_entry",
    "maid_exit",
    "mail_bridge",
    "monarch_oracle",
    "mta_relay",
    "ohttp_relay",
    "social_pds",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedNodeEnv {
    pub public_id: String,
    pub hostname: String,
    pub roles_csv: String,
    pub rspamd_enabled: bool,
    pub isolation_level: String,
    pub control_plane_admin_mode: String,
    pub computed_role_mask_digest: String,
}

fn is_valid_key(key: &str) -> bool {
    let mut bytes = key.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn strip_matching_quotes(val: &str) -> &str {
    if val.len() >= 2
        && ((val.starts_with('"') && val.ends_with('"'))
            || (val.starts_with('\'') && val.ends_with('\'')))
    {
        &val[1..val.len() - 1]
    } else {
        val
    }
}

fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
}

fn has_shell_metachars(s: &str) -> bool {
    s.bytes()
        .any(|b| matches!(b, b'$' | b'`' | b';' | b'|' | b'&' | b'<' | b'>' | b'\\'))
}

fn normalize_hostname(raw: &str) -> String {
    raw.trim().trim_matches('.').to_ascii_lowercase()
}

fn is_valid_hostname_label(label: &str) -> bool {
    if label.is_empty() || label.len() > 63 {
        return false;
    }
    let bytes = label.as_bytes();
    bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn is_valid_domain(host: &str) -> bool {
    if host.len() < 3 || host.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    labels.len() >= 2 && labels.iter().all(|l| is_valid_hostname_label(l))
}

fn is_valid_node_hostname(host: &str) -> bool {
    host.len() >= 3
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
}

fn is_valid_port(port: &str) -> bool {
    !port.is_empty() && port.len() <= 5 && port.parse::<u16>().is_ok_and(|p| p >= 1)
}

fn is_valid_url_path(path: &str) -> bool {
    path.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'.' | b'_'
                    | b'~'
                    | b':'
                    | b'/'
                    | b'?'
                    | b'#'
                    | b'@'
                    | b'!'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
                    | b'%'
                    | b'-'
            )
    })
}

fn is_allowed_control_plane_host(host_port: &str) -> bool {
    let (host, port) = match host_port.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (host_port, None),
    };
    if let Some(p) = port
        && !is_valid_port(p)
    {
        return false;
    }
    matches!(
        host,
        "elektrine.com" | "api.elektrine.com" | "origin.elektrine.com"
    )
}

/// Matches `is_allowed_api_url` in `elektrine-node-bootstrap.sh`:
/// allows `https://(api.|origin.)?elektrine.com(:port)?(/path)?`
/// or `http(s)://100.64.0.0/10(:port)?(/path)?` (WireGuard CGNAT).
pub fn is_allowed_api_url(raw: &str) -> bool {
    let (scheme, rest) = if let Some(r) = raw.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = raw.strip_prefix("http://") {
        ("http", r)
    } else {
        return false;
    };

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if !path.is_empty() && !is_valid_url_path(path) {
        return false;
    }

    if scheme == "https" && is_allowed_control_plane_host(authority) {
        return true;
    }

    // WireGuard CGNAT 100.64.0.0/10
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if let Some(p) = port
        && !is_valid_port(p)
    {
        return false;
    }
    let octets: Vec<&str> = host.split('.').collect();
    if octets.len() != 4 {
        return false;
    }
    let parsed: Result<Vec<u8>, _> = octets
        .iter()
        .map(|o| {
            if o.len() > 1 && o.starts_with('0') {
                return Err(());
            }
            o.parse::<u8>().map_err(|_| ())
        })
        .collect();
    let Ok(nums) = parsed else {
        return false;
    };
    nums[0] == 100 && (64..=127).contains(&nums[1])
}

fn is_valid_kt_origin(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
}

fn is_valid_kt_logs(val: &str) -> bool {
    if val.is_empty() {
        return true;
    }
    val.split(';').all(|entry| {
        let Some((origin, pubkey)) = entry.split_once('|') else {
            return false;
        };
        is_valid_kt_origin(origin)
            && !pubkey.is_empty()
            && pubkey
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    })
}

fn is_valid_kt_min_tree_size(val: &str) -> bool {
    if val.is_empty() {
        return true;
    }
    if val.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    val.split(';').all(|entry| {
        let Some((origin, num)) = entry.split_once('=') else {
            return false;
        };
        is_valid_kt_origin(origin) && !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit())
    })
}

fn is_valid_public_ipv6(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('/') {
        return false;
    }
    let Ok(ip) = trimmed.parse::<Ipv6Addr>() else {
        return false;
    };
    let seg0 = ip.segments()[0];
    // Global unicast 2000::/3 only; excludes loopback, unspecified, link-local,
    // ULA (fc00::/7), multicast (ff00::/8), and IPv4-mapped addresses.
    (seg0 & 0xe000) == 0x2000
}

fn is_valid_public_ipv6_prefix(raw: &str) -> bool {
    let trimmed = raw.trim();
    let Some((ip_str, prefix_str)) = trimmed.split_once('/') else {
        return false;
    };
    if !is_valid_public_ipv6(ip_str) {
        return false;
    }
    let Ok(prefix) = prefix_str.parse::<u8>() else {
        return false;
    };
    (48..=128).contains(&prefix)
}

fn is_bool_token(val: &str) -> bool {
    matches!(val, "1" | "0" | "true" | "false" | "on" | "off")
}

fn normalize_bool(val: &str) -> bool {
    matches!(val, "true" | "1" | "on")
}

fn validate_roles(raw: &str) -> Result<String, String> {
    let mut set = BTreeSet::new();
    for item in raw.split(',') {
        let norm = item.trim().to_ascii_lowercase();
        if norm.is_empty() {
            continue;
        }
        if !ALLOWED_ROLES.contains(&norm.as_str()) {
            return Err(format!("unknown or disallowed role: {norm}"));
        }
        set.insert(norm);
    }
    if set.is_empty() {
        return Err("no roles enabled".to_string());
    }
    Ok(set.into_iter().collect::<Vec<_>>().join(","))
}

pub fn compute_role_mask_digest(sorted_roles_csv: &str, rspamd_enabled: bool) -> String {
    let rspamd_str = if rspamd_enabled { "true" } else { "false" };
    let canonical = format!("elektrine-node-roles-v1:{sorted_roles_csv}:rspamd={rspamd_str}");
    HEXLOWER.encode(&Sha256::digest(canonical.as_bytes()))
}

pub fn compute_role_mask_digest_with_isolation(
    sorted_roles_csv: &str,
    rspamd_enabled: bool,
    isolation_level: &str,
    control_plane_admin_mode: &str,
) -> String {
    let iso = isolation_level.trim().to_ascii_lowercase();
    let admin = control_plane_admin_mode.trim().to_ascii_lowercase();
    if iso.is_empty() && admin.is_empty() {
        return compute_role_mask_digest(sorted_roles_csv, rspamd_enabled);
    }
    let rspamd_str = if rspamd_enabled { "true" } else { "false" };
    let effective_iso = if iso.is_empty() {
        "operator_managed_tee"
    } else {
        iso.as_str()
    };
    let effective_admin = if admin.is_empty() {
        "enabled"
    } else {
        admin.as_str()
    };
    let canonical = format!(
        "elektrine-node-roles-v2:{sorted_roles_csv}:rspamd={rspamd_str}:isolation={effective_iso}:admin={effective_admin}"
    );
    HEXLOWER.encode(&Sha256::digest(canonical.as_bytes()))
}

fn is_known_key(key: &str) -> bool {
    matches!(
        key,
        "NODE_PUBLIC_ID"
            | "NODE_HOSTNAME"
            | "NODE_ROLES"
            | "NODE_RSPAMD_ENABLED"
            | "NODE_API_KEY"
            | "NODE_WEBHOOK_SECRET"
            | "ELEKTRINE_API_BASE_URL"
            | "NODE_CONTROL_PLANE_URL"
            | "NODE_CONTROL_PLANE_HOST"
            | "NODE_ROLE_MASK_DIGEST"
            | "NODE_ISOLATION_LEVEL"
            | "NODE_CONTROL_PLANE_ADMIN_MODE"
            | "NODE_CUSTOM_DOMAIN"
            | "NODE_IPV6"
            | "NODE_IPV6_PREFIX"
            | "NODE_PUBLIC_IFACE"
            | "NODE_HEARTBEAT_INTERVAL_SECS"
            | "NODE_KT_WITNESS_PUBLIC_KEY"
            | "NODE_MONARCH_R255_PUBKEY_HEX"
            | "NODE_WG_PUBLIC_KEY"
            | "NODE_ONION_ADDRESS"
            | "EDGE_SITE_TOKEN"
            | "EDGE_SITE_HMAC_SECRET"
            | "EDGE_CADDY_CACHE_WRAP_KEY"
            | "EDGE_CONTROL_PLANE_ED25519_PUBKEY_HEX"
            | "EDGE_OHTTP_GATEWAY_URL"
            | "MAID_SERVER_ID"
            | "MAID_FLEET_REGISTRATION_KEY"
            | "KT_WITNESS_LOG_ORIGIN"
            | "KT_WITNESS_LOG_PUBKEY"
            | "KT_WITNESS_LOGS"
            | "KT_WITNESS_MIN_TREE_SIZE"
            | "KT_WITNESS_REQUIRE_EXISTING_STATE"
            | "KT_WITNESS_PEER_FLOOR_URLS"
            | "KT_WITNESS_PEER_PUBKEYS"
            | "KT_WITNESS_REQUIRE_PEER_FLOOR"
            | "NODE_APP_RETENTION"
            | "NODE_APPS_STATE_WRAP_KEY"
            | "ELEKTRINE_STATE_SEAL_KEY_HEX"
            | "NODE_THEME_JSON"
            | "NODE_THEME_B64"
            | "ARBLARG_DOMAIN"
            | "ARBLARG_RETENTION_HOURS"
            | "ARBLARG_PERSISTENT_IDENTITY"
            | "ARBLARG_VOICE_RELAY"
            | "ARBLARG_BLOCKED_DOMAINS"
            | "SOCIAL_PDS_DOMAIN"
            | "SOCIAL_PDS_HANDLE"
            | "SOCIAL_PDS_HANDLE_DOMAIN"
            | "SOCIAL_PDS_PROFILE_URL"
            | "SOCIAL_PDS_CHAR_LIMIT"
            | "SOCIAL_PDS_BLOCKED_DOMAINS"
            | "AP_RELAY_TOKEN"
            | "MAIL_BRIDGE_BIND_MODE"
            | "MAIL_BRIDGE_LEASE_URL"
            | "MAIL_BRIDGE_WG_IP"
    )
}

/// Validates a `node.env` file strictly before root bash parses it.
pub fn verify_node_env_file(path: &Path, require_digest: bool) -> Result<VerifiedNodeEnv, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed inspecting {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("refusing symlink node env at {}", path.display()));
    }
    if !meta.file_type().is_file() {
        return Err(format!(
            "node env is not a regular file: {}",
            path.display()
        ));
    }
    if meta.len() > MAX_NODE_ENV_BYTES {
        return Err(format!(
            "node env exceeds max size ({} > {MAX_NODE_ENV_BYTES} bytes)",
            meta.len()
        ));
    }

    let raw_bytes =
        fs::read(path).map_err(|e| format!("failed reading {}: {e}", path.display()))?;
    if raw_bytes.contains(&0) {
        return Err("node env contains NUL bytes".to_string());
    }
    let content =
        String::from_utf8(raw_bytes).map_err(|_| "node env is not valid UTF-8".to_string())?;

    verify_node_env_str(&content, require_digest)
}

/// Validates `node.env` content directly.
pub fn verify_node_env_str(content: &str, require_digest: bool) -> Result<VerifiedNodeEnv, String> {
    let mut kv: BTreeMap<String, String> = BTreeMap::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, raw_val)) = line.split_once('=') else {
            return Err(format!("malformed line {line_no} in node env"));
        };
        if !is_valid_key(key) {
            return Err(format!("malformed key at line {line_no} in node env"));
        }
        if !is_known_key(key) {
            return Err(format!("unknown key in node env: {key}"));
        }
        let val = strip_matching_quotes(raw_val);
        if has_control_chars(val) {
            return Err(format!("disallowed control character in {key}"));
        }
        match key {
            "KT_WITNESS_LOGS" | "KT_WITNESS_PEER_PUBKEYS" => {
                if !is_valid_kt_logs(val) {
                    return Err(format!("invalid {key} format"));
                }
            }
            "KT_WITNESS_MIN_TREE_SIZE" => {
                if !is_valid_kt_min_tree_size(val) {
                    return Err("invalid KT_WITNESS_MIN_TREE_SIZE format".to_string());
                }
            }
            "NODE_THEME_JSON" => {
                if has_shell_metachars(val) {
                    return Err("disallowed shell metacharacter in NODE_THEME_JSON".to_string());
                }
                if !val.is_empty() {
                    if val.len() > MAX_THEME_JSON_BYTES {
                        return Err("NODE_THEME_JSON exceeds 8 KiB limit".to_string());
                    }
                    let parsed: serde_json::Value = serde_json::from_str(val)
                        .map_err(|e| format!("invalid NODE_THEME_JSON: {e}"))?;
                    if !parsed.is_object() {
                        return Err("NODE_THEME_JSON must be a JSON object".to_string());
                    }
                }
            }
            "NODE_THEME_B64" => {
                if !val.is_empty() {
                    if val.len() > MAX_THEME_B64_BYTES {
                        return Err("NODE_THEME_B64 exceeds 256 KiB limit".to_string());
                    }
                    if !val.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_')
                    }) {
                        return Err("invalid base64 alphabet in NODE_THEME_B64".to_string());
                    }
                    let decoded = decode_theme_b64(val)?;
                    if decoded.len() > MAX_THEME_DECODED_BYTES {
                        return Err("decoded NODE_THEME_B64 exceeds 192 KiB limit".to_string());
                    }
                    let parsed: serde_json::Value = serde_json::from_slice(&decoded)
                        .map_err(|e| format!("invalid JSON inside NODE_THEME_B64: {e}"))?;
                    if !parsed.is_object() {
                        return Err("decoded NODE_THEME_B64 must be a JSON object".to_string());
                    }
                }
            }
            _ => {
                if has_shell_metachars(val) {
                    return Err(format!("disallowed shell metacharacter in {key}"));
                }
            }
        }
        kv.insert(key.to_string(), val.to_string());
    }

    let get = |k: &str| kv.get(k).map(String::as_str).unwrap_or("");

    let public_id = get("NODE_PUBLIC_ID");
    if public_id.len() < 3
        || public_id.len() > 64
        || !public_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err("invalid or missing NODE_PUBLIC_ID".to_string());
    }

    let hostname = normalize_hostname(get("NODE_HOSTNAME"));
    if !is_valid_node_hostname(&hostname) {
        return Err("invalid or missing NODE_HOSTNAME".to_string());
    }

    if get("NODE_API_KEY").is_empty() {
        return Err("missing NODE_API_KEY".to_string());
    }

    let api_base = kv
        .get("ELEKTRINE_API_BASE_URL")
        .map(String::as_str)
        .unwrap_or("https://elektrine.com");
    if !is_allowed_api_url(api_base) {
        return Err(format!("untrusted ELEKTRINE_API_BASE_URL: {api_base}"));
    }

    let cp_url = get("NODE_CONTROL_PLANE_URL");
    if !cp_url.is_empty() && !is_allowed_api_url(cp_url) {
        return Err(format!("untrusted NODE_CONTROL_PLANE_URL: {cp_url}"));
    }

    let cp_host = get("NODE_CONTROL_PLANE_HOST");
    if !cp_host.is_empty() && !is_allowed_control_plane_host(cp_host) {
        return Err(format!("untrusted NODE_CONTROL_PLANE_HOST: {cp_host}"));
    }

    let ohttp_url = get("EDGE_OHTTP_GATEWAY_URL");
    if !ohttp_url.is_empty() && !is_allowed_api_url(ohttp_url) {
        return Err(format!("untrusted EDGE_OHTTP_GATEWAY_URL: {ohttp_url}"));
    }

    let lease_url = get("MAIL_BRIDGE_LEASE_URL");
    if !lease_url.is_empty() && !is_allowed_api_url(lease_url) {
        return Err(format!("untrusted MAIL_BRIDGE_LEASE_URL: {lease_url}"));
    }

    let bridge_wg_ip = get("MAIL_BRIDGE_WG_IP");
    if !bridge_wg_ip.is_empty() {
        let parsed: std::net::Ipv4Addr = bridge_wg_ip
            .parse()
            .map_err(|_| format!("invalid MAIL_BRIDGE_WG_IP: {bridge_wg_ip}"))?;
        let [a, b, _, _] = parsed.octets();
        let is_cgnat = a == 100 && (64..=127).contains(&b);
        if !(parsed.is_private() || is_cgnat || parsed == std::net::Ipv4Addr::LOCALHOST) {
            return Err(format!(
                "non-private MAIL_BRIDGE_WG_IP disallowed: {bridge_wg_ip}"
            ));
        }
    }

    let maid_id = get("MAID_SERVER_ID");
    if !maid_id.is_empty()
        && (maid_id.starts_with('0') || !maid_id.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(format!("invalid MAID_SERVER_ID: {maid_id}"));
    }

    let onion = get("NODE_ONION_ADDRESS").trim().to_ascii_lowercase();
    if !onion.is_empty() {
        let valid = onion.strip_suffix(".onion").is_some_and(|stem| {
            stem.len() == 56 && stem.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
        });
        if !valid {
            return Err("invalid NODE_ONION_ADDRESS".to_string());
        }
    }

    let node_ipv6 = get("NODE_IPV6");
    if !node_ipv6.is_empty() && !is_valid_public_ipv6(node_ipv6) {
        return Err(format!("invalid NODE_IPV6: {node_ipv6}"));
    }

    let node_ipv6_prefix = get("NODE_IPV6_PREFIX");
    if !node_ipv6_prefix.is_empty() && !is_valid_public_ipv6_prefix(node_ipv6_prefix) {
        return Err(format!("invalid NODE_IPV6_PREFIX: {node_ipv6_prefix}"));
    }

    for domain_key in [
        "NODE_CUSTOM_DOMAIN",
        "ARBLARG_DOMAIN",
        "SOCIAL_PDS_DOMAIN",
        "SOCIAL_PDS_HANDLE_DOMAIN",
    ] {
        let raw = get(domain_key);
        if !raw.is_empty() {
            let norm = normalize_hostname(raw);
            if !is_valid_domain(&norm) {
                return Err(format!("invalid {domain_key}: {raw}"));
            }
        }
    }

    for bool_key in [
        "KT_WITNESS_REQUIRE_EXISTING_STATE",
        "KT_WITNESS_REQUIRE_PEER_FLOOR",
        "ARBLARG_PERSISTENT_IDENTITY",
        "ARBLARG_VOICE_RELAY",
    ] {
        let raw = get(bool_key);
        if !raw.is_empty() && !is_bool_token(raw) {
            return Err(format!("invalid {bool_key}: {raw}"));
        }
    }

    let peer_urls = get("KT_WITNESS_PEER_FLOOR_URLS");
    if !peer_urls.is_empty() {
        for entry in peer_urls.split(',') {
            if !is_allowed_api_url(entry) {
                return Err(format!(
                    "untrusted KT_WITNESS_PEER_FLOOR_URLS entry: {entry}"
                ));
            }
        }
    }

    let retention = get("NODE_APP_RETENTION");
    if !retention.is_empty() && !matches!(retention, "ram" | "ram_only" | "sealed_nvme") {
        return Err(format!("invalid NODE_APP_RETENTION: {retention}"));
    }

    let bind_mode = get("MAIL_BRIDGE_BIND_MODE");
    if !bind_mode.is_empty() && !matches!(bind_mode, "wireguard_only" | "loopback_only") {
        return Err(format!("invalid MAIL_BRIDGE_BIND_MODE: {bind_mode}"));
    }

    let isolation_level = get("NODE_ISOLATION_LEVEL");
    if !isolation_level.is_empty()
        && !matches!(isolation_level, "hardware_isolated" | "operator_managed_tee")
    {
        return Err(format!("invalid NODE_ISOLATION_LEVEL: {isolation_level}"));
    }

    let admin_mode = get("NODE_CONTROL_PLANE_ADMIN_MODE");
    if !admin_mode.is_empty() && !matches!(admin_mode, "enabled" | "disabled") {
        return Err(format!(
            "invalid NODE_CONTROL_PLANE_ADMIN_MODE: {admin_mode}"
        ));
    }

    let handle = get("SOCIAL_PDS_HANDLE");
    if !handle.is_empty()
        && (handle.len() > 64
            || !handle
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')))
    {
        return Err(format!("invalid SOCIAL_PDS_HANDLE: {handle}"));
    }

    let profile_url = get("SOCIAL_PDS_PROFILE_URL");
    if !profile_url.is_empty()
        && (profile_url.len() > 256
            || !profile_url.starts_with("https://")
            || !profile_url
                .bytes()
                .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\'' | b'<' | b'>' | b'\\')))
    {
        return Err(format!("invalid SOCIAL_PDS_PROFILE_URL: {profile_url}"));
    }

    let ret_hours = get("ARBLARG_RETENTION_HOURS");
    if !ret_hours.is_empty() {
        let n = ret_hours
            .parse::<u32>()
            .map_err(|_| format!("invalid ARBLARG_RETENTION_HOURS: {ret_hours}"))?;
        if !(1..=8760).contains(&n) {
            return Err(format!("ARBLARG_RETENTION_HOURS out of range: {n}"));
        }
    }

    let char_limit = get("SOCIAL_PDS_CHAR_LIMIT");
    if !char_limit.is_empty() {
        let n = char_limit
            .parse::<u32>()
            .map_err(|_| format!("invalid SOCIAL_PDS_CHAR_LIMIT: {char_limit}"))?;
        if !(100..=100_000).contains(&n) {
            return Err(format!("SOCIAL_PDS_CHAR_LIMIT out of range: {n}"));
        }
    }

    let roles_csv = validate_roles(get("NODE_ROLES"))?;
    let has_mta = roles_csv.split(',').any(|r| r == "mta_relay");
    let has_admin_mutable_role = roles_csv
        .split(',')
        .any(|r| matches!(r, "arblarg_node" | "social_pds"));
    if isolation_level == "hardware_isolated"
        && admin_mode == "enabled"
        && has_admin_mutable_role
    {
        return Err(
            "NODE_ISOLATION_LEVEL=hardware_isolated conflicts with NODE_CONTROL_PLANE_ADMIN_MODE=enabled for admin-mutable roles"
                .to_string(),
        );
    }
    let rspamd_enabled = normalize_bool(get("NODE_RSPAMD_ENABLED")) && has_mta;
    let computed_v1 = compute_role_mask_digest(&roles_csv, rspamd_enabled);
    let computed_digest = compute_role_mask_digest_with_isolation(
        &roles_csv,
        rspamd_enabled,
        isolation_level,
        admin_mode,
    );

    let provided_digest = get("NODE_ROLE_MASK_DIGEST").trim().to_ascii_lowercase();
    if !provided_digest.is_empty() {
        let matches_current = provided_digest.len() == computed_digest.len()
            && bool::from(provided_digest.as_bytes().ct_eq(computed_digest.as_bytes()));
        let matches_v1 = provided_digest.len() == computed_v1.len()
            && bool::from(provided_digest.as_bytes().ct_eq(computed_v1.as_bytes()));
        if !matches_current && !matches_v1 {
            return Err(format!(
                "role_mask_digest mismatch (expected={provided_digest}, computed={computed_digest})"
            ));
        }
    } else if require_digest {
        return Err("missing required NODE_ROLE_MASK_DIGEST".to_string());
    }

    Ok(VerifiedNodeEnv {
        public_id: public_id.to_string(),
        hostname,
        roles_csv,
        rspamd_enabled,
        isolation_level: isolation_level.to_string(),
        control_plane_admin_mode: admin_mode.to_string(),
        computed_role_mask_digest: computed_digest,
    })
}

fn decode_theme_b64(raw: &str) -> Result<Vec<u8>, String> {
    BASE64URL_NOPAD
        .decode(raw.as_bytes())
        .or_else(|_| BASE64URL.decode(raw.as_bytes()))
        .or_else(|_| BASE64.decode(raw.as_bytes()))
        .map_err(|e| format!("invalid base64 in NODE_THEME_B64: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_env(roles: &str, rspamd: bool) -> String {
        let digest = compute_role_mask_digest(roles, rspamd);
        format!(
            "NODE_PUBLIC_ID=nod_abcdef123456\n\
             NODE_HOSTNAME=chat-1.nodes.elektrine.com\n\
             NODE_ROLES={roles}\n\
             NODE_RSPAMD_ENABLED={}\n\
             NODE_ROLE_MASK_DIGEST={digest}\n\
             NODE_API_KEY=secret_key_12345\n\
             ELEKTRINE_API_BASE_URL=https://elektrine.com\n\
             NODE_CUSTOM_DOMAIN=chat.example.org\n\
             NODE_APP_RETENTION=sealed_nvme\n\
             NODE_THEME_JSON={{\"preset\":\"obsidian\",\"accent\":\"#ff6a24\"}}\n",
            if rspamd { "true" } else { "false" }
        )
    }

    #[test]
    fn accepts_valid_env_with_node_apps_keys() {
        let env = valid_env("arblarg_node,social_pds", false);
        let parsed = verify_node_env_str(&env, true).unwrap();
        assert_eq!(parsed.public_id, "nod_abcdef123456");
        assert_eq!(parsed.roles_csv, "arblarg_node,social_pds");
        assert!(!parsed.rspamd_enabled);

        // Large theme with data URLs, custom CSS, and shell metacharacters passes via NODE_THEME_B64.
        let rich_theme = format!(
            "{{\"title\":\"R&D > Studio\",\"custom_css\":\"body > main {{ color: #fff; }}\",\"logo_data_url\":\"data:image/png;base64,{}\"}}",
            "A".repeat(16_384)
        );
        let b64 = BASE64URL_NOPAD.encode(rich_theme.as_bytes());
        let env_b64 = format!(
            "{}NODE_APPS_STATE_WRAP_KEY=wrap_secret_0123456789abcdef\nELEKTRINE_STATE_SEAL_KEY_HEX=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\nNODE_THEME_B64={b64}\n",
            valid_env("arblarg_node,social_pds", false)
                .lines()
                .filter(|l| !l.starts_with("NODE_THEME_JSON="))
                .collect::<Vec<_>>()
                .join("\n")
                + "\n"
        );
        assert!(verify_node_env_str(&env_b64, true).is_ok());

        // Non-object JSON or bad alphabet in NODE_THEME_B64 is rejected.
        let bad_b64_arr = BASE64URL_NOPAD.encode(b"[1,2,3]");
        let env_bad_arr = format!(
            "{}NODE_THEME_B64={bad_b64_arr}\n",
            valid_env("social_pds", false)
        );
        assert!(verify_node_env_str(&env_bad_arr, true).is_err());

        let env_bad_chars = format!(
            "{}NODE_THEME_B64=abc;reboot\n",
            valid_env("social_pds", false)
        );
        assert!(verify_node_env_str(&env_bad_chars, true).is_err());
    }

    #[test]
    fn rejects_tampered_role_mask_digest() {
        let env = valid_env("arblarg_node", false).replace(
            "NODE_ROLES=arblarg_node",
            "NODE_ROLES=arblarg_node,mta_relay",
        );
        let err = verify_node_env_str(&env, true).unwrap_err();
        assert!(err.contains("role_mask_digest mismatch"), "{err}");
    }

    #[test]
    fn rejects_shell_injection_and_unknown_keys() {
        let bad_meta = format!(
            "{}NODE_WEBHOOK_SECRET=$(id)\n",
            valid_env("arblarg_node", false)
        );
        assert!(verify_node_env_str(&bad_meta, true).is_err());

        let bad_key = format!(
            "LD_PRELOAD=/tmp/evil.so\n{}",
            valid_env("arblarg_node", false)
        );
        let err = verify_node_env_str(&bad_key, true).unwrap_err();
        assert!(err.contains("unknown key"), "{err}");

        let valid_peer_pks = format!(
            "{}KT_WITNESS_PEER_PUBKEYS=witness-a|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=;witness-b|BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n",
            valid_env("kt_witness", false)
        );
        assert!(verify_node_env_str(&valid_peer_pks, true).is_ok());

        let bad_peer_pks = format!(
            "{}KT_WITNESS_PEER_PUBKEYS=witness-a|AAA;$(id)\n",
            valid_env("kt_witness", false)
        );
        assert!(verify_node_env_str(&bad_peer_pks, true).is_err());
    }

    #[test]
    fn rejects_untrusted_urls_and_allows_wg_cgnat() {
        assert!(is_allowed_api_url("https://elektrine.com/api/compute"));
        assert!(is_allowed_api_url("https://api.elektrine.com:443/v1"));
        assert!(is_allowed_api_url("http://100.64.0.1:4000/api"));
        assert!(!is_allowed_api_url("https://evil.example/api"));
        assert!(!is_allowed_api_url("http://elektrine.com/api"));
        assert!(!is_allowed_api_url("http://127.0.0.1:4000/api"));
        assert!(!is_allowed_api_url("http://100.63.0.1/api"));
    }

    #[test]
    fn rejects_symlinks_and_missing_required_digest() {
        let dir = std::env::temp_dir().join(format!("uki-seal-env-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let real = dir.join("node.env");
        let link = dir.join("link.env");
        fs::write(&real, valid_env("mta_relay", false)).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&real, &link).unwrap();
            let err = verify_node_env_file(&link, true).unwrap_err();
            assert!(err.contains("symlink"), "{err}");
        }
        assert!(verify_node_env_file(&real, true).is_ok());

        let ok_wg_ip = format!(
            "{}MAIL_BRIDGE_WG_IP=10.200.0.1\n",
            valid_env("maid_exit,mail_bridge", false)
        );
        assert!(verify_node_env_str(&ok_wg_ip, true).is_ok());

        let bad_wg_ip = format!(
            "{}MAIL_BRIDGE_WG_IP=8.8.8.8\n",
            valid_env("maid_exit,mail_bridge", false)
        );
        let err = verify_node_env_str(&bad_wg_ip, true).unwrap_err();
        assert!(err.contains("MAIL_BRIDGE_WG_IP"), "{err}");

        let zero_wg_ip = format!(
            "{}MAIL_BRIDGE_WG_IP=0.0.0.0\n",
            valid_env("maid_exit,mail_bridge", false)
        );
        assert!(verify_node_env_str(&zero_wg_ip, true).is_err());

        let no_digest = valid_env("mta_relay", false)
            .lines()
            .filter(|l| !l.starts_with("NODE_ROLE_MASK_DIGEST="))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(verify_node_env_str(&no_digest, true).is_err());
        assert!(verify_node_env_str(&no_digest, false).is_ok());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validates_public_node_ipv6_and_prefix() {
        let ok_v6 = format!(
            "{}NODE_IPV6=2602:F41C:0:775::1\nNODE_IPV6_PREFIX=2602:F41C:0:775::/64\n",
            valid_env("edge_proxy", false)
        );
        assert!(verify_node_env_str(&ok_v6, true).is_ok());

        for bad in ["::1", "fe80::1", "fd00::1", "127.0.0.1", "2602:f41c::1/64"] {
            let s = format!("{}NODE_IPV6={bad}\n", valid_env("edge_proxy", false));
            assert!(
                verify_node_env_str(&s, true).is_err(),
                "should reject {bad}"
            );
        }
        for bad_prefix in [
            "2602:f41c::/32",
            "fe80::/64",
            "2602:f41c::1",
            "2602:f41c::/129",
        ] {
            let s = format!(
                "{}NODE_IPV6_PREFIX={bad_prefix}\n",
                valid_env("edge_proxy", false)
            );
            assert!(
                verify_node_env_str(&s, true).is_err(),
                "should reject prefix {bad_prefix}"
            );
        }
    }

    #[test]
    fn validates_isolation_level_and_admin_mode() {
        for (iso, mode) in [
            ("operator_managed_tee", "enabled"),
            ("operator_managed_tee", "disabled"),
            ("hardware_isolated", "disabled"),
            ("hardware_isolated", "enabled"),
        ] {
            let s = format!(
                "{}NODE_ISOLATION_LEVEL={iso}\nNODE_CONTROL_PLANE_ADMIN_MODE={mode}\n",
                valid_env("maid_exit,mta_relay", false)
            );
            assert!(
                verify_node_env_str(&s, true).is_ok(),
                "should accept {iso}/{mode}"
            );
        }

        let bad_iso = format!(
            "{}NODE_ISOLATION_LEVEL=untrusted\n",
            valid_env("mta_relay", false)
        );
        assert!(verify_node_env_str(&bad_iso, true).is_err());

        let bad_mode = format!(
            "{}NODE_CONTROL_PLANE_ADMIN_MODE=root\n",
            valid_env("mta_relay", false)
        );
        assert!(verify_node_env_str(&bad_mode, true).is_err());

        // hardware_isolated + enabled is rejected when admin-mutable roles are enabled.
        let conflict = format!(
            "{}NODE_ISOLATION_LEVEL=hardware_isolated\nNODE_CONTROL_PLANE_ADMIN_MODE=enabled\n",
            valid_env("arblarg_node", false)
        );
        assert!(verify_node_env_str(&conflict, true).is_err());

        // v2 role mask digest binds isolation_level and control_plane_admin_mode.
        let d1 = compute_role_mask_digest_with_isolation(
            "arblarg_node",
            false,
            "hardware_isolated",
            "disabled",
        );
        let d2 = compute_role_mask_digest_with_isolation(
            "arblarg_node",
            false,
            "operator_managed_tee",
            "enabled",
        );
        assert_ne!(d1, d2);
        let v2_env = format!(
            "NODE_PUBLIC_ID=nod_abcdef123456\n\
             NODE_HOSTNAME=chat-1.nodes.elektrine.com\n\
             NODE_ROLES=arblarg_node\n\
             NODE_RSPAMD_ENABLED=false\n\
             NODE_ISOLATION_LEVEL=hardware_isolated\n\
             NODE_CONTROL_PLANE_ADMIN_MODE=disabled\n\
             NODE_ROLE_MASK_DIGEST={d1}\n\
             NODE_API_KEY=secret_key_12345\n\
             ELEKTRINE_API_BASE_URL=https://elektrine.com\n"
        );
        let parsed_v2 = verify_node_env_str(&v2_env, true).unwrap();
        assert_eq!(parsed_v2.isolation_level, "hardware_isolated");
        assert_eq!(parsed_v2.control_plane_admin_mode, "disabled");
        assert_eq!(parsed_v2.computed_role_mask_digest, d1);
    }
}
