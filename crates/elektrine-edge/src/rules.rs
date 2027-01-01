use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::edge_intel::{
    ip_in_cidr, ip_matches_exact, normalize_asn, normalize_continent, normalize_country,
    PeerClassification,
};

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct RuleMatch {
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub methods: Vec<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub path_prefix: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct EdgeRuleEntry {
    pub id: u64,
    #[serde(default)]
    pub zone_id: u64,
    #[serde(default)]
    pub zone_domain: String,
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_priority")]
    pub priority: i64,
    #[serde(default, rename = "match")]
    pub match_cfg: RuleMatch,
    #[serde(default)]
    pub action: serde_json::Value,
}

fn default_priority() -> i64 {
    1000
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheRulePolicy {
    pub ttl_seconds: u64,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct HeaderRewrites {
    pub request: Vec<(String, String)>,
    pub response: Vec<(String, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    Waf,
    Geo,
    Acl,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtomineGateMode {
    Pow,
    Captcha,
    Both,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleOutcome {
    Allow {
        rewrites: HeaderRewrites,
        cache: Option<CacheRulePolicy>,
        force_atomine_gate: bool,
        bypass_atomine_gate: bool,
        atomine_difficulty: Option<u8>,
        atomine_mode: Option<AtomineGateMode>,
    },
    Redirect {
        status: u16,
        location: String,
    },
    Deny {
        status: u16,
        message: &'static str,
        reason: DenyReason,
    },
    RateLimited {
        retry_after_secs: u64,
    },
}

const PROTECTED_REWRITE_HEADERS: &[&str] = &[
    "host",
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "x-forwarded-for",
    "x-forwarded-proto",
    "x-forwarded-host",
    "x-real-ip",
    "cf-connecting-ip",
    "true-client-ip",
    "x-client-ip",
    "x-cluster-client-ip",
    "x-elektrine-edge-proxy",
    "x-elektrine-edge-source",
    "x-elektrine-edge-source-auth",
    "x-elektrine-edge-local-port",
    "x-elektrine-edge-local-proto",
    "x-elektrine-origin-auth",
    "x-elektrine-split-edge",
    "x-elektrine-split-edge-auth",
    "x-elektrine-circuit-id",
    "x-elektrine-circuit-auth",
    "x-elektrine-tls-fingerprint",
    "forwarded",
    "x-original-url",
    "x-rewrite-url",
    "x-host",
    "x-forwarded-server",
    "x-forwarded-scheme",
];

type RateLimitKey = (u64, String, [u8; 16], u64);

const RATE_LIMIT_SALT_ROTATE_SECS: u64 = 86_400;
pub const MAX_RATE_LIMIT_BUCKETS: usize = 65_536;

fn canonicalize_rate_limit_source_key(source_key: &str) -> std::borrow::Cow<'_, str> {
    let trimmed = source_key.trim();
    let bare = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let Ok(ip) = bare.parse::<IpAddr>() else {
        return std::borrow::Cow::Borrowed(source_key);
    };
    match ip {
        IpAddr::V4(v4) => std::borrow::Cow::Owned(v4.to_string()),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                std::borrow::Cow::Owned(v4.to_string())
            } else {
                let segs = v6.segments();
                let prefix64 = Ipv6Addr::new(segs[0], segs[1], segs[2], segs[3], 0, 0, 0, 0);
                std::borrow::Cow::Owned(format!("{prefix64}/64"))
            }
        }
    }
}

#[derive(Debug)]
struct RateLimitBucketStore {
    entries: HashMap<RateLimitKey, u64>,
    order: VecDeque<RateLimitKey>,
    max_entries: usize,
}

impl Default for RateLimitBucketStore {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            max_entries: MAX_RATE_LIMIT_BUCKETS,
        }
    }
}

impl RateLimitBucketStore {
    fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }

    fn prune_expired(&mut self, bucket_idx: u64) {
        self.entries.retain(|k, _| k.3 + 2 >= bucket_idx);
        self.order.retain(|k| self.entries.contains_key(k));
    }
}

fn fresh_rate_limit_salt() -> [u8; 32] {
    let mut salt = [0u8; 32];
    if getrandom::fill(&mut salt).is_err() {
        // Fallback entropy only if OS CSPRNG is unavailable in exotic test sandboxes.
        let mut h = Sha256::new();
        h.update(b"elektrine-edge-rl-fallback");
        h.update(std::process::id().to_le_bytes());
        salt.copy_from_slice(&h.finalize());
    }
    salt
}

#[derive(Debug)]
struct DailySaltState {
    epoch: u64,
    salt: [u8; 32],
}

impl Default for DailySaltState {
    fn default() -> Self {
        Self {
            epoch: u64::MAX,
            salt: fresh_rate_limit_salt(),
        }
    }
}

impl Drop for DailySaltState {
    fn drop(&mut self) {
        self.salt.zeroize();
    }
}

#[derive(Debug, Default)]
pub struct EdgeRateLimiter {
    buckets: Mutex<RateLimitBucketStore>,
    daily_salt: Mutex<DailySaltState>,
}

impl EdgeRateLimiter {
    #[cfg(test)]
    pub(crate) fn with_max_buckets_for_test(max_entries: usize) -> Self {
        Self {
            buckets: Mutex::new(RateLimitBucketStore {
                entries: HashMap::new(),
                order: VecDeque::new(),
                max_entries: max_entries.max(1),
            }),
            daily_salt: Mutex::new(DailySaltState::default()),
        }
    }

    #[cfg(test)]
    pub(crate) fn bucket_count_for_test(&self) -> usize {
        self.buckets.lock().map(|b| b.entries.len()).unwrap_or(0)
    }

    fn current_salt(&self, now_secs: u64) -> [u8; 32] {
        let day_epoch = now_secs / RATE_LIMIT_SALT_ROTATE_SECS;
        if let Ok(mut state) = self.daily_salt.lock() {
            if state.epoch != day_epoch {
                state.salt.zeroize();
                state.salt = fresh_rate_limit_salt();
                state.epoch = day_epoch;
                if let Ok(mut store) = self.buckets.lock() {
                    store.clear();
                }
            }
            state.salt
        } else {
            fresh_rate_limit_salt()
        }
    }

    pub fn salted_source_tag(&self, source_key: &str, now_secs: u64) -> [u8; 16] {
        let salt = self.current_salt(now_secs);
        let canonical_key = canonicalize_rate_limit_source_key(source_key);
        let mut hasher = Sha256::new();
        hasher.update(b"elektrine-edge-rl-v1\0");
        hasher.update(salt);
        hasher.update(b"\0");
        hasher.update(canonical_key.as_bytes());
        let digest = hasher.finalize();
        let mut source_tag = [0u8; 16];
        source_tag.copy_from_slice(&digest[..16]);
        source_tag
    }

    pub fn check_and_increment(
        &self,
        rule_id: u64,
        host: &str,
        source_key: &str,
        now_secs: u64,
        window_secs: u64,
        limit: u64,
    ) -> bool {
        let win = window_secs.max(1);
        let bucket_idx = now_secs / win;
        let source_tag = self.salted_source_tag(source_key, now_secs);
        let key = (rule_id, host.to_ascii_lowercase(), source_tag, bucket_idx);

        let Ok(mut store) = self.buckets.lock() else {
            return true;
        };
        if store.entries.len() > 8192 {
            store.prune_expired(bucket_idx);
        }
        if let Some(count) = store.entries.get_mut(&key) {
            *count = count.saturating_add(1);
            return *count <= limit;
        }
        if store.entries.len() >= store.max_entries {
            store.prune_expired(bucket_idx);
            while store.entries.len() >= store.max_entries {
                if let Some(oldest) = store.order.pop_front() {
                    store.entries.remove(&oldest);
                } else {
                    store.entries.clear();
                    break;
                }
            }
        }
        store.order.push_back(key.clone());
        store.entries.insert(key, 1);
        1 <= limit
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct WafRequestContext<'a> {
    pub headers: &'a [(String, String)],
    pub body: Option<&'a [u8]>,
    pub peer_intel: Option<&'a PeerClassification>,
    pub is_platform_origin: bool,
}

const MAX_WAF_PERCENT_DECODE_ROUNDS: usize = 4;
const MAX_WAF_INSPECT_BODY_BYTES: usize = 64 * 1024;

pub fn evaluate_rules(
    rules: &[EdgeRuleEntry],
    rate_limiter: &EdgeRateLimiter,
    host: &str,
    method: &str,
    path_with_query: &str,
    source_key: &str,
    now_secs: u64,
) -> RuleOutcome {
    evaluate_rules_with_context(
        rules,
        rate_limiter,
        host,
        method,
        path_with_query,
        source_key,
        now_secs,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_rules_with_context(
    rules: &[EdgeRuleEntry],
    rate_limiter: &EdgeRateLimiter,
    host: &str,
    method: &str,
    path_with_query: &str,
    source_key: &str,
    now_secs: u64,
    waf_ctx: Option<&WafRequestContext<'_>>,
) -> RuleOutcome {
    let bare_host = normalize_host(host);
    let is_platform_host = waf_ctx.is_some_and(|c| c.is_platform_origin)
        || matches!(
            bare_host.as_str(),
            "elektrine.com" | "elektrine.net" | "elektrine.org"
        )
        || bare_host.ends_with(".elektrine.com")
        || bare_host.ends_with(".elektrine.net")
        || bare_host.ends_with(".elektrine.org");
    let path_only = path_with_query.split('?').next().unwrap_or("/");
    let mut rewrites = HeaderRewrites::default();
    let mut cache_policy: Option<CacheRulePolicy> = None;
    let mut force_atomine_gate = false;
    let mut bypass_atomine_gate = false;
    let mut atomine_difficulty: Option<u8> = None;
    let mut atomine_mode: Option<AtomineGateMode> = None;
    let peer_intel = waf_ctx.and_then(|c| c.peer_intel);

    for rule in rules {
        if !rule_matches(rule, &bare_host, method, path_only) {
            continue;
        }
        let action_type = rule
            .action
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("");

        match action_type {
            "redirect" => {
                // Dynamic signed rules must never hijack or redirect platform domains.
                if is_platform_host {
                    continue;
                }
                let status = rule
                    .action
                    .get("status")
                    .and_then(|v| v.as_u64())
                    .and_then(|n| u16::try_from(n).ok())
                    .filter(|s| matches!(s, 301 | 302 | 307 | 308))
                    .unwrap_or(302);
                let loc = rule
                    .action
                    .get("location")
                    .or_else(|| rule.action.get("url"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if valid_redirect_location(loc) {
                    return RuleOutcome::Redirect {
                        status,
                        location: loc.to_string(),
                    };
                }
            }
            "geo_block" => {
                if let Some(intel) = peer_intel
                    && geo_block_matches(&rule.action, intel)
                {
                    return RuleOutcome::Deny {
                        status: 403,
                        message: "Forbidden\n",
                        reason: DenyReason::Geo,
                    };
                }
            }
            "network_acl" => {
                if let Some(intel) = peer_intel
                    && network_acl_matches(&rule.action, intel)
                {
                    let effect = rule
                        .action
                        .get("effect")
                        .and_then(|v| v.as_str())
                        .unwrap_or("deny")
                        .trim();
                    if effect.eq_ignore_ascii_case("allow") {
                        return RuleOutcome::Allow {
                            rewrites,
                            cache: cache_policy,
                            force_atomine_gate,
                            bypass_atomine_gate,
                            atomine_difficulty,
                            atomine_mode,
                        };
                    }
                    return RuleOutcome::Deny {
                        status: 403,
                        message: "Forbidden\n",
                        reason: DenyReason::Acl,
                    };
                }
            }
            "waf_basic" => {
                let custom_patterns: Vec<String> = rule
                    .action
                    .get("patterns")
                    .or_else(|| rule.action.get("block_patterns"))
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|p| p.as_str())
                            .filter(|s| !s.is_empty())
                            .map(|s| s.to_ascii_lowercase())
                            .collect()
                    })
                    .unwrap_or_default();

                if waf_basic_matches(path_with_query, waf_ctx, &custom_patterns) {
                    return RuleOutcome::Deny {
                        status: 403,
                        message: "Forbidden\n",
                        reason: DenyReason::Waf,
                    };
                }
            }
            "rate_limit" => {
                let limit = rule
                    .action
                    .get("limit")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(60);
                let window_secs = rule
                    .action
                    .get("window_seconds")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(60)
                    .clamp(1, 86_400);
                if !rate_limiter.check_and_increment(
                    rule.id,
                    &bare_host,
                    source_key,
                    now_secs,
                    window_secs,
                    limit,
                ) {
                    return RuleOutcome::RateLimited {
                        retry_after_secs: window_secs,
                    };
                }
            }
            "atomine_gate" => {
                if !atomine_audience_matches(&rule.action, peer_intel) {
                    continue;
                }
                force_atomine_gate = true;
                bypass_atomine_gate = false;
                if let Some(d) = rule
                    .action
                    .get("difficulty")
                    .and_then(|v| v.as_u64())
                    .and_then(|n| u8::try_from(n).ok())
                    .filter(|&d| d > 0)
                {
                    atomine_difficulty = Some(d.clamp(1, 26));
                }
                atomine_mode = Some(parse_atomine_mode(&rule.action));
            }
            "bypass_atomine" | "bypass_challenge" => {
                bypass_atomine_gate = true;
                force_atomine_gate = false;
            }
            "rewrite_headers" => {
                // Dynamic signed rules must never inject/override headers on platform domains.
                if is_platform_host {
                    continue;
                }
                collect_header_rewrites(
                    rule.action
                        .get("request")
                        .or_else(|| rule.action.get("request_headers")),
                    &mut rewrites.request,
                    true,
                );
                collect_header_rewrites(
                    rule.action
                        .get("response")
                        .or_else(|| rule.action.get("response_headers")),
                    &mut rewrites.response,
                    false,
                );
            }
            "cache" => {
                let ttl = rule
                    .action
                    .get("ttl_seconds")
                    .or_else(|| rule.action.get("ttl"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(300)
                    .clamp(1, 86_400);
                cache_policy = Some(CacheRulePolicy { ttl_seconds: ttl });
            }
            _ => {}
        }
    }

    RuleOutcome::Allow {
        rewrites,
        cache: cache_policy,
        force_atomine_gate,
        bypass_atomine_gate,
        atomine_difficulty,
        atomine_mode,
    }
}

fn json_string_list(action: &serde_json::Value, key: &str) -> Vec<String> {
    match action.get(key) {
        Some(serde_json::Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| match v {
                serde_json::Value::String(s) => {
                    let t = s.trim();
                    (!t.is_empty()).then(|| t.to_string())
                }
                serde_json::Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
            .collect(),
        Some(serde_json::Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                Vec::new()
            } else {
                vec![t.to_string()]
            }
        }
        Some(serde_json::Value::Number(n)) => vec![n.to_string()],
        _ => Vec::new(),
    }
}

fn geo_block_matches(action: &serde_json::Value, intel: &PeerClassification) -> bool {
    if let Some(ref peer_country) = intel.country {
        for raw in json_string_list(action, "countries") {
            if let Some(code) = normalize_country(&raw)
                && code == *peer_country
            {
                return true;
            }
        }
    }
    if let Some(ref peer_continent) = intel.continent {
        for raw in json_string_list(action, "continents") {
            if let Some(code) = normalize_continent(&raw)
                && code == peer_continent.as_str()
            {
                return true;
            }
        }
    }
    false
}

fn network_acl_matches(action: &serde_json::Value, intel: &PeerClassification) -> bool {
    if let Some(ip) = intel.ip {
        if json_string_list(action, "ips")
            .iter()
            .any(|cand| ip_matches_exact(ip, cand))
        {
            return true;
        }
        if json_string_list(action, "cidrs")
            .iter()
            .any(|cidr| ip_in_cidr(ip, cidr))
        {
            return true;
        }
    }
    if let Some(asn) = intel.asn
        && json_string_list(action, "asns")
            .iter()
            .filter_map(|s| normalize_asn(s))
            .any(|target| target == asn)
    {
        return true;
    }
    json_string_list(action, "categories")
        .iter()
        .any(|cat| intel.has_category(cat))
}

fn atomine_audience_matches(
    action: &serde_json::Value,
    peer_intel: Option<&PeerClassification>,
) -> bool {
    let audience = action
        .get("audience")
        .and_then(|v| v.as_str())
        .unwrap_or("all")
        .trim();
    if !audience.eq_ignore_ascii_case("suspicious") {
        return true;
    }
    let Some(intel) = peer_intel else {
        return false;
    };
    let configured = json_string_list(action, "suspicious");
    if configured.is_empty() {
        return intel.has_category("datacenter")
            || intel.has_category("vpn")
            || intel.has_category("tor");
    }
    configured.iter().any(|cat| intel.has_category(cat))
}

fn parse_atomine_mode(action: &serde_json::Value) -> AtomineGateMode {
    match action
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("pow")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "captcha" => AtomineGateMode::Captcha,
        "both" => AtomineGateMode::Both,
        _ => AtomineGateMode::Pow,
    }
}

fn rule_matches(rule: &EdgeRuleEntry, bare_host: &str, method: &str, path: &str) -> bool {
    let hosts_ok = if rule.match_cfg.hosts.is_empty() {
        let z = rule.zone_domain.trim().to_ascii_lowercase();
        z.is_empty() || bare_host == z || bare_host.ends_with(&format!(".{z}"))
    } else {
        rule.match_cfg
            .hosts
            .iter()
            .any(|pat| host_pattern_matches(pat, bare_host))
    };
    if !hosts_ok {
        return false;
    }

    if !rule.match_cfg.methods.is_empty()
        && !rule
            .match_cfg
            .methods
            .iter()
            .any(|m| m.eq_ignore_ascii_case(method))
    {
        return false;
    }

    if let Some(ref prefix) = rule.match_cfg.path_prefix
        && !segment_prefix_matches(prefix, path)
    {
        return false;
    }

    if !rule.match_cfg.paths.is_empty()
        && !rule.match_cfg.paths.iter().any(|p| p == path)
    {
        return false;
    }

    true
}

fn host_pattern_matches(pattern: &str, bare_host: &str) -> bool {
    let pat = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Some(suffix) = pat.strip_prefix("*.") {
        !suffix.is_empty() && bare_host.ends_with(&format!(".{suffix}"))
    } else {
        bare_host == pat
    }
}

fn segment_prefix_matches(prefix: &str, path: &str) -> bool {
    let norm = if prefix.ends_with('/') && prefix.len() > 1 {
        prefix.trim_end_matches('/')
    } else {
        prefix
    };
    if norm == "/" {
        return path.starts_with('/');
    }
    path == norm || path.starts_with(&format!("{norm}/"))
}

fn collect_header_rewrites(
    map_val: Option<&serde_json::Value>,
    dest: &mut Vec<(String, String)>,
    protect_request: bool,
) {
    let Some(obj) = map_val.and_then(|v| v.as_object()) else {
        return;
    };
    for (k, v) in obj {
        let Some(val_str) = v.as_str() else {
            continue;
        };
        let lower = k.to_ascii_lowercase();
        if !valid_header_token(&lower)
            || val_str.len() > 4096
            || val_str.bytes().any(|b| (b < 0x20 && b != 0x09) || b == 0x7f)
        {
            continue;
        }
        if protect_request && PROTECTED_REWRITE_HEADERS.contains(&lower.as_str()) {
            continue;
        }
        if !protect_request && matches!(lower.as_str(), "content-length" | "transfer-encoding" | "connection" | "upgrade") {
            continue;
        }
        dest.retain(|(existing, _)| existing != &lower);
        dest.push((lower, val_str.to_string()));
    }
}

fn valid_header_token(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^'
                        | b'_' | b'`' | b'|' | b'~'
                )
        })
}

fn valid_redirect_location(location: &str) -> bool {
    if location.is_empty()
        || location.len() > 2048
        || location.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return false;
    }
    (location.starts_with('/') && !location.starts_with("//") && !location.starts_with("/\\"))
        || location.starts_with("https://")
        || location.starts_with("http://")
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_once(input: &str, plus_as_space: bool) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        if plus_as_space && bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Iteratively decodes percent-encoding (up to `MAX_WAF_PERCENT_DECODE_ROUNDS`) and
/// returns each distinct lowercased decoding layer so single-, double-, and
/// triple-encoded payloads are all inspected.
fn decode_waf_layers(input: &str, plus_as_space: bool) -> Vec<String> {
    let mut layers = Vec::with_capacity(MAX_WAF_PERCENT_DECODE_ROUNDS + 1);
    let mut cur = input.to_string();
    layers.push(cur.to_ascii_lowercase());
    for _ in 0..MAX_WAF_PERCENT_DECODE_ROUNDS {
        let next = percent_decode_once(&cur, plus_as_space);
        if next == cur {
            break;
        }
        layers.push(next.to_ascii_lowercase());
        cur = next;
    }
    layers
}

pub fn has_suspicious_path_pattern(path: &str) -> bool {
    let has_query = path.contains('?');
    for layer in decode_waf_layers(path, has_query) {
        let normalized = layer.replace('\\', "/");
        if normalized.contains("..")
            || normalized.contains("%2e%2e")
            || normalized.contains("%00")
            || normalized.contains('\0')
            || normalized.contains('\r')
            || normalized.contains('\n')
        {
            return true;
        }
    }
    false
}

fn waf_text_matches_patterns(input: &str, plus_as_space: bool, patterns: &[String]) -> bool {
    if patterns.is_empty() {
        return false;
    }
    for layer in decode_waf_layers(input, plus_as_space) {
        if patterns.iter().any(|pat| layer.contains(pat.as_str())) {
            return true;
        }
    }
    false
}

fn waf_basic_matches(
    path_with_query: &str,
    waf_ctx: Option<&WafRequestContext<'_>>,
    custom_patterns: &[String],
) -> bool {
    if has_suspicious_path_pattern(path_with_query) {
        return true;
    }
    let has_query = path_with_query.contains('?');
    if waf_text_matches_patterns(path_with_query, has_query, custom_patterns) {
        return true;
    }
    if let Some(ctx) = waf_ctx {
        for (name, val) in ctx.headers {
            if val.contains('\0')
                || name.contains('\0')
                || waf_text_matches_patterns(val, false, custom_patterns)
            {
                return true;
            }
            if matches!(
                name.to_ascii_lowercase().as_str(),
                "referer" | "x-original-url" | "x-rewrite-url"
            ) && has_suspicious_path_pattern(val)
            {
                return true;
            }
        }
        if let Some(body) = ctx.body
            && !body.is_empty()
        {
            let slice = &body[..body.len().min(MAX_WAF_INSPECT_BODY_BYTES)];
            let body_str = String::from_utf8_lossy(slice);
            if waf_text_matches_patterns(&body_str, true, custom_patterns) {
                return true;
            }
        }
    }
    false
}

fn normalize_host(host: &str) -> String {
    host.split(':')
        .next()
        .unwrap_or("")
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_rule(id: u64, priority: i64, match_cfg: RuleMatch, action: serde_json::Value) -> EdgeRuleEntry {
        EdgeRuleEntry {
            id,
            zone_id: 1,
            zone_domain: "example.com".to_string(),
            name: format!("rule-{id}"),
            priority,
            match_cfg,
            action,
        }
    }

    #[test]
    fn evaluates_redirect_waf_rewrite_cache_and_rate_limit() {
        let rl = EdgeRateLimiter::default();
        let rules = vec![
            mk_rule(
                1,
                10,
                RuleMatch {
                    hosts: vec!["*.example.com".to_string()],
                    path_prefix: Some("/old".to_string()),
                    ..Default::default()
                },
                serde_json::json!({"type": "redirect", "status": 301, "location": "/new"}),
            ),
            mk_rule(
                2,
                20,
                RuleMatch::default(),
                serde_json::json!({"type": "waf_basic", "patterns": ["union select"]}),
            ),
            mk_rule(
                3,
                30,
                RuleMatch {
                    path_prefix: Some("/limited".to_string()),
                    ..Default::default()
                },
                serde_json::json!({"type": "rate_limit", "limit": 1, "window_seconds": 60}),
            ),
            mk_rule(
                4,
                40,
                RuleMatch::default(),
                serde_json::json!({
                    "type": "rewrite_headers",
                    "request": {"x-custom-in": "yes", "host": "evil.example"},
                    "response": {"x-frame-options": "DENY"}
                }),
            ),
            mk_rule(
                5,
                50,
                RuleMatch::default(),
                serde_json::json!({"type": "cache", "ttl_seconds": 120}),
            ),
        ];

        // 1. Subdomain match redirects /old and /old/foo, but NOT /oldschool or apex
        assert_eq!(
            evaluate_rules(&rules, &rl, "app.example.com", "GET", "/old/1", "ua", 100),
            RuleOutcome::Redirect {
                status: 301,
                location: "/new".to_string()
            }
        );

        // 2. WAF blocks raw, single-encoded, double-encoded, and plus-encoded patterns on apex/subdomains
        assert!(matches!(
            evaluate_rules(&rules, &rl, "example.com", "GET", "/search?q=union%20select", "ua", 100),
            RuleOutcome::Deny { status: 403, .. }
        ));
        assert!(matches!(
            evaluate_rules(&rules, &rl, "example.com", "GET", "/search?q=union%2520select", "ua", 100),
            RuleOutcome::Deny { status: 403, .. }
        ));
        assert!(matches!(
            evaluate_rules(&rules, &rl, "example.com", "GET", "/search?q=union+select", "ua", 100),
            RuleOutcome::Deny { status: 403, .. }
        ));
        assert!(matches!(
            evaluate_rules(&rules, &rl, "example.com", "GET", "/search?q=union select", "ua", 100),
            RuleOutcome::Deny { status: 403, .. }
        ));
        // Double-encoded path traversal and backslash traversal are blocked.
        assert!(matches!(
            evaluate_rules(&rules, &rl, "example.com", "GET", "/%252e%252e%252fetc/passwd", "ua", 100),
            RuleOutcome::Deny { status: 403, .. }
        ));
        assert!(matches!(
            evaluate_rules(&rules, &rl, "example.com", "GET", "/%2e%2e%5csecret", "ua", 100),
            RuleOutcome::Deny { status: 403, .. }
        ));
        // Header and body inspection catches patterns hidden outside the URL path.
        let bad_headers = vec![("x-custom".to_string(), "foo union%20select bar".to_string())];
        let hdr_ctx = WafRequestContext {
            headers: &bad_headers,
            body: None,
            peer_intel: None,
            is_platform_origin: false,
        };
        assert!(matches!(
            evaluate_rules_with_context(
                &rules,
                &rl,
                "example.com",
                "GET",
                "/clean",
                "ua",
                100,
                Some(&hdr_ctx),
            ),
            RuleOutcome::Deny { status: 403, .. }
        ));
        let body_ctx = WafRequestContext {
            headers: &[],
            body: Some(b"query=1+UNION%2520SELECT+password"),
            peer_intel: None,
            is_platform_origin: false,
        };
        assert!(matches!(
            evaluate_rules_with_context(
                &rules,
                &rl,
                "example.com",
                "POST",
                "/clean",
                "ua",
                100,
                Some(&body_ctx),
            ),
            RuleOutcome::Deny { status: 403, .. }
        ));

        // 3. Rewrites + cache accumulate; protected Host header ignored
        match evaluate_rules(&rules, &rl, "example.com", "GET", "/oldschool", "ua", 100) {
            RuleOutcome::Allow { rewrites, cache, .. } => {
                assert_eq!(rewrites.request, vec![("x-custom-in".to_string(), "yes".to_string())]);
                assert_eq!(rewrites.response, vec![("x-frame-options".to_string(), "DENY".to_string())]);
                assert_eq!(cache, Some(CacheRulePolicy { ttl_seconds: 120 }));
            }
            other => panic!("unexpected: {other:?}"),
        }

        // 4. Rate limit allows 1st, rejects 2nd in window
        assert!(matches!(
            evaluate_rules(&rules, &rl, "example.com", "GET", "/limited", "ua", 100),
            RuleOutcome::Allow { .. }
        ));
        assert!(matches!(
            evaluate_rules(&rules, &rl, "example.com", "GET", "/limited", "ua", 101),
            RuleOutcome::RateLimited { .. }
        ));
    }

    #[test]
    fn rate_limiter_uses_ephemeral_daily_rotating_ram_salt() {
        let rl_a = EdgeRateLimiter::default();
        let rl_b = EdgeRateLimiter::default();

        let tag_a_day1 = rl_a.salted_source_tag("203.0.113.42", 100);
        let tag_a_day1_again = rl_a.salted_source_tag("203.0.113.42", 200);
        let tag_b_day1 = rl_b.salted_source_tag("203.0.113.42", 100);
        let tag_a_day2 = rl_a.salted_source_tag("203.0.113.42", 86_400 + 100);

        assert_eq!(tag_a_day1, tag_a_day1_again);
        assert_ne!(tag_a_day1, tag_b_day1);
        assert_ne!(tag_a_day1, tag_a_day2);
    }

    #[test]
    fn enforces_geo_block_network_acl_and_gate_audience_and_mode() {
        let rl = EdgeRateLimiter::default();
        let rules = vec![
            mk_rule(
                1,
                10,
                RuleMatch {
                    path_prefix: Some("/".to_string()),
                    ..Default::default()
                },
                serde_json::json!({"type": "network_acl", "effect": "allow", "ips": ["203.0.113.5"]}),
            ),
            mk_rule(
                2,
                20,
                RuleMatch {
                    path_prefix: Some("/".to_string()),
                    ..Default::default()
                },
                serde_json::json!({"type": "network_acl", "effect": "deny", "cidrs": ["203.0.113.0/24"], "categories": ["tor"]}),
            ),
            mk_rule(
                3,
                30,
                RuleMatch {
                    path_prefix: Some("/".to_string()),
                    ..Default::default()
                },
                serde_json::json!({"type": "geo_block", "countries": ["KP"], "continents": ["AN"]}),
            ),
            mk_rule(
                4,
                40,
                RuleMatch {
                    path_prefix: Some("/protected".to_string()),
                    ..Default::default()
                },
                serde_json::json!({"type": "atomine_gate", "audience": "suspicious", "suspicious": ["vpn"], "mode": "captcha"}),
            ),
        ];

        // Exact allow ACL short-circuits before deny CIDR
        let allowed_peer = PeerClassification {
            ip: Some("203.0.113.5".parse().unwrap()),
            country: Some("KP".to_string()),
            continent: Some("AS".to_string()),
            asn: None,
            categories: vec!["tor"],
        };
        let ctx_allow = WafRequestContext {
            headers: &[],
            body: None,
            peer_intel: Some(&allowed_peer),
            is_platform_origin: false,
        };
        assert!(matches!(
            evaluate_rules_with_context(&rules, &rl, "example.com", "GET", "/", "s", 100, Some(&ctx_allow)),
            RuleOutcome::Allow { .. }
        ));

        // CIDR / category deny ACL blocks with DenyReason::Acl
        let denied_peer = PeerClassification {
            ip: Some("203.0.113.9".parse().unwrap()),
            country: Some("US".to_string()),
            continent: Some("NA".to_string()),
            asn: None,
            categories: vec![],
        };
        let ctx_acl = WafRequestContext {
            headers: &[],
            body: None,
            peer_intel: Some(&denied_peer),
            is_platform_origin: false,
        };
        assert!(matches!(
            evaluate_rules_with_context(&rules, &rl, "example.com", "GET", "/", "s", 100, Some(&ctx_acl)),
            RuleOutcome::Deny { status: 403, reason: DenyReason::Acl, .. }
        ));

        // Geo block blocks matching country with DenyReason::Geo
        let geo_peer = PeerClassification {
            ip: Some("198.51.100.10".parse().unwrap()),
            country: Some("KP".to_string()),
            continent: Some("AS".to_string()),
            asn: None,
            categories: vec![],
        };
        let ctx_geo = WafRequestContext {
            headers: &[],
            body: None,
            peer_intel: Some(&geo_peer),
            is_platform_origin: false,
        };
        assert!(matches!(
            evaluate_rules_with_context(&rules, &rl, "example.com", "GET", "/", "s", 100, Some(&ctx_geo)),
            RuleOutcome::Deny { status: 403, reason: DenyReason::Geo, .. }
        ));

        // Suspicious-only captcha gate skips clean visitors and triggers for VPN visitors
        let clean_peer = PeerClassification {
            ip: Some("198.51.100.20".parse().unwrap()),
            country: Some("DE".to_string()),
            continent: Some("EU".to_string()),
            asn: Some(3320),
            categories: vec![],
        };
        let ctx_clean = WafRequestContext {
            headers: &[],
            body: None,
            peer_intel: Some(&clean_peer),
            is_platform_origin: false,
        };
        assert!(matches!(
            evaluate_rules_with_context(&rules, &rl, "example.com", "GET", "/protected", "s", 100, Some(&ctx_clean)),
            RuleOutcome::Allow { force_atomine_gate: false, atomine_mode: None, .. }
        ));

        let vpn_peer = PeerClassification {
            ip: Some("198.51.100.21".parse().unwrap()),
            country: Some("DE".to_string()),
            continent: Some("EU".to_string()),
            asn: Some(64512),
            categories: vec!["vpn"],
        };
        let ctx_vpn = WafRequestContext {
            headers: &[],
            body: None,
            peer_intel: Some(&vpn_peer),
            is_platform_origin: false,
        };
        assert!(matches!(
            evaluate_rules_with_context(&rules, &rl, "example.com", "GET", "/protected", "s", 100, Some(&ctx_vpn)),
            RuleOutcome::Allow { force_atomine_gate: true, atomine_mode: Some(AtomineGateMode::Captcha), .. }
        ));
    }

    #[test]
    fn m24_suppresses_rewrites_on_platform_custom_domains_and_protects_auth_ip_headers() {
        let rl = EdgeRateLimiter::default();
        let rules = vec![mk_rule(
            1,
            10,
            RuleMatch {
                hosts: vec!["custom-profile.example".to_string()],
                path_prefix: Some("/".to_string()),
                ..Default::default()
            },
            serde_json::json!({
                "type": "rewrite_headers",
                "request": {
                    "x-elektrine-origin-auth": "forged",
                    "cf-connecting-ip": "1.2.3.4",
                    "true-client-ip": "1.2.3.4",
                    "x-client-ip": "1.2.3.4",
                    "x-cluster-client-ip": "1.2.3.4",
                    "x-safe": "ok"
                },
                "response": {
                    "content-security-policy": "default-src *"
                }
            }),
        )];

        // Platform custom domain suppresses BOTH request and response rewrites
        let plat_ctx = WafRequestContext {
            headers: &[],
            body: None,
            peer_intel: None,
            is_platform_origin: true,
        };
        match evaluate_rules_with_context(
            &rules,
            &rl,
            "custom-profile.example",
            "GET",
            "/",
            "s",
            100,
            Some(&plat_ctx),
        ) {
            RuleOutcome::Allow { rewrites, .. } => {
                assert!(rewrites.request.is_empty());
                assert!(rewrites.response.is_empty());
            }
            other => panic!("unexpected: {other:?}"),
        }

        // Non-platform origin drops protected auth/IP headers while preserving safe header
        let cust_ctx = WafRequestContext {
            headers: &[],
            body: None,
            peer_intel: None,
            is_platform_origin: false,
        };
        match evaluate_rules_with_context(
            &rules,
            &rl,
            "custom-profile.example",
            "GET",
            "/",
            "s",
            100,
            Some(&cust_ctx),
        ) {
            RuleOutcome::Allow { rewrites, .. } => {
                assert_eq!(rewrites.request, vec![("x-safe".to_string(), "ok".to_string())]);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn low09_rate_limiter_buckets_ipv6_by_slash64_and_enforces_hard_cap() {
        let rl = EdgeRateLimiter::with_max_buckets_for_test(4);

        // Two distinct IPv6 host addresses inside the same /64 must share one bucket!
        assert!(rl.check_and_increment(1, "example.com", "2001:db8:abcd:1234::1", 1_000, 60, 2));
        assert!(rl.check_and_increment(
            1,
            "example.com",
            "2001:db8:abcd:1234:ffff:eeee:dddd:cccc",
            1_000,
            60,
            2
        ));
        assert!(
            !rl.check_and_increment(
                1,
                "example.com",
                "[2001:db8:abcd:1234:1111::99]",
                1_000,
                60,
                2
            ),
            "3rd request in same /64 must hit rate limit"
        );
        assert_eq!(rl.bucket_count_for_test(), 1);

        // IPv4-mapped IPv6 shares the IPv4 bucket.
        assert!(rl.check_and_increment(1, "example.com", "198.51.100.7", 1_000, 60, 1));
        assert!(!rl.check_and_increment(1, "example.com", "::ffff:198.51.100.7", 1_000, 60, 1));
        assert_eq!(rl.bucket_count_for_test(), 2);

        // Rotating across many distinct /64 prefixes never exceeds hard max_entries cap (4).
        for prefix in 0u16..32 {
            let ip = format!("2001:db8:abcd:{prefix:04x}::1");
            let _ = rl.check_and_increment(1, "example.com", &ip, 1_000, 60, 10);
            assert!(
                rl.bucket_count_for_test() <= 4,
                "rate limiter bucket count must stay bounded by hard cap"
            );
        }
    }
}
