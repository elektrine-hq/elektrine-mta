use std::collections::HashMap;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleOutcome {
    Allow {
        rewrites: HeaderRewrites,
        cache: Option<CacheRulePolicy>,
        force_atomine_gate: bool,
        bypass_atomine_gate: bool,
        atomine_difficulty: Option<u8>,
    },
    Redirect {
        status: u16,
        location: String,
    },
    Deny {
        status: u16,
        message: &'static str,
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
    "x-elektrine-edge-proxy",
    "x-elektrine-edge-source",
    "x-elektrine-edge-source-auth",
    "x-elektrine-edge-local-port",
    "x-elektrine-edge-local-proto",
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
    buckets: Mutex<HashMap<RateLimitKey, u64>>,
    daily_salt: Mutex<DailySaltState>,
}

impl EdgeRateLimiter {
    fn current_salt(&self, now_secs: u64) -> [u8; 32] {
        let day_epoch = now_secs / RATE_LIMIT_SALT_ROTATE_SECS;
        if let Ok(mut state) = self.daily_salt.lock() {
            if state.epoch != day_epoch {
                state.salt.zeroize();
                state.salt = fresh_rate_limit_salt();
                state.epoch = day_epoch;
                if let Ok(mut map) = self.buckets.lock() {
                    map.clear();
                }
            }
            state.salt
        } else {
            fresh_rate_limit_salt()
        }
    }

    pub fn salted_source_tag(&self, source_key: &str, now_secs: u64) -> [u8; 16] {
        let salt = self.current_salt(now_secs);
        let mut hasher = Sha256::new();
        hasher.update(b"elektrine-edge-rl-v1\0");
        hasher.update(salt);
        hasher.update(b"\0");
        hasher.update(source_key.as_bytes());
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

        let Ok(mut map) = self.buckets.lock() else {
            return true;
        };
        if map.len() > 8192 {
            map.retain(|k, _| k.3 + 2 >= bucket_idx);
        }
        let count = map.entry(key).or_insert(0);
        *count = count.saturating_add(1);
        *count <= limit
    }
}

pub fn evaluate_rules(
    rules: &[EdgeRuleEntry],
    rate_limiter: &EdgeRateLimiter,
    host: &str,
    method: &str,
    path_with_query: &str,
    source_key: &str,
    now_secs: u64,
) -> RuleOutcome {
    let bare_host = normalize_host(host);
    let is_platform_host = matches!(
        bare_host.as_str(),
        "elektrine.com" | "elektrine.net" | "elektrine.org"
    ) || bare_host.ends_with(".elektrine.com")
        || bare_host.ends_with(".elektrine.net")
        || bare_host.ends_with(".elektrine.org");
    let path_only = path_with_query.split('?').next().unwrap_or("/");
    let mut rewrites = HeaderRewrites::default();
    let mut cache_policy: Option<CacheRulePolicy> = None;
    let mut force_atomine_gate = false;
    let mut bypass_atomine_gate = false;
    let mut atomine_difficulty: Option<u8> = None;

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
            "waf_basic" => {
                let mut matched = has_suspicious_path_pattern(path_with_query);
                if !matched
                    && let Some(patterns) = rule
                        .action
                        .get("patterns")
                        .or_else(|| rule.action.get("block_patterns"))
                        .and_then(|v| v.as_array())
                {
                    let hay = path_with_query.to_ascii_lowercase();
                    matched = patterns.iter().any(|p| {
                        p.as_str()
                            .filter(|s| !s.is_empty())
                            .is_some_and(|pat| hay.contains(&pat.to_ascii_lowercase()))
                    });
                }
                if matched {
                    return RuleOutcome::Deny {
                        status: 403,
                        message: "Forbidden\n",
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
                force_atomine_gate = true;
                bypass_atomine_gate = false;
                if let Some(d) = rule
                    .action
                    .get("difficulty")
                    .and_then(|v| v.as_u64())
                    .and_then(|n| u8::try_from(n).ok())
                {
                    atomine_difficulty = Some(d.clamp(1, 26));
                }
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

fn has_suspicious_path_pattern(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains("..")
        || lower.contains("%2e%2e")
        || lower.contains("%00")
        || lower.contains('\0')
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

        // 2. WAF blocks pattern on apex/subdomains
        assert!(!matches!(
            evaluate_rules(&rules, &rl, "example.com", "GET", "/search?q=union%20select", "ua", 100),
            RuleOutcome::Deny { status: 403, .. }
        ));
        assert!(matches!(
            evaluate_rules(&rules, &rl, "example.com", "GET", "/search?q=union select", "ua", 100),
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
}
