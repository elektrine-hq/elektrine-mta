use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_CACHE_MAX_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_CACHE_ENTRY_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_CACHE_KEY_BYTES: usize = 4 * 1024;

#[derive(Debug, Clone)]
pub struct CachedResponse {
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub expires_at_secs: u64,
    pub stale_until_secs: u64,
    pub inserted_seq: u64,
    pub mem_bytes: usize,
}

fn entry_mem_bytes(key: &str, headers: &[(String, String)], body: &[u8]) -> usize {
    let headers_bytes: usize = headers
        .iter()
        .fold(0usize, |acc, (k, v)| acc.saturating_add(k.len()).saturating_add(v.len()));
    key.len()
        .saturating_add(headers_bytes)
        .saturating_add(body.len())
}

fn accept_encoding_allows(ae_lower: &str, coding: &str) -> bool {
    for raw_item in ae_lower.split(',') {
        let mut parts = raw_item.split(';');
        let Some(name) = parts.next().map(str::trim) else {
            continue;
        };
        if name != coding {
            continue;
        }
        let mut q_val = 1.0f32;
        for param in parts {
            let p = param.trim();
            if let Some(raw_q) = p.strip_prefix("q=") {
                q_val = raw_q.trim().parse::<f32>().unwrap_or(0.0);
            }
        }
        return q_val > 0.0;
    }
    false
}

#[derive(Debug)]
struct CacheInner {
    entries: HashMap<String, CachedResponse>,
    total_bytes: usize,
    seq: u64,
}

#[derive(Debug)]
pub struct EdgeResponseCache {
    max_total_bytes: usize,
    inner: Mutex<CacheInner>,
}

impl EdgeResponseCache {
    pub fn new(max_total_bytes: usize) -> Self {
        Self {
            max_total_bytes: max_total_bytes.max(MAX_CACHE_ENTRY_BYTES),
            inner: Mutex::new(CacheInner {
                entries: HashMap::new(),
                total_bytes: 0,
                seq: 0,
            }),
        }
    }

    pub fn build_key(host: &str, path_with_query: &str, headers: &[(String, String)]) -> String {
        Self::build_key_with_epoch(host, path_with_query, headers, 0)
    }

    pub fn build_key_with_epoch(
        host: &str,
        path_with_query: &str,
        headers: &[(String, String)],
        cache_epoch: u64,
    ) -> String {
        let bare_host = host
            .split(':')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let ae = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("accept-encoding"))
            .map(|(_, v)| v.to_ascii_lowercase())
            .unwrap_or_default();
        let enc_tag = if accept_encoding_allows(&ae, "zstd") {
            "zstd"
        } else if accept_encoding_allows(&ae, "br") {
            "br"
        } else if accept_encoding_allows(&ae, "gzip") {
            "gzip"
        } else {
            ""
        };
        format!("{bare_host}|e{cache_epoch}|{path_with_query}|{enc_tag}")
    }

    pub fn is_cacheable_request(method: &str, headers: &[(String, String)]) -> bool {
        if !(method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD")) {
            return false;
        }
        !headers.iter().any(|(k, _)| {
            k.eq_ignore_ascii_case("authorization") || k.eq_ignore_ascii_case("cookie")
        })
    }

    pub fn is_cacheable_response(status: u16, headers: &[(String, String)]) -> bool {
        if status != 200 {
            return false;
        }
        for (k, v) in headers {
            let lower = k.to_ascii_lowercase();
            let val_lower = v.to_ascii_lowercase();
            if lower == "set-cookie" {
                return false;
            }
            if lower == "cache-control" {
                for directive in val_lower.split(',') {
                    let d = directive.trim();
                    if d == "no-store"
                        || d == "private"
                        || d.starts_with("private=")
                        || d == "no-cache"
                        || d.starts_with("no-cache=")
                    {
                        return false;
                    }
                    if let Some(rest) = d
                        .strip_prefix("max-age=")
                        .or_else(|| d.strip_prefix("s-maxage="))
                    {
                        let secs = rest.trim().trim_matches('"').parse::<u64>().ok();
                        if secs == Some(0) {
                            return false;
                        }
                    }
                }
            }
            if lower == "vary" {
                for part in val_lower.split(',') {
                    let token = part.trim();
                    if !token.is_empty() && token != "accept-encoding" {
                        return false;
                    }
                }
            }
        }
        true
    }

    pub fn get(&self, key: &str) -> Option<CachedResponse> {
        if key.len() > MAX_CACHE_KEY_BYTES {
            return None;
        }
        let now = unix_now();
        let mut inner = self.inner.lock().ok()?;
        let entry = inner.entries.get(key)?.clone();
        if entry.expires_at_secs <= now {
            if entry.stale_until_secs <= now
                && let Some(removed) = inner.entries.remove(key)
            {
                inner.total_bytes = inner.total_bytes.saturating_sub(removed.mem_bytes);
            }
            return None;
        }
        Some(entry)
    }

    /// Returns a cached response (fresh or stale) when the origin is unreachable or
    /// returns 5xx (`stale-if-error` / Always Online), bounded by `stale_until_secs`.
    pub fn get_stale(&self, key: &str) -> Option<CachedResponse> {
        if key.len() > MAX_CACHE_KEY_BYTES {
            return None;
        }
        let now = unix_now();
        let mut inner = self.inner.lock().ok()?;
        let entry = inner.entries.get(key)?.clone();
        if entry.stale_until_secs <= now {
            if let Some(removed) = inner.entries.remove(key) {
                inner.total_bytes = inner.total_bytes.saturating_sub(removed.mem_bytes);
            }
            return None;
        }
        Some(entry)
    }

    pub fn put(
        &self,
        key: String,
        status: u16,
        reason: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        ttl_seconds: u64,
    ) {
        self.put_with_stale(key, status, reason, headers, body, ttl_seconds, 0);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn put_with_stale(
        &self,
        key: String,
        status: u16,
        reason: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        ttl_seconds: u64,
        stale_if_error_seconds: u64,
    ) {
        if key.len() > MAX_CACHE_KEY_BYTES
            || body.len() > MAX_CACHE_ENTRY_BYTES
            || (ttl_seconds == 0 && stale_if_error_seconds == 0)
        {
            return;
        }
        let entry_bytes = entry_mem_bytes(&key, &headers, &body);
        if entry_bytes > MAX_CACHE_ENTRY_BYTES || entry_bytes > self.max_total_bytes {
            return;
        }
        let now = unix_now();
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };

        // Drop entries whose stale window has also expired first.
        let expired_keys: Vec<String> = inner
            .entries
            .iter()
            .filter_map(|(k, v)| (v.stale_until_secs <= now).then_some(k.clone()))
            .collect();
        for ek in expired_keys {
            if let Some(removed) = inner.entries.remove(&ek) {
                inner.total_bytes = inner.total_bytes.saturating_sub(removed.mem_bytes);
            }
        }

        if let Some(prev) = inner.entries.remove(&key) {
            inner.total_bytes = inner.total_bytes.saturating_sub(prev.mem_bytes);
        }

        // Evict oldest while over cap.
        while inner.total_bytes.saturating_add(entry_bytes) > self.max_total_bytes {
            let Some(oldest_key) = inner
                .entries
                .iter()
                .min_by_key(|(_, v)| v.inserted_seq)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            if let Some(removed) = inner.entries.remove(&oldest_key) {
                inner.total_bytes = inner.total_bytes.saturating_sub(removed.mem_bytes);
            }
        }

        let expires_at = now.saturating_add(ttl_seconds);
        let stale_until = expires_at.saturating_add(stale_if_error_seconds);

        inner.seq = inner.seq.saturating_add(1);
        let seq = inner.seq;
        inner.total_bytes = inner.total_bytes.saturating_add(entry_bytes);
        inner.entries.insert(
            key,
            CachedResponse {
                status,
                reason,
                headers,
                body,
                expires_at_secs: expires_at,
                stale_until_secs: stale_until,
                inserted_seq: seq,
                mem_bytes: entry_bytes,
            },
        );
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_auth_and_set_cookie_bypass_and_stores_within_cap() {
        assert!(!EdgeResponseCache::is_cacheable_request(
            "GET",
            &[("Cookie".to_string(), "a=b".to_string())]
        ));
        assert!(!EdgeResponseCache::is_cacheable_request(
            "POST",
            &[]
        ));
        assert!(EdgeResponseCache::is_cacheable_request("HEAD", &[]));

        assert!(!EdgeResponseCache::is_cacheable_response(
            200,
            &[("Set-Cookie".to_string(), "sid=1".to_string())]
        ));
        assert!(!EdgeResponseCache::is_cacheable_response(
            200,
            &[("Cache-Control".to_string(), "private, max-age=60".to_string())]
        ));
        assert!(EdgeResponseCache::is_cacheable_response(
            200,
            &[("Content-Type".to_string(), "text/html".to_string())]
        ));

        let cache = EdgeResponseCache::new(4 * 1024 * 1024);
        let key = EdgeResponseCache::build_key("Example.COM:443", "/page?x=1", &[]);
        cache.put(
            key.clone(),
            200,
            "OK".to_string(),
            vec![("Content-Type".to_string(), "text/plain".to_string())],
            b"cached-body".to_vec(),
            60,
        );
        let hit = cache.get(&key).expect("cache hit");
        assert_eq!(hit.body, b"cached-body");

        // Vary rules: Accept-Encoding is keyed, any other Vary header disables caching.
        assert!(EdgeResponseCache::is_cacheable_response(
            200,
            &[("Vary".to_string(), "Accept-Encoding".to_string())]
        ));
        assert!(!EdgeResponseCache::is_cacheable_response(
            200,
            &[("Vary".to_string(), "Accept-Encoding, Origin".to_string())]
        ));
        assert!(!EdgeResponseCache::is_cacheable_response(
            200,
            &[("Vary".to_string(), "Cookie".to_string())]
        ));
        assert!(!EdgeResponseCache::is_cacheable_response(
            200,
            &[("Vary".to_string(), "*".to_string())]
        ));
    }

    #[test]
    fn keys_cache_epoch_and_zstd_encoding_and_serves_stale_after_ttl() {
        let cache = EdgeResponseCache::new(4 * 1024 * 1024);
        let k_e0 = EdgeResponseCache::build_key_with_epoch(
            "site.example",
            "/index.html",
            &[("Accept-Encoding".to_string(), "zstd, br, gzip".to_string())],
            0,
        );
        let k_e1 = EdgeResponseCache::build_key_with_epoch(
            "site.example",
            "/index.html",
            &[("Accept-Encoding".to_string(), "zstd, br, gzip".to_string())],
            1,
        );
        assert!(k_e0.ends_with("|zstd"));
        assert_ne!(k_e0, k_e1);

        // Insert with ttl=0 (immediately expired for fresh lookup) and stale_if_error=60.
        cache.put_with_stale(
            k_e0.clone(),
            200,
            "OK".to_string(),
            vec![("Content-Type".to_string(), "text/html".to_string())],
            b"stale-ok".to_vec(),
            0,
            60,
        );
        assert!(cache.get(&k_e0).is_none());
        let stale = cache.get_stale(&k_e0).expect("stale cache hit");
        assert_eq!(stale.body, b"stale-ok");
        // Cache epoch bump invalidates both fresh and stale lookups immediately.
        assert!(cache.get_stale(&k_e1).is_none());
    }

    #[test]
    fn m24_cache_key_cap_header_accounting_q0_and_zero_max_age() {
        // q=0 exclusions must not select a rejected encoding
        let k_q0 = EdgeResponseCache::build_key(
            "site.example",
            "/p",
            &[("Accept-Encoding".to_string(), "zstd;q=0, br; q=0.0, gzip;q=1".to_string())],
        );
        assert!(k_q0.ends_with("|gzip"), "key={k_q0}");
        let k_all_zero = EdgeResponseCache::build_key(
            "site.example",
            "/p",
            &[("Accept-Encoding".to_string(), "zstd;q=0, br;q=0, gzip;q=0".to_string())],
        );
        assert!(k_all_zero.ends_with("|"), "key={k_all_zero}");

        // max-age=0 and s-maxage=0 must be treated as non-cacheable
        assert!(!EdgeResponseCache::is_cacheable_response(
            200,
            &[("Cache-Control".to_string(), "public, max-age=0".to_string())]
        ));
        assert!(!EdgeResponseCache::is_cacheable_response(
            200,
            &[("Cache-Control".to_string(), "s-maxage=0, public".to_string())]
        ));
        assert!(EdgeResponseCache::is_cacheable_response(
            200,
            &[("Cache-Control".to_string(), "public, max-age=60".to_string())]
        ));

        // Oversized cache keys (> 4 KiB) are not stored
        let cache = EdgeResponseCache::new(MAX_CACHE_ENTRY_BYTES);
        let huge_key = format!("site.example|e0|/{}|", "a".repeat(MAX_CACHE_KEY_BYTES + 1));
        cache.put(huge_key.clone(), 200, "OK".into(), vec![], b"ok".to_vec(), 60);
        assert!(cache.get(&huge_key).is_none());

        // Memory accounting includes key + headers + body
        let k1 = "site.example|e0|/1|".to_string();
        let big_hdr = vec![("x-pad".to_string(), "z".repeat(4096))];
        cache.put(k1.clone(), 200, "OK".into(), big_hdr, vec![], 60);
        let hit = cache.get(&k1).expect("stored");
        assert!(hit.mem_bytes >= k1.len() + 5 + 4096);
    }
}
