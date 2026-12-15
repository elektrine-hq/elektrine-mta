//! Parallel async IP DNSBL and URI/Domain DBL lookups backed by `hickory-resolver`.
//!
//! Strictly inbound-only: never invoked for outbound scanning (`OutboundLocal`) or
//! `AuthOnly` mode, preserving MED-12 outbound metadata isolation.

use hickory_resolver::TokioResolver;
use hickory_resolver::proto::rr::RData;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

const DNSBL_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_URIBL_DOMAINS: usize = 8;

/// Default inbound IP DNSBL zones (can be overridden via `ELEKTRINE_DNSBL_ZONES`).
pub const DEFAULT_IP_DNSBLS: &[(&str, f64)] = &[
    ("zen.spamhaus.org", 6.5),
    ("bl.spamcop.net", 3.5),
    ("b.barracudacentral.org", 3.5),
];

/// Default inbound URI/Domain DBL zones (can be overridden via `ELEKTRINE_URIBL_ZONES`).
pub const DEFAULT_URI_DBLS: &[(&str, f64)] = &[("dbl.spamhaus.org", 6.0)];

#[derive(Debug, Clone, PartialEq)]
pub struct DnsblHit {
    pub symbol: String,
    pub score: f64,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct DnsblZone {
    pub zone: String,
    pub score: f64,
}

pub fn default_ip_zones() -> Vec<DnsblZone> {
    DEFAULT_IP_DNSBLS
        .iter()
        .map(|(z, s)| DnsblZone {
            zone: (*z).to_string(),
            score: *s,
        })
        .collect()
}

pub fn default_uri_zones() -> Vec<DnsblZone> {
    DEFAULT_URI_DBLS
        .iter()
        .map(|(z, s)| DnsblZone {
            zone: (*z).to_string(),
            score: *s,
        })
        .collect()
}

/// Parses `zone[:score],zone2[:score]` env var; empty string disables DNSBLs.
pub fn parse_zones_env(raw: &str, default_score: f64) -> Vec<DnsblZone> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") || trimmed == "off" {
        return Vec::new();
    }
    trimmed
        .split(',')
        .filter_map(|item| {
            let item = item.trim();
            if item.is_empty() {
                return None;
            }
            if let Some((z, s)) = item.split_once(':') {
                let z = z.trim().trim_end_matches('.').to_ascii_lowercase();
                let score = s.trim().parse::<f64>().unwrap_or(default_score);
                if z.is_empty() {
                    None
                } else {
                    Some(DnsblZone { zone: z, score })
                }
            } else {
                Some(DnsblZone {
                    zone: item.trim_end_matches('.').to_ascii_lowercase(),
                    score: default_score,
                })
            }
        })
        .collect()
}

/// Formats an IPv4 or IPv6 address into its DNSBL reverse query name (`<rev>.<zone>.`).
pub fn format_ip_dnsbl_query(ip: IpAddr, zone: &str) -> String {
    let zone = zone.trim().trim_end_matches('.');
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            format!("{d}.{c}.{b}.{a}.{zone}.")
        }
        IpAddr::V6(v6) => {
            let mut rev = String::with_capacity(64 + zone.len() + 2);
            for byte in v6.octets().iter().rev() {
                let lo = byte & 0x0f;
                let hi = (byte >> 4) & 0x0f;
                rev.push(nibble_hex(lo));
                rev.push('.');
                rev.push(nibble_hex(hi));
                rev.push('.');
            }
            rev.push_str(zone);
            rev.push('.');
            rev
        }
    }
}

fn nibble_hex(n: u8) -> char {
    match n {
        0..=9 => (b'0' + n) as char,
        10..=15 => (b'a' + (n - 10)) as char,
        _ => '0',
    }
}

/// Returns `true` if a DNSBL A-record response represents a genuine listing
/// rather than a public-resolver rate-limit/error code (e.g. Spamhaus
/// `127.255.255.252` / `127.255.255.254` / `127.255.255.255`).
pub fn is_valid_dnsbl_listing_ip(ip: Ipv4Addr) -> bool {
    let [a, b, c, d] = ip.octets();
    if a != 127 {
        return false;
    }
    // RFC 5782 / Spamhaus error codes live in 127.255.255.0/24 and 127.0.0.1
    if b == 255 && c == 255 {
        return false;
    }
    if b == 0 && c == 0 && d <= 1 {
        return false;
    }
    true
}

/// Extracts up to `MAX_URIBL_DOMAINS` unique public hostnames from `http(s)://` URLs
/// in message text/HTML for inbound URI DBL checks.
pub fn extract_uri_domains(body_text: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let lower = body_text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut i = 0usize;

    while i + 8 < bytes.len() && out.len() < MAX_URIBL_DOMAINS {
        let rest = &lower[i..];
        let scheme_len = if rest.starts_with("https://") {
            8
        } else if rest.starts_with("http://") {
            7
        } else {
            i += rest.chars().next().map_or(1, char::len_utf8);
            continue;
        };

        let after = &lower[i + scheme_len..];
        let host_end = after
            .find(['/', '?', '#', ':', ' ', '\t', '\r', '\n', '"', '\'', '<', '>', ')', ']'])
            .unwrap_or(after.len());
        let raw_host = after[..host_end].trim_end_matches('.');
        // Strip optional userinfo (`user@host`)
        let host = raw_host.rsplit('@').next().unwrap_or(raw_host);

        if is_queryable_public_domain(host) && seen.insert(host.to_string()) {
            out.push(host.to_string());
        }
        let advance = if host_end > 0 {
            host_end
        } else {
            after.chars().next().map_or(1, char::len_utf8)
        };
        i += scheme_len + advance;
    }

    out
}

fn is_queryable_public_domain(host: &str) -> bool {
    if host.len() < 4 || host.len() > 253 || !host.contains('.') {
        return false;
    }
    if host.parse::<IpAddr>().is_ok() {
        return false;
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return false;
    }
    // Skip RFC 2606 / internal TLDs
    let tld = host.rsplit('.').next().unwrap_or("");
    !matches!(
        tld,
        "local" | "localhost" | "internal" | "invalid" | "test" | "example" | "onion" | "arpa"
    )
}

/// Runs bounded parallel IP DNSBL and URI DBL lookups. Never fails closed on
/// timeout or NXDOMAIN.
pub async fn check_dnsbls(
    resolver: &TokioResolver,
    remote_ip: IpAddr,
    ip_zones: &[DnsblZone],
    uri_zones: &[DnsblZone],
    uri_domains: &[String],
) -> Vec<DnsblHit> {
    if is_non_routable_ip(remote_ip) && uri_domains.is_empty() {
        return Vec::new();
    }

    let mut handles = Vec::new();

    if !is_non_routable_ip(remote_ip) {
        for z in ip_zones {
            let res = resolver.clone();
            let qname = format_ip_dnsbl_query(remote_ip, &z.zone);
            let zone_name = z.zone.clone();
            let score = z.score;
            handles.push(tokio::spawn(async move {
                let lookup = tokio::time::timeout(DNSBL_TIMEOUT, res.ipv4_lookup(qname)).await;
                if let Ok(Ok(ips)) = lookup {
                    for rec in ips.answers() {
                        if let RData::A(a) = rec.data
                            && is_valid_dnsbl_listing_ip(a.0)
                        {
                            return Some(DnsblHit {
                                symbol: format!(
                                    "RBL_{}",
                                    zone_name
                                        .split('.')
                                        .next()
                                        .unwrap_or("IP")
                                        .to_ascii_uppercase()
                                ),
                                score,
                                detail: format!("IP listed in {zone_name} ({})", a.0),
                            });
                        }
                    }
                }
                None
            }));
        }
    }

    for dom in uri_domains.iter().take(MAX_URIBL_DOMAINS) {
        for z in uri_zones {
            let res = resolver.clone();
            let qname = format!("{dom}.{}.", z.zone.trim_end_matches('.'));
            let zone_name = z.zone.clone();
            let domain_copy = dom.clone();
            let score = z.score;
            handles.push(tokio::spawn(async move {
                let lookup = tokio::time::timeout(DNSBL_TIMEOUT, res.ipv4_lookup(qname)).await;
                if let Ok(Ok(ips)) = lookup {
                    for rec in ips.answers() {
                        if let RData::A(a) = rec.data
                            && is_valid_dnsbl_listing_ip(a.0)
                        {
                            return Some(DnsblHit {
                                symbol: "URIBL_BLACK".to_string(),
                                score,
                                detail: format!(
                                    "URI domain {domain_copy} listed in {zone_name} ({})",
                                    a.0
                                ),
                            });
                        }
                    }
                }
                None
            }));
        }
    }

    let mut hits = Vec::new();
    let mut uri_hit_seen = false;
    for handle in handles {
        if let Ok(Some(hit)) = handle.await {
            // Cap URI DBL hits to once per message so repeated links don't double-score
            if hit.symbol == "URIBL_BLACK" {
                if uri_hit_seen {
                    continue;
                }
                uri_hit_seen = true;
            }
            hits.push(hit);
        }
    }
    hits
}

fn is_non_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn formats_ipv4_and_ipv6_dnsbl_queries_and_filters_spamhaus_error_codes() {
        assert_eq!(
            format_ip_dnsbl_query(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42)), "zen.spamhaus.org"),
            "42.2.0.192.zen.spamhaus.org."
        );
        let v6 = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x0001);
        let q6 = format_ip_dnsbl_query(IpAddr::V6(v6), "zen.spamhaus.org");
        assert!(q6.starts_with("1.0.0.0.0.0.0.0."));
        assert!(q6.ends_with(".8.b.d.0.1.0.0.2.zen.spamhaus.org."));

        // Genuine Spamhaus ZEN hits: 127.0.0.2..11
        assert!(is_valid_dnsbl_listing_ip(Ipv4Addr::new(127, 0, 0, 2)));
        assert!(is_valid_dnsbl_listing_ip(Ipv4Addr::new(127, 0, 0, 11)));
        // Public resolver rate-limit / error responses MUST be ignored
        assert!(!is_valid_dnsbl_listing_ip(Ipv4Addr::new(127, 255, 255, 252)));
        assert!(!is_valid_dnsbl_listing_ip(Ipv4Addr::new(127, 255, 255, 254)));
        assert!(!is_valid_dnsbl_listing_ip(Ipv4Addr::new(127, 255, 255, 255)));
        assert!(!is_valid_dnsbl_listing_ip(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(!is_valid_dnsbl_listing_ip(Ipv4Addr::new(198, 51, 100, 1)));
    }

    #[test]
    fn extracts_public_uri_domains_and_skips_private_or_example() {
        let body = "Click https://phish.evil-domain.net/login?x=1 and http://127.0.0.1/bad \
                    and https://example.test/ok and https://PHISH.EVIL-DOMAIN.NET/dup";
        let doms = extract_uri_domains(body);
        assert_eq!(doms, vec!["phish.evil-domain.net".to_string()]);
    }

    #[test]
    fn extracts_uri_domains_safely_around_multibyte_utf8() {
        let body = "🚀 café 日本語 https://phish.evil-domain.net/login 日本語 http://🚨/x \
                    €€€ https://second.example-site.org/path";
        let doms = extract_uri_domains(body);
        assert_eq!(
            doms,
            vec![
                "phish.evil-domain.net".to_string(),
                "second.example-site.org".to_string(),
            ]
        );
    }
}
