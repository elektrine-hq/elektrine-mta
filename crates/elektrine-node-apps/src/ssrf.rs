//! Strict SSRF-guarded HTTPS outbound fetcher for `ap_relay` and `social_pds`.
//!
//! Resolves hostnames via Hickory DNS, validates every resolved IP against
//! loopback, RFC1918, CGNAT, link-local, metadata, multicast, ULA, and
//! IPv4-mapped ranges, then connects directly to the validated SocketAddr with
//! TLS SNI pinned to the original hostname (preventing DNS rebinding).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, lookup_host};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

pub const DEFAULT_FETCH_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_MAX_BYTES: usize = 512 * 1024;
pub const MAX_REDIRECTS: usize = 3;

#[derive(Debug, Clone)]
pub struct ParsedUrl {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

#[derive(Debug, Clone)]
pub struct FetchedResponse {
    pub status: u16,
    pub content_type: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
    pub final_url: String,
}

pub fn parse_https_url(raw: &str) -> Result<ParsedUrl, String> {
    let trimmed = raw.trim();
    if trimmed.len() > 2048 || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("invalid URL length, whitespace, or control characters".to_string());
    }
    let rest = trimmed
        .strip_prefix("https://")
        .ok_or_else(|| "only https:// URLs are permitted".to_string())?;
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("userinfo or empty authority not allowed".to_string());
    }

    let (raw_host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let end = bracketed
            .find(']')
            .ok_or_else(|| "unterminated IPv6 literal".to_string())?;
        let ip_str = &bracketed[..end];
        let after = &bracketed[end + 1..];
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>().map_err(|_| "invalid port".to_string())?
        } else if after.is_empty() {
            443
        } else {
            return Err("invalid IPv6 authority".to_string());
        };
        (ip_str.to_ascii_lowercase(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p.parse::<u16>().map_err(|_| "invalid port".to_string())?;
        (h.to_ascii_lowercase(), port)
    } else {
        (authority.to_ascii_lowercase(), 443)
    };

    let host = raw_host.trim_end_matches('.').to_string();
    if host.is_empty()
        || host == "localhost"
        || host == "internal"
        || host == "local"
        || host == "onion"
        || host.ends_with(".localhost")
        || host.ends_with(".internal")
        || host.ends_with(".local")
        || host.ends_with(".onion")
    {
        return Err("disallowed target host".to_string());
    }

    if port != 443 && port != 8443 {
        return Err("only ports 443 and 8443 are permitted".to_string());
    }

    Ok(ParsedUrl {
        scheme: "https".to_string(),
        host,
        port,
        path_and_query,
    })
}

pub fn is_public_unicast_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_unicast_v4(v4),
        IpAddr::V6(v6) => is_public_unicast_v6(v6),
    }
}

fn is_public_unicast_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    if v4.is_unspecified()
        || v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_documentation()
    {
        return false;
    }
    // 100.64.0.0/10 (CGNAT / WireGuard mesh)
    if o[0] == 100 && (o[1] & 0b1100_0000) == 64 {
        return false;
    }
    // 192.0.0.0/24 (IETF protocol assignments), 198.18.0.0/15 (benchmarking), 240.0.0.0/4 (reserved)
    if (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || o[0] >= 240
    {
        return false;
    }
    true
}

fn is_public_unicast_v6(v6: Ipv6Addr) -> bool {
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_public_unicast_v4(mapped);
    }
    if v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() {
        return false;
    }
    let seg0 = v6.segments()[0];
    // Unique local (fc00::/7), link-local (fe80::/10), documentation (2001:db8::/32)
    if (seg0 & 0xfe00) == 0xfc00
        || (seg0 & 0xffc0) == 0xfe80
        || (seg0 == 0x2001 && v6.segments()[1] == 0x0db8)
    {
        return false;
    }
    // Only allow global unicast (2000::/3)
    (seg0 & 0xe000) == 0x2000
}

pub async fn resolve_and_validate_host(host: &str) -> Result<Vec<IpAddr>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_public_unicast_ip(ip) {
            return Ok(vec![ip]);
        }
        return Err("target IP is in a blocked private/reserved range".to_string());
    }

    let addrs = timeout(Duration::from_secs(5), lookup_host((host, 443)))
        .await
        .map_err(|_| "DNS lookup timed out".to_string())?
        .map_err(|e| format!("DNS lookup failed: {e}"))?;

    let mut allowed = Vec::new();
    for addr in addrs {
        let ip = addr.ip();
        if !is_public_unicast_ip(ip) {
            return Err("hostname resolved to a blocked private/reserved IP".to_string());
        }
        allowed.push(ip);
    }
    if allowed.is_empty() {
        return Err("no public IP addresses resolved".to_string());
    }
    Ok(allowed)
}

pub async fn safe_https_get(
    url: &str,
    accept: &str,
    max_bytes: usize,
) -> Result<FetchedResponse, String> {
    safe_https_get_inner(url, accept, max_bytes, true).await
}

pub async fn safe_https_get_same_host(
    url: &str,
    accept: &str,
    max_bytes: usize,
) -> Result<FetchedResponse, String> {
    safe_https_get_inner(url, accept, max_bytes, false).await
}

async fn safe_https_get_inner(
    url: &str,
    accept: &str,
    max_bytes: usize,
    allow_cross_host_redirects: bool,
) -> Result<FetchedResponse, String> {
    let max_bytes = max_bytes.clamp(1024, 2 * 1024 * 1024);
    let initial_host = parse_https_url(url)?.host;
    let mut current_url = url.to_string();

    for _ in 0..=MAX_REDIRECTS {
        let parsed = parse_https_url(&current_url)?;
        if !allow_cross_host_redirects && parsed.host != initial_host {
            return Err("cross-host redirect disallowed".to_string());
        }
        let ips = resolve_and_validate_host(&parsed.host).await?;
        let sock = SocketAddr::new(ips[0], parsed.port);

        let tcp = timeout(DEFAULT_FETCH_TIMEOUT, TcpStream::connect(sock))
            .await
            .map_err(|_| "TCP connect timed out".to_string())?
            .map_err(|e| format!("TCP connect failed: {e}"))?;

        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let sni = ServerName::try_from(parsed.host.clone())
            .map_err(|_| "invalid TLS SNI hostname".to_string())?;

        let mut tls = timeout(DEFAULT_FETCH_TIMEOUT, connector.connect(sni, tcp))
            .await
            .map_err(|_| "TLS handshake timed out".to_string())?
            .map_err(|e| format!("TLS handshake failed: {e}"))?;

        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Elektrine-AP-Relay/1.0\r\nAccept: {}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
            parsed.path_and_query, parsed.host, accept
        );
        timeout(DEFAULT_FETCH_TIMEOUT, tls.write_all(req.as_bytes()))
            .await
            .map_err(|_| "write timed out".to_string())?
            .map_err(|e| format!("write failed: {e}"))?;

        let mut raw = Vec::new();
        let mut chunk = [0u8; 8192];
        let hard_cap = max_bytes + 32 * 1024;
        loop {
            let n = timeout(DEFAULT_FETCH_TIMEOUT, tls.read(&mut chunk))
                .await
                .map_err(|_| "read timed out".to_string())?
                .map_err(|e| format!("read failed: {e}"))?;
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&chunk[..n]);
            if raw.len() > hard_cap {
                return Err("upstream response exceeded maximum allowed bytes".to_string());
            }
        }

        let header_end = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| "malformed upstream HTTP response".to_string())?
            + 4;

        let mut resp_headers = [httparse::EMPTY_HEADER; 64];
        let mut resp = httparse::Response::new(&mut resp_headers);
        match resp.parse(&raw[..header_end]) {
            Ok(httparse::Status::Complete(_)) => {}
            _ => return Err("failed parsing upstream HTTP response".to_string()),
        }

        let status = resp.code.unwrap_or(502);
        let mut headers = HashMap::new();
        for h in resp.headers.iter() {
            headers.insert(
                h.name.to_ascii_lowercase(),
                String::from_utf8_lossy(h.value).trim().to_string(),
            );
        }

        if matches!(status, 301 | 302 | 303 | 307 | 308)
            && let Some(loc) = headers.get("location")
        {
            current_url = if loc.starts_with("https://") {
                loc.clone()
            } else if loc.starts_with('/') {
                format!("https://{}{}", parsed.host, loc)
            } else {
                return Err("disallowed redirect target".to_string());
            };
            continue;
        }

        let body = if headers
            .get("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
        {
            decode_chunked(&raw[header_end..], max_bytes)?
        } else {
            let slice = &raw[header_end..];
            if slice.len() > max_bytes {
                return Err("upstream response body exceeded maximum bytes".to_string());
            }
            slice.to_vec()
        };

        let content_type = headers
            .get("content-type")
            .cloned()
            .unwrap_or_else(|| "application/octet-stream".to_string());

        return Ok(FetchedResponse {
            status,
            content_type,
            headers,
            body,
            final_url: current_url,
        });
    }

    Err("too many redirects".to_string())
}

pub async fn safe_https_post(
    url: &str,
    content_type: &str,
    extra_headers: &[(String, String)],
    body: &[u8],
) -> Result<u16, String> {
    let parsed = parse_https_url(url)?;
    let ips = resolve_and_validate_host(&parsed.host).await?;
    let sock = SocketAddr::new(ips[0], parsed.port);

    let tcp = timeout(DEFAULT_FETCH_TIMEOUT, TcpStream::connect(sock))
        .await
        .map_err(|_| "TCP connect timed out".to_string())?
        .map_err(|e| format!("TCP connect failed: {e}"))?;

    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls_cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let sni = ServerName::try_from(parsed.host.clone())
        .map_err(|_| "invalid TLS SNI hostname".to_string())?;

    let mut tls = timeout(DEFAULT_FETCH_TIMEOUT, connector.connect(sni, tcp))
        .await
        .map_err(|_| "TLS handshake timed out".to_string())?
        .map_err(|e| format!("TLS handshake failed: {e}"))?;

    let mut req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Elektrine-Social-PDS/1.0\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        parsed.path_and_query,
        parsed.host,
        content_type,
        body.len()
    );
    for (k, v) in extra_headers {
        if !k.contains('\r') && !k.contains('\n') && !v.contains('\r') && !v.contains('\n') {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    req.push_str("\r\n");

    timeout(DEFAULT_FETCH_TIMEOUT, tls.write_all(req.as_bytes()))
        .await
        .map_err(|_| "write head timed out".to_string())?
        .map_err(|e| format!("write head failed: {e}"))?;
    timeout(DEFAULT_FETCH_TIMEOUT, tls.write_all(body))
        .await
        .map_err(|_| "write body timed out".to_string())?
        .map_err(|e| format!("write body failed: {e}"))?;

    let mut buf = [0u8; 4096];
    let n = timeout(DEFAULT_FETCH_TIMEOUT, tls.read(&mut buf))
        .await
        .map_err(|_| "read status timed out".to_string())?
        .map_err(|e| format!("read status failed: {e}"))?;
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut resp = httparse::Response::new(&mut headers);
    let _ = resp.parse(&buf[..n]);
    Ok(resp.code.unwrap_or(502))
}

fn decode_chunked(mut input: &[u8], max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let crlf = input
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| "malformed chunked stream".to_string())?;
        let line = std::str::from_utf8(&input[..crlf])
            .map_err(|_| "invalid chunk size".to_string())?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        if line.is_empty() || !line.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid hex chunk size".to_string());
        }
        let size = usize::from_str_radix(line, 16)
            .map_err(|_| "invalid hex chunk size".to_string())?;
        input = &input[crlf + 2..];
        if size == 0 {
            break;
        }
        let needed = size
            .checked_add(2)
            .ok_or_else(|| "chunk size overflow".to_string())?;
        if size > max_bytes
            || out.len().saturating_add(size) > max_bytes
            || input.len() < needed
            || &input[size..needed] != b"\r\n"
        {
            return Err("chunked body exceeds limit or truncated".to_string());
        }
        out.extend_from_slice(&input[..size]);
        input = &input[needed..];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_private_and_loopback_ips() {
        assert!(!is_public_unicast_ip("127.0.0.1".parse().unwrap()));
        assert!(!is_public_unicast_ip("10.0.0.1".parse().unwrap()));
        assert!(!is_public_unicast_ip("172.16.5.1".parse().unwrap()));
        assert!(!is_public_unicast_ip("192.168.1.1".parse().unwrap()));
        assert!(!is_public_unicast_ip("100.64.0.1".parse().unwrap()));
        assert!(!is_public_unicast_ip("169.254.169.254".parse().unwrap()));
        assert!(!is_public_unicast_ip("::1".parse().unwrap()));
        assert!(!is_public_unicast_ip("fc00::1".parse().unwrap()));
        assert!(!is_public_unicast_ip("fe80::1".parse().unwrap()));
        assert!(!is_public_unicast_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(is_public_unicast_ip("1.1.1.1".parse().unwrap()));
        assert!(is_public_unicast_ip("2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn url_parser_enforces_https_and_host_policy() {
        assert!(parse_https_url("http://example.com").is_err());
        assert!(parse_https_url("https://localhost/foo").is_err());
        assert!(parse_https_url("https://user:pass@example.com/").is_err());
        assert!(parse_https_url("https://example.com:22/").is_err());
        let ok = parse_https_url("https://mastodon.social/.well-known/webfinger?resource=a").unwrap();
        assert_eq!(ok.host, "mastodon.social");
        assert_eq!(ok.port, 443);
        assert_eq!(ok.path_and_query, "/.well-known/webfinger?resource=a");

        // M16: trailing dots on blocked TLDs and ASCII spaces (0x20) in URLs must be rejected.
        assert!(parse_https_url("https://evil.onion./actor").is_err());
        assert!(parse_https_url("https://host.local./actor").is_err());
        assert!(parse_https_url("https://svc.internal./actor").is_err());
        assert!(parse_https_url("https://localhost./actor").is_err());
        assert!(parse_https_url("https://example.com/path with space").is_err());
        assert!(decode_chunked(b"ffffffffffffffff\r\nabc\r\n0\r\n\r\n", 1024).is_err());
    }
}
