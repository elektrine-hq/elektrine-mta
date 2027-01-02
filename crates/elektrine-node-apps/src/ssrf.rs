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

impl ParsedUrl {
    pub fn host_header(&self) -> String {
        let host_part = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == 443 {
            host_part
        } else {
            format!("{host_part}:{}", self.port)
        }
    }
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
    // Strip any #fragment before splitting authority from path/query.
    let without_frag = rest.split('#').next().unwrap_or(rest);
    let (authority, path_and_query) = match without_frag.find(['/', '?']) {
        Some(idx) if without_frag.as_bytes()[idx] == b'?' => {
            (&without_frag[..idx], format!("/{}", &without_frag[idx..]))
        }
        Some(idx) => (&without_frag[..idx], without_frag[idx..].to_string()),
        None => (without_frag, "/".to_string()),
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

    if let Ok(ip) = host.parse::<IpAddr>()
        && !is_public_unicast_ip(ip)
    {
        return Err("disallowed private or reserved IP address".to_string());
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
    if o[0] == 0
        || v4.is_unspecified()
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
    let [a, b, c, d, e, f, _g, _h] = v6.segments();
    // ::ffff:0:0:0/96 (RFC 2765 SIIT IPv4-translated)
    if a == 0 && b == 0 && c == 0 && d == 0 && e == 0xffff && f == 0 {
        return false;
    }
    // Unique local (fc00::/7), link-local (fe80::/10), deprecated site-local (fec0::/10)
    if (a & 0xfe00) == 0xfc00 || (a & 0xffc0) == 0xfe80 || (a & 0xffc0) == 0xfec0 {
        return false;
    }
    // 6to4 (2002::/16), Teredo (2001::/32), documentation (2001:db8::/32)
    if a == 0x2002 || (a == 0x2001 && (b == 0x0000 || b == 0x0db8)) {
        return false;
    }
    // Discard-only (100::/64) and NAT64 (64:ff9b::/96, 64:ff9b:1::/48)
    if (a == 0x0100 && b == 0 && c == 0 && d == 0)
        || (a == 0x0064 && b == 0xff9b && (c == 0 || c == 1))
    {
        return false;
    }
    // Only allow global unicast (2000::/3)
    (a & 0xe000) == 0x2000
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
    // Prefer IPv4 before IPv6 while retaining every validated address for fallback,
    // deduplicating repeated addresses returned by lookup_host.
    let mut ordered = Vec::with_capacity(allowed.len());
    for ip in allowed.iter().copied().filter(|ip| ip.is_ipv4()) {
        if !ordered.contains(&ip) {
            ordered.push(ip);
        }
    }
    for ip in allowed.iter().copied().filter(|ip| ip.is_ipv6()) {
        if !ordered.contains(&ip) {
            ordered.push(ip);
        }
    }
    Ok(ordered)
}

async fn connect_any_public(ips: &[IpAddr], port: u16) -> Result<TcpStream, String> {
    let per_attempt = if ips.len() > 1 {
        Duration::from_secs(5)
    } else {
        DEFAULT_FETCH_TIMEOUT
    };
    let mut last_err = "no public IP addresses resolved".to_string();
    for &ip in ips {
        let sock = SocketAddr::new(ip, port);
        match timeout(per_attempt, TcpStream::connect(sock)).await {
            Ok(Ok(tcp)) => {
                let _ = tcp.set_nodelay(true);
                return Ok(tcp);
            }
            Ok(Err(e)) => last_err = format!("TCP connect to {sock} failed: {e}"),
            Err(_) => last_err = format!("TCP connect to {sock} timed out"),
        }
    }
    Err(last_err)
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
        let tcp = connect_any_public(&ips, parsed.port).await?;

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

        let host_hdr = parsed.host_header();
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Elektrine-AP-Relay/1.0\r\nAccept: {}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
            parsed.path_and_query, host_hdr, accept
        );
        timeout(DEFAULT_FETCH_TIMEOUT, tls.write_all(req.as_bytes()))
            .await
            .map_err(|_| "write timed out".to_string())?
            .map_err(|e| format!("write failed: {e}"))?;

        let (status, headers, raw_body, saw_unexpected_eof) =
            read_http1_response(&mut tls, max_bytes).await?;

        if matches!(status, 301 | 302 | 303 | 307 | 308)
            && let Some(loc) = headers.get("location")
        {
            current_url = if loc.starts_with("https://") {
                loc.clone()
            } else if loc.starts_with("//") {
                format!("https:{loc}")
            } else if loc.starts_with('/') {
                format!("https://{}{}", parsed.host_header(), loc)
            } else {
                return Err("disallowed redirect target".to_string());
            };
            continue;
        }

        let is_chunked = headers
            .get("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
        let expected_len = parse_content_length(&headers)?;
        let body = if is_chunked {
            decode_chunked(&raw_body, max_bytes)?
        } else if let Some(cl) = expected_len {
            if raw_body.len() < cl {
                return Err(format!(
                    "truncated upstream response body (expected {cl} bytes, got {})",
                    raw_body.len()
                ));
            }
            if cl > max_bytes {
                return Err("upstream response body exceeded maximum bytes".to_string());
            }
            raw_body[..cl].to_vec()
        } else if saw_unexpected_eof && !matches!(status, 204 | 304) && raw_body.is_empty() {
            return Err("truncated TLS response without Content-Length".to_string());
        } else {
            if raw_body.len() > max_bytes {
                return Err("upstream response body exceeded maximum bytes".to_string());
            }
            raw_body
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
    let tcp = connect_any_public(&ips, parsed.port).await?;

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

    let host_hdr = parsed.host_header();
    let mut req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Elektrine-Social-PDS/1.0\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        parsed.path_and_query,
        host_hdr,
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

    let mut raw = Vec::with_capacity(1024);
    let mut buf = [0u8; 4096];
    let header_end = loop {
        match timeout(DEFAULT_FETCH_TIMEOUT, tls.read(&mut buf)).await {
            Ok(Ok(0)) => break raw.len(),
            Ok(Ok(n)) => {
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if raw.len() > 32 * 1024 {
                    return Err("upstream response headers exceeded 32 KiB".to_string());
                }
            }
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof && !raw.is_empty() => {
                break raw.len();
            }
            Ok(Err(e)) => return Err(format!("read status failed: {e}")),
            Err(_) => return Err("read status timed out".to_string()),
        }
    };
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut headers);
    let _ = resp.parse(&raw[..header_end]);
    resp.code
        .ok_or_else(|| "malformed upstream HTTP response".to_string())
}

fn parse_content_length(headers: &HashMap<String, String>) -> Result<Option<usize>, String> {
    let Some(raw) = headers.get("content-length") else {
        return Ok(None);
    };
    let mut parsed_val = None;
    for part in raw.split(',') {
        let n = part
            .trim()
            .parse::<usize>()
            .map_err(|_| "invalid upstream Content-Length".to_string())?;
        if let Some(prev) = parsed_val
            && prev != n
        {
            return Err("conflicting upstream Content-Length headers".to_string());
        }
        parsed_val = Some(n);
    }
    Ok(parsed_val)
}

async fn read_http1_response<R: tokio::io::AsyncRead + Unpin>(
    stream: &mut R,
    max_bytes: usize,
) -> Result<(u16, HashMap<String, String>, Vec<u8>, bool), String> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    let hard_cap = max_bytes + 32 * 1024;
    let mut saw_unexpected_eof = false;

    let header_end = loop {
        match timeout(DEFAULT_FETCH_TIMEOUT, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => return Err("malformed upstream HTTP response (EOF in headers)".to_string()),
            Ok(Ok(n)) => {
                raw.extend_from_slice(&chunk[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if raw.len() > 32 * 1024 {
                    return Err("upstream response headers exceeded 32 KiB".to_string());
                }
            }
            Ok(Err(e)) => return Err(format!("read headers failed: {e}")),
            Err(_) => return Err("read headers timed out".to_string()),
        }
    };

    let head_slice = &raw[..header_end];
    for (i, &b) in head_slice.iter().enumerate() {
        if (b == b'\r' && head_slice.get(i + 1) != Some(&b'\n'))
            || (b == b'\n' && (i == 0 || head_slice[i - 1] != b'\r'))
        {
            return Err("bare CR/LF in upstream HTTP response head".to_string());
        }
    }
    let mut resp_headers = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut resp_headers);
    match resp.parse(head_slice) {
        Ok(httparse::Status::Complete(parsed_len)) if parsed_len == header_end => {}
        _ => return Err("failed parsing upstream HTTP response".to_string()),
    }
    let status = resp.code.unwrap_or(502);
    let mut headers: HashMap<String, String> = HashMap::new();
    for h in resp.headers.iter() {
        let key = h.name.to_ascii_lowercase();
        let val = String::from_utf8_lossy(h.value).trim().to_string();
        headers
            .entry(key)
            .and_modify(|existing| {
                existing.push_str(", ");
                existing.push_str(&val);
            })
            .or_insert(val);
    }

    let is_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let expected_len = parse_content_length(&headers)?;
    if let Some(cl) = expected_len
        && cl > max_bytes
    {
        return Err("upstream response body exceeded maximum bytes".to_string());
    }

    let mut body = raw.split_off(header_end);
    if matches!(status, 204 | 304) || matches!(status, 301 | 302 | 303 | 307 | 308) && headers.contains_key("location") {
        return Ok((status, headers, body, false));
    }

    loop {
        if let Some(cl) = expected_len
            && body.len() >= cl
        {
            break;
        }
        if is_chunked && decode_chunked(&body, max_bytes).is_ok() {
            break;
        }
        match timeout(DEFAULT_FETCH_TIMEOUT, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                body.extend_from_slice(&chunk[..n]);
                if body.len() > hard_cap {
                    return Err("upstream response exceeded maximum allowed bytes".to_string());
                }
            }
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                saw_unexpected_eof = true;
                break;
            }
            Ok(Err(e)) => return Err(format!("read failed: {e}")),
            Err(_) => return Err("read timed out".to_string()),
        }
    }

    Ok((status, headers, body, saw_unexpected_eof))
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
        assert!(!is_public_unicast_ip("0.0.0.0".parse().unwrap()));
        assert!(!is_public_unicast_ip("0.1.2.3".parse().unwrap()));
        assert!(!is_public_unicast_ip("127.0.0.1".parse().unwrap()));
        assert!(!is_public_unicast_ip("10.0.0.1".parse().unwrap()));
        assert!(!is_public_unicast_ip("172.16.5.1".parse().unwrap()));
        assert!(!is_public_unicast_ip("192.168.1.1".parse().unwrap()));
        assert!(!is_public_unicast_ip("100.64.0.1".parse().unwrap()));
        assert!(!is_public_unicast_ip("169.254.169.254".parse().unwrap()));
        assert!(!is_public_unicast_ip("::1".parse().unwrap()));
        assert!(!is_public_unicast_ip("fc00::1".parse().unwrap()));
        assert!(!is_public_unicast_ip("fe80::1".parse().unwrap()));
        assert!(!is_public_unicast_ip("fec0::1".parse().unwrap()));
        assert!(!is_public_unicast_ip("2002::1".parse().unwrap()));
        assert!(!is_public_unicast_ip("2001::1".parse().unwrap()));
        assert!(!is_public_unicast_ip("2001:db8::1".parse().unwrap()));
        assert!(!is_public_unicast_ip("64:ff9b::1".parse().unwrap()));
        assert!(!is_public_unicast_ip("64:ff9b:1::1".parse().unwrap()));
        assert!(!is_public_unicast_ip("100::1".parse().unwrap()));
        assert!(!is_public_unicast_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!is_public_unicast_ip("::ffff:0:127.0.0.1".parse().unwrap()));
        assert!(!is_public_unicast_ip("192.0.0.1".parse().unwrap()));
        assert!(!is_public_unicast_ip("198.18.0.1".parse().unwrap()));
        assert!(!is_public_unicast_ip("240.0.0.1".parse().unwrap()));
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

        // Strips #fragment, splits ?query without /, formats non-443 Host header.
        let with_q = parse_https_url("https://pds.example.org:8443?foo=bar#frag").unwrap();
        assert_eq!(with_q.host, "pds.example.org");
        assert_eq!(with_q.port, 8443);
        assert_eq!(with_q.path_and_query, "/?foo=bar");
        assert_eq!(with_q.host_header(), "pds.example.org:8443");

        let with_frag = parse_https_url("https://pds.example.org/users/alice#main-key").unwrap();
        assert_eq!(with_frag.path_and_query, "/users/alice");
        assert_eq!(with_frag.host_header(), "pds.example.org");
    }
}
