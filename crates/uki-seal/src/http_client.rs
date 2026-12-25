//! Minimal audited synchronous HTTP/HTTPS client using `rustls` + `webpki-roots`
//! + `httparse`, eliminating `curl` from sealed Measured Boot UKIs.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use rustls_pki_types::ServerName;

const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

fn parse_url(url: &str) -> Result<(&str, &str, u16, &str), String> {
    let trimmed = url.trim();
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err("URL contains disallowed whitespace or control characters".to_string());
    }
    let (scheme, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| format!("invalid URL (missing scheme): {url}"))?;
    if scheme != "http" && scheme != "https" {
        return Err(format!("unsupported URL scheme: {scheme}"));
    }
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let default_port = if scheme == "https" { 443 } else { 80 };
    let (host, port) = if let Some(after) = authority.strip_prefix('[') {
        let (h, tail) = after
            .split_once(']')
            .ok_or_else(|| "invalid IPv6 host in URL".to_string())?;
        let p = match tail.strip_prefix(':') {
            Some(ps) => ps
                .parse::<u16>()
                .map_err(|_| format!("invalid port in URL: {ps}"))?,
            None => default_port,
        };
        (h, p)
    } else if let Some((h, ps)) = authority.rsplit_once(':') {
        let p = ps
            .parse::<u16>()
            .map_err(|_| format!("invalid port in URL: {ps}"))?;
        (h, p)
    } else {
        (authority, default_port)
    };
    if host.is_empty() {
        return Err("empty host in URL".to_string());
    }
    Ok((scheme, host, port, path))
}

/// Validates that an outbound control-plane URL targets only Elektrine's pinned
/// HTTPS endpoints (`elektrine.com`, `api.elektrine.com`, `origin.elektrine.com`)
/// or an internal WireGuard mesh address inside RFC 6598 (`100.64.0.0/10`).
/// Outside sealed UKIs (when `/etc/elektrine-uki-native` is absent), loopback
/// HTTP/HTTPS URLs are permitted for local test harnesses.
pub fn validate_control_plane_url(url: &str) -> Result<(), String> {
    let (scheme, host, port, _path) = parse_url(url)?;
    if host.contains('@') || port == 0 {
        return Err(format!("disallowed control-plane URL authority: {url}"));
    }
    let host_lc = host.to_ascii_lowercase();
    if scheme == "https"
        && matches!(
            host_lc.as_str(),
            "elektrine.com" | "api.elektrine.com" | "origin.elektrine.com"
        )
    {
        return Ok(());
    }
    if let Ok(ip4) = host_lc.parse::<Ipv4Addr>() {
        let octets = ip4.octets();
        if octets[0] == 100 && (64..=127).contains(&octets[1]) {
            return Ok(());
        }
    }
    if !Path::new("/etc/elektrine-uki-native").exists()
        && matches!(host_lc.as_str(), "127.0.0.1" | "localhost" | "::1")
    {
        return Ok(());
    }
    Err(format!("disallowed control-plane URL: {url}"))
}

/// Validates that a local daemon query URL targets strictly loopback HTTP (`127.0.0.1` / `::1`).
pub fn validate_loopback_url(url: &str) -> Result<(), String> {
    let (scheme, host, port, _path) = parse_url(url)?;
    if scheme != "http" || host.contains('@') || port == 0 {
        return Err(format!("disallowed loopback URL: {url}"));
    }
    let host_lc = host.to_ascii_lowercase();
    if matches!(host_lc.as_str(), "127.0.0.1" | "::1") {
        return Ok(());
    }
    Err(format!("disallowed non-loopback URL: {url}"))
}

fn read_response<R: Read>(
    stream: &mut R,
    deadline: std::time::Instant,
) -> Result<HttpResponse, String> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let mut saw_unexpected_eof = false;
    loop {
        if std::time::Instant::now() > deadline {
            return Err("HTTP response read exceeded total deadline".to_string());
        }
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if raw.len() + n > MAX_RESPONSE_BYTES {
                    return Err("HTTP response exceeded 4 MiB limit".to_string());
                }
                raw.extend_from_slice(&buf[..n]);
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                // rustls may return UnexpectedEof on close_notify-less close;
                // only accept below if framing (Content-Length or chunked EOF) proves completeness.
                if !raw.is_empty() && err.kind() == std::io::ErrorKind::UnexpectedEof {
                    saw_unexpected_eof = true;
                    break;
                }
                return Err(format!("HTTP read failed: {err}"));
            }
        }
    }

    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut headers);
    let header_len = match resp.parse(&raw) {
        Ok(httparse::Status::Complete(n)) => n,
        _ => return Err("malformed HTTP response headers".to_string()),
    };
    let status = resp.code.unwrap_or(502);
    let is_chunked = resp.headers.iter().any(|h| {
        h.name.eq_ignore_ascii_case("transfer-encoding")
            && String::from_utf8_lossy(h.value)
                .to_ascii_lowercase()
                .contains("chunked")
    });
    let mut content_length: Option<usize> = None;
    for h in resp.headers.iter() {
        if h.name.eq_ignore_ascii_case("content-length") {
            let s = std::str::from_utf8(h.value)
                .map_err(|_| "non-UTF-8 Content-Length header".to_string())?
                .trim();
            let parsed = s
                .parse::<usize>()
                .map_err(|_| format!("invalid Content-Length header: {s}"))?;
            if parsed > MAX_RESPONSE_BYTES {
                return Err("HTTP Content-Length exceeded 4 MiB limit".to_string());
            }
            if let Some(prev) = content_length
                && prev != parsed
            {
                return Err("conflicting Content-Length headers".to_string());
            }
            content_length = Some(parsed);
        }
    }
    let raw_body = &raw[header_len..];
    let body = if is_chunked {
        decode_chunked(raw_body)?
    } else if let Some(expected_len) = content_length {
        if raw_body.len() < expected_len {
            return Err(format!(
                "truncated HTTP response body: expected {expected_len} bytes, got {}",
                raw_body.len()
            ));
        }
        raw_body[..expected_len].to_vec()
    } else if saw_unexpected_eof && !matches!(status, 204 | 304) {
        return Err(
            "truncated TLS response (UnexpectedEof without Content-Length or chunked framing)"
                .to_string(),
        );
    } else {
        raw_body.to_vec()
    };
    Ok(HttpResponse { status, body })
}

fn decode_chunked(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < raw.len() {
        let rel = raw[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| "truncated chunk header".to_string())?;
        let line = std::str::from_utf8(&raw[pos..pos + rel])
            .map_err(|_| "non-UTF-8 chunk size".to_string())?;
        let size_hex = line.split(';').next().unwrap_or("").trim();
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("invalid chunk size: {size_hex}"));
        }
        let len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| format!("invalid chunk size: {size_hex}"))?;
        pos = pos
            .checked_add(rel)
            .and_then(|v| v.checked_add(2))
            .ok_or_else(|| "chunk header overflow".to_string())?;
        if len == 0 {
            return Ok(out);
        }
        if len > MAX_RESPONSE_BYTES || out.len().saturating_add(len) > MAX_RESPONSE_BYTES {
            return Err("chunked HTTP response exceeded 4 MiB limit".to_string());
        }
        let end = pos
            .checked_add(len)
            .ok_or_else(|| "chunk overflow".to_string())?;
        let next = end
            .checked_add(2)
            .ok_or_else(|| "chunk overflow".to_string())?;
        if next > raw.len() || &raw[end..next] != b"\r\n" {
            return Err("truncated or malformed chunk body".to_string());
        }
        out.extend_from_slice(&raw[pos..end]);
        pos = next;
    }
    Err("missing terminal zero chunk".to_string())
}

pub fn http_request(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &[u8],
    timeout: Duration,
) -> Result<HttpResponse, String> {
    let (scheme, host, port, path) = parse_url(url)?;
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for {host}:{port}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("no addresses resolved for {host}:{port}"));
    }

    let mut tcp = None;
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => {
                tcp = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let tcp = tcp.ok_or_else(|| {
        format!(
            "TCP connect to {host}:{port} failed: {}",
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown".to_string())
        )
    })?;
    let _ = tcp.set_read_timeout(Some(timeout));
    let _ = tcp.set_write_timeout(Some(timeout));
    let _ = tcp.set_nodelay(true);

    let host_hdr = if (scheme == "https" && port == 443) || (scheme == "http" && port == 80) {
        if host.contains(':') {
            format!("[{host}]")
        } else {
            host.to_string()
        }
    } else if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };

    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(format!("invalid HTTP method: {method}"));
    }
    let deadline = std::time::Instant::now() + timeout;
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n");
    for (k, v) in headers {
        if !k.contains(['\r', '\n']) && !v.contains(['\r', '\n']) {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    if !body.is_empty() {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");

    if scheme == "https" {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = Arc::new(
            ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth(),
        );
        let server_name = ServerName::try_from(host.to_string())
            .map_err(|_| format!("invalid TLS SNI host: {host}"))?;
        let conn = ClientConnection::new(tls_cfg, server_name)
            .map_err(|e| format!("TLS init failed: {e}"))?;
        let mut tls_stream = StreamOwned::new(conn, tcp);
        tls_stream
            .write_all(req.as_bytes())
            .map_err(|e| format!("TLS write failed: {e}"))?;
        if !body.is_empty() {
            tls_stream
                .write_all(body)
                .map_err(|e| format!("TLS body write failed: {e}"))?;
        }
        tls_stream
            .flush()
            .map_err(|e| format!("TLS flush failed: {e}"))?;
        read_response(&mut tls_stream, deadline)
    } else {
        let mut tcp = tcp;
        tcp.write_all(req.as_bytes())
            .map_err(|e| format!("TCP write failed: {e}"))?;
        if !body.is_empty() {
            tcp.write_all(body)
                .map_err(|e| format!("TCP body write failed: {e}"))?;
        }
        tcp.flush().map_err(|e| format!("TCP flush failed: {e}"))?;
        read_response(&mut tcp, deadline)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_chunked_rejects_usize_max_overflow_without_panicking() {
        assert!(decode_chunked(b"ffffffffffffffff\r\nabc\r\n0\r\n\r\n").is_err());
        assert!(decode_chunked(b"fffffffffffffffe\r\nabc\r\n0\r\n\r\n").is_err());
        assert!(decode_chunked(b"+5\r\nhello\r\n0\r\n\r\n").is_err());
        assert_eq!(
            decode_chunked(b"5\r\nhello\r\n0\r\n\r\n").unwrap(),
            b"hello"
        );
    }

    struct UnexpectedEofReader<'a> {
        data: &'a [u8],
        sent: bool,
    }

    impl Read for UnexpectedEofReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if !self.sent {
                let n = self.data.len().min(buf.len());
                buf[..n].copy_from_slice(&self.data[..n]);
                self.sent = true;
                return Ok(n);
            }
            Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "peer closed without close_notify",
            ))
        }
    }

    #[test]
    fn read_response_rejects_truncated_body_on_unexpected_eof() {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);

        let mut truncated = UnexpectedEofReader {
            data: b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello",
            sent: false,
        };
        assert!(read_response(&mut truncated, deadline).is_err());

        let mut unframed = UnexpectedEofReader {
            data: b"HTTP/1.1 200 OK\r\n\r\npartial",
            sent: false,
        };
        assert!(read_response(&mut unframed, deadline).is_err());

        let mut exact = UnexpectedEofReader {
            data: b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
            sent: false,
        };
        let ok = read_response(&mut exact, deadline).unwrap();
        assert_eq!(ok.status, 200);
        assert_eq!(ok.body, b"hello");
    }

    #[test]
    fn control_plane_and_loopback_url_allowlists_reject_untrusted_hosts() {
        assert!(validate_control_plane_url("https://elektrine.com/api/compute/x").is_ok());
        assert!(validate_control_plane_url("https://api.elektrine.com/x").is_ok());
        assert!(validate_control_plane_url("https://origin.elektrine.com/x").is_ok());
        assert!(validate_control_plane_url("http://100.127.250.1:8080/x").is_ok());
        assert!(validate_control_plane_url("http://elektrine.com/x").is_err());
        assert!(validate_control_plane_url("https://evil.example/x").is_err());
        assert!(validate_control_plane_url("http://169.254.169.254/latest").is_err());

        assert!(validate_loopback_url("http://127.0.0.1:8090/v1/pubkey").is_ok());
        assert!(validate_loopback_url("http://[::1]:8095/v1/pubkey").is_ok());
        assert!(validate_loopback_url("https://127.0.0.1:8090/v1/pubkey").is_err());
        assert!(validate_loopback_url("http://evil.example:8090/v1/pubkey").is_err());
    }
}
