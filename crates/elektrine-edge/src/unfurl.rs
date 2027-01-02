use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use elektrine_core::canary_trap::shannon_entropy_ascii;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::ssrf::{self, SsrfError};

pub const MAX_UNFURL_REQ_BYTES: usize = 16 * 1024;
pub const MAX_URL_BYTES: usize = 4096;
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 256 * 1024;
pub const DEFAULT_MAX_REDIRECTS: usize = 2;
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(6);
pub const DEFAULT_JITTER_RANGE_MS: (u64, u64) = (50, 250);
const MAX_RESPONSE_HEAD_BYTES: usize = 16 * 1024;

pub const UNIFORM_USER_AGENT: &str =
    "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0";
pub const UNIFORM_ACCEPT: &str = "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8";

const KNOWN_CANARY_PARAMS: &[&str] = &[
    "fbclid",
    "gclid",
    "dclid",
    "mc_eid",
    "mc_cid",
    "ref",
    "trk",
    "trkinfo",
    "tracking",
    "yclid",
    "msclkid",
    "mkt_tok",
    "_hsenc",
    "_hsmi",
    "vero_id",
    "oly_enc_id",
    "oly_anon_id",
];

#[derive(Debug, Clone)]
pub struct UnfurlConfig {
    pub jitter_range_ms: (u64, u64),
    pub max_redirects: usize,
    pub max_response_bytes: usize,
    pub timeout: Duration,
    pub allow_private_targets_for_test: bool,
}

impl Default for UnfurlConfig {
    fn default() -> Self {
        Self {
            jitter_range_ms: DEFAULT_JITTER_RANGE_MS,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            timeout: DEFAULT_TIMEOUT,
            allow_private_targets_for_test: false,
        }
    }
}

impl UnfurlConfig {
    pub fn with_jitter_range_ms(mut self, min_ms: u64, max_ms: u64) -> Self {
        self.jitter_range_ms = (min_ms, max_ms);
        self
    }

    pub fn with_max_redirects(mut self, max_redirects: usize) -> Self {
        self.max_redirects = max_redirects;
        self
    }

    pub fn with_max_response_bytes(mut self, max_response_bytes: usize) -> Self {
        self.max_response_bytes = max_response_bytes.max(1);
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.max(Duration::from_millis(50));
        self
    }

    pub fn with_allow_private_targets_for_test(mut self, allow: bool) -> Self {
        self.allow_private_targets_for_test = allow;
        self
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
pub struct UnfurlRequest {
    pub url: String,
    #[serde(default = "default_true")]
    pub strip_canary: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnfurlResponse {
    pub url: String,
    pub cleaned_url: String,
    pub title: Option<String>,
    pub description: Option<String>,
    pub site_name: Option<String>,
    pub image_url: Option<String>,
    pub content_type: Option<String>,
    pub canary_params_stripped: Vec<String>,
    pub canary_warning: bool,
    pub fetched_by_site: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnfurlError {
    InvalidUrl(&'static str),
    CredentialsNotAllowed,
    ForbiddenHost,
    ForbiddenIp,
    DangerousPort,
    ResolutionFailed,
    TooManyRedirects,
    Timeout,
    UpstreamFailed(&'static str),
    UpstreamStatus(u16),
}

impl UnfurlError {
    pub fn status_code(&self) -> u16 {
        match self {
            Self::InvalidUrl(_) | Self::CredentialsNotAllowed => 400,
            Self::ForbiddenHost | Self::ForbiddenIp | Self::DangerousPort => 403,
            Self::Timeout => 504,
            Self::ResolutionFailed
            | Self::TooManyRedirects
            | Self::UpstreamFailed(_)
            | Self::UpstreamStatus(_) => 502,
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidUrl(_) => "invalid_url",
            Self::CredentialsNotAllowed => "credentials_not_allowed",
            Self::ForbiddenHost => "forbidden_host",
            Self::ForbiddenIp => "forbidden_ip",
            Self::DangerousPort => "dangerous_port",
            Self::ResolutionFailed => "resolution_failed",
            Self::TooManyRedirects => "too_many_redirects",
            Self::Timeout => "timeout",
            Self::UpstreamFailed(_) => "upstream_failed",
            Self::UpstreamStatus(_) => "upstream_status",
        }
    }

    pub fn to_error_json(&self) -> Vec<u8> {
        let body = serde_json::json!({
            "error": self.code(),
        });
        serde_json::to_vec(&body).unwrap_or_else(|_| b"{\"error\":\"unfurl_failed\"}".to_vec())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrl {
    pub scheme: String,
    pub host: String,
    pub is_ipv6_literal: bool,
    pub port: u16,
    pub has_explicit_port: bool,
    pub path: String,
    pub query: Option<String>,
}

impl ParsedUrl {
    pub fn host_header(&self) -> String {
        let host_disp = if self.is_ipv6_literal {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let default_port = if self.scheme == "https" { 443 } else { 80 };
        if self.has_explicit_port && self.port != default_port {
            format!("{host_disp}:{port}", port = self.port)
        } else {
            host_disp
        }
    }

    pub fn origin(&self) -> String {
        format!("{}://{}", self.scheme, self.host_header())
    }

    pub fn request_target(&self) -> String {
        match &self.query {
            Some(q) if !q.is_empty() => format!("{}?{}", self.path, q),
            _ => self.path.clone(),
        }
    }

    pub fn to_canonical_url(&self) -> String {
        format!("{}{}", self.origin(), self.request_target())
    }
}

/// Validates and parses an `http://` or `https://` URL.
/// Rejects embedded credentials, control characters, `.onion`/`.i2p`/internal hosts,
/// and dangerous ports.
pub fn parse_http_url(raw: &str, allow_private_host: bool) -> Result<ParsedUrl, UnfurlError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_URL_BYTES {
        return Err(UnfurlError::InvalidUrl("url empty or too long"));
    }
    if trimmed
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || b == b'\r' || b == b'\n')
    {
        return Err(UnfurlError::InvalidUrl("invalid characters in url"));
    }

    let Some((raw_scheme, rest)) = trimmed.split_once("://") else {
        return Err(UnfurlError::InvalidUrl("missing scheme"));
    };
    let scheme = raw_scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(UnfurlError::InvalidUrl("unsupported scheme"));
    }

    let authority_end = rest
        .find(['/', '?', '#'])
        .unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let after_authority = &rest[authority_end..];

    if authority.is_empty() {
        return Err(UnfurlError::InvalidUrl("missing host"));
    }
    if authority.contains('@') {
        return Err(UnfurlError::CredentialsNotAllowed);
    }
    if authority.contains('\\') {
        return Err(UnfurlError::InvalidUrl("backslash in authority"));
    }

    let default_port = if scheme == "https" { 443 } else { 80 };
    let (host_raw, is_ipv6_literal, port, has_explicit_port) =
        if let Some(after_open) = authority.strip_prefix('[') {
            let Some((ipv6_raw, remainder)) = after_open.split_once(']') else {
                return Err(UnfurlError::InvalidUrl("unclosed ipv6 literal"));
            };
            let (port, has_explicit_port) = if remainder.is_empty() {
                (default_port, false)
            } else if let Some(port_str) = remainder.strip_prefix(':') {
                let p = port_str
                    .parse::<u16>()
                    .map_err(|_| UnfurlError::InvalidUrl("invalid port"))?;
                (p, true)
            } else {
                return Err(UnfurlError::InvalidUrl("invalid ipv6 authority"));
            };
            (ipv6_raw, true, port, has_explicit_port)
        } else if let Some((h, port_str)) = authority.split_once(':') {
            if port_str.contains(':') {
                return Err(UnfurlError::InvalidUrl("unbracketed ipv6 or extra colon"));
            }
            let p = port_str
                .parse::<u16>()
                .map_err(|_| UnfurlError::InvalidUrl("invalid port"))?;
            (h, false, p, true)
        } else {
            (authority, false, default_port, false)
        };

    if port == 0 || (!allow_private_host && ssrf::is_dangerous_port(port)) {
        return Err(UnfurlError::DangerousPort);
    }

    let host = ssrf::normalize_host(host_raw);
    if host.is_empty() || host.len() > 253 {
        return Err(UnfurlError::InvalidUrl("invalid host"));
    }
    if is_ipv6_literal {
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(UnfurlError::InvalidUrl("invalid ipv6 address"));
        }
    } else if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
    {
        return Err(UnfurlError::InvalidUrl("invalid hostname character"));
    }

    if is_unfurl_forbidden_host(&host, allow_private_host) {
        return Err(UnfurlError::ForbiddenHost);
    }

    if !allow_private_host
        && let Ok(ip) = host.parse::<IpAddr>()
        && ssrf::is_forbidden_ip(ip)
    {
        return Err(UnfurlError::ForbiddenIp);
    }

    // Strip any #fragment before constructing path and query.
    let without_fragment = after_authority
        .split_once('#')
        .map(|(before, _)| before)
        .unwrap_or(after_authority);

    let (raw_path, query) = match without_fragment.split_once('?') {
        Some((p, q)) => (p, Some(q.to_string())),
        None => (without_fragment, None),
    };

    let path = if raw_path.is_empty() {
        "/".to_string()
    } else if raw_path.starts_with('/') {
        raw_path.to_string()
    } else {
        format!("/{raw_path}")
    };

    Ok(ParsedUrl {
        scheme,
        host,
        is_ipv6_literal,
        port,
        has_explicit_port,
        path,
        query,
    })
}

fn is_unfurl_forbidden_host(norm_host: &str, allow_private_host: bool) -> bool {
    if norm_host.is_empty() {
        return true;
    }
    // Always reject onion / I2P overlay TLDs so the clearnet edge never leaks them to DNS.
    if norm_host == "onion"
        || norm_host.ends_with(".onion")
        || norm_host == "i2p"
        || norm_host.ends_with(".i2p")
    {
        return true;
    }
    if allow_private_host {
        return false;
    }
    ssrf::is_forbidden_hostname(norm_host)
}

/// Resolves a `Location` redirect target against `base`.
pub fn resolve_redirect_url(base: &ParsedUrl, location: &str) -> Result<String, UnfurlError> {
    let trimmed = location.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_URL_BYTES {
        return Err(UnfurlError::InvalidUrl("invalid redirect location"));
    }
    if trimmed
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || b == b'\r' || b == b'\n')
    {
        return Err(UnfurlError::InvalidUrl("invalid redirect characters"));
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return Ok(trimmed.to_string());
    }
    if trimmed.starts_with("//") {
        return Ok(format!("{}:{}", base.scheme, trimmed));
    }
    if trimmed.starts_with('/') {
        return Ok(format!("{}{}", base.origin(), trimmed));
    }
    if trimmed.starts_with('?') {
        return Ok(format!("{}{}{}", base.origin(), base.path, trimmed));
    }
    if trimmed.contains("://") || lower.starts_with("javascript:") || lower.starts_with("data:") {
        return Err(UnfurlError::InvalidUrl("unsupported redirect scheme"));
    }

    let dir = match base.path.rfind('/') {
        Some(idx) => &base.path[..=idx],
        None => "/",
    };
    Ok(format!("{}{}{}", base.origin(), dir, trimmed))
}

/// Returns true if `key` is a known tracking/canary query parameter.
pub fn is_known_canary_param(key_lower: &str) -> bool {
    key_lower.starts_with("utm_") || KNOWN_CANARY_PARAMS.contains(&key_lower)
}

fn percent_decode_ascii_lossy(input: &str) -> String {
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
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_uuid_like(value: &str) -> bool {
    let b = value.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (idx, &ch) in b.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// Detects high-entropy hex, UUID, or base64url tracking/canary tokens of length >= 20.
pub fn is_high_entropy_canary_value(raw_value: &str) -> bool {
    let decoded = percent_decode_ascii_lossy(raw_value);
    let value = decoded.as_str();
    let bytes = value.as_bytes();
    if bytes.len() < 20 {
        return false;
    }
    if is_uuid_like(value) {
        return true;
    }

    let mut seen = [false; 128];
    let mut distinct = 0usize;
    let mut has_upper = false;
    let mut has_lower = false;
    let mut has_digit = false;
    let mut is_hex_only = true;

    for &b in bytes {
        let valid_token_byte =
            b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'_' | b'-' | b'=');
        if !valid_token_byte {
            return false;
        }
        if !seen[b as usize] {
            seen[b as usize] = true;
            distinct += 1;
        }
        if b.is_ascii_uppercase() {
            has_upper = true;
        } else if b.is_ascii_lowercase() {
            has_lower = true;
        } else if b.is_ascii_digit() {
            has_digit = true;
        }
        if !b.is_ascii_hexdigit() {
            is_hex_only = false;
        }
    }

    if distinct < 10 {
        return false;
    }

    let entropy = shannon_entropy_ascii(value);
    if is_hex_only {
        has_digit && (has_lower || has_upper) && entropy >= 3.2
    } else {
        let classes = (has_upper as u8) + (has_lower as u8) + (has_digit as u8);
        classes >= 2 && entropy >= 3.8
    }
}

/// Returns true if a query parameter `(key, value)` is a known tracking/canary param
/// or carries a high-entropy canary token.
pub fn is_canary_param(key: &str, value: &str) -> bool {
    if key.is_empty() {
        return false;
    }
    let key_lower = key.to_ascii_lowercase();
    is_known_canary_param(&key_lower) || is_high_entropy_canary_value(value)
}

/// Strips canary/tracking query parameters from `parsed`, returning the cleaned `ParsedUrl`
/// and the distinct lowercased names of stripped parameters in discovery order.
pub fn strip_canary_params_from_parsed(parsed: &ParsedUrl) -> (ParsedUrl, Vec<String>) {
    let Some(ref query) = parsed.query else {
        return (parsed.clone(), Vec::new());
    };
    if query.is_empty() {
        let mut clean = parsed.clone();
        clean.query = None;
        return (clean, Vec::new());
    }

    let mut kept: Vec<&str> = Vec::new();
    let mut stripped: Vec<String> = Vec::new();

    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, val) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        if is_canary_param(key, val) {
            let lower = key.to_ascii_lowercase();
            if !stripped.contains(&lower) {
                stripped.push(lower);
            }
        } else {
            kept.push(pair);
        }
    }

    let mut clean = parsed.clone();
    clean.query = if kept.is_empty() {
        None
    } else {
        Some(kept.join("&"))
    };
    (clean, stripped)
}

/// Convenience helper for analyzing and stripping canary query params from a raw URL string.
pub fn strip_canary_url(raw_url: &str) -> Result<(String, Vec<String>), UnfurlError> {
    let parsed = parse_http_url(raw_url, false)?;
    let (cleaned, stripped) = strip_canary_params_from_parsed(&parsed);
    Ok((cleaned.to_canonical_url(), stripped))
}

/// Samples a uniformly distributed jitter delay in milliseconds within `range`.
pub fn sample_jitter_ms(range: (u64, u64)) -> u64 {
    let (min_ms, max_ms) = if range.0 <= range.1 {
        range
    } else {
        (range.1, range.0)
    };
    if max_ms == 0 || min_ms == max_ms {
        return min_ms;
    }
    let span = max_ms.saturating_sub(min_ms).saturating_add(1);
    let mut buf = [0u8; 8];
    if getrandom::fill(&mut buf).is_err() {
        return min_ms;
    }
    min_ms + (u64::from_le_bytes(buf) % span)
}

/// Builds the exact uniform stripped outbound HTTP/1.1 GET request head.
/// No Cookie, no Referer, no Accept-Language, fixed generic User-Agent and Accept.
pub fn build_uniform_get_request(parsed: &ParsedUrl) -> String {
    format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept: {}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        parsed.request_target(),
        parsed.host_header(),
        UNIFORM_USER_AGENT,
        UNIFORM_ACCEPT,
    )
}

enum FetchStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for FetchStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            FetchStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            FetchStream::Tls(s) => Pin::new(&mut **s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for FetchStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            FetchStream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            FetchStream::Tls(s) => Pin::new(&mut **s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            FetchStream::Plain(s) => Pin::new(s).poll_flush(cx),
            FetchStream::Tls(s) => Pin::new(&mut **s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            FetchStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            FetchStream::Tls(s) => Pin::new(&mut **s).poll_shutdown(cx),
        }
    }
}

async fn resolve_target_addrs(
    parsed: &ParsedUrl,
    blocked_ips: &[IpAddr],
    allow_private: bool,
) -> Result<Vec<SocketAddr>, UnfurlError> {
    if allow_private {
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((parsed.host.as_str(), parsed.port))
            .await
            .map_err(|_| UnfurlError::ResolutionFailed)?
            .collect();
        if addrs.is_empty() {
            return Err(UnfurlError::ResolutionFailed);
        }
        Ok(addrs)
    } else {
        ssrf::resolve_safe_public_addrs(&parsed.host, parsed.port, blocked_ips)
            .await
            .map_err(|err| match err {
                SsrfError::ForbiddenHost => UnfurlError::ForbiddenHost,
                SsrfError::ForbiddenIp => UnfurlError::ForbiddenIp,
                SsrfError::DangerousPort => UnfurlError::DangerousPort,
                SsrfError::ResolutionFailed => UnfurlError::ResolutionFailed,
            })
    }
}

async fn connect_target(
    parsed: &ParsedUrl,
    addrs: &[SocketAddr],
    tls_connector: &TlsConnector,
) -> Result<FetchStream, UnfurlError> {
    let mut tcp_opt = None;
    for &addr in addrs {
        if let Ok(stream) = TcpStream::connect(addr).await {
            tcp_opt = Some(stream);
            break;
        }
    }
    let tcp = tcp_opt.ok_or(UnfurlError::UpstreamFailed("connect failed"))?;
    let _ = tcp.set_nodelay(true);

    if parsed.scheme == "https" {
        let sni = ServerName::try_from(parsed.host.clone())
            .map_err(|_| UnfurlError::InvalidUrl("invalid tls server name"))?;
        let tls = tls_connector
            .connect(sni, tcp)
            .await
            .map_err(|_| UnfurlError::UpstreamFailed("tls handshake failed"))?;
        Ok(FetchStream::Tls(Box::new(tls)))
    } else {
        Ok(FetchStream::Plain(tcp))
    }
}

struct SingleFetchResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn has_bare_cr_or_lf(buf: &[u8]) -> bool {
    for (i, &b) in buf.iter().enumerate() {
        if b == b'\r' && buf.get(i + 1) != Some(&b'\n') {
            return true;
        }
        if b == b'\n' && (i == 0 || buf[i - 1] != b'\r') {
            return true;
        }
    }
    false
}

type ParsedUnfurlHead = (u16, bool, Option<usize>, Vec<(String, String)>);

fn parse_strict_unfurl_response_head(head_bytes: &[u8]) -> Result<ParsedUnfurlHead, UnfurlError> {
    if has_bare_cr_or_lf(head_bytes) {
        return Err(UnfurlError::UpstreamFailed(
            "bare CR/LF in response head",
        ));
    }
    let mut hdr_slots = [httparse::EMPTY_HEADER; 64];
    let mut parsed_resp = httparse::Response::new(&mut hdr_slots);
    let httparse::Status::Complete(parsed_len) = parsed_resp
        .parse(head_bytes)
        .map_err(|_| UnfurlError::UpstreamFailed("malformed response head"))?
    else {
        return Err(UnfurlError::UpstreamFailed("incomplete response head"));
    };
    if parsed_len != head_bytes.len() {
        return Err(UnfurlError::UpstreamFailed(
            "response head framing length mismatch",
        ));
    }
    let status = parsed_resp.code.unwrap_or(502);
    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    let headers: Vec<(String, String)> = parsed_resp
        .headers
        .iter()
        .map(|h| {
            let name = h.name.to_ascii_lowercase();
            let val = String::from_utf8_lossy(h.value).trim().to_string();
            if name == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
            if name == "content-length"
                && let Ok(len) = val.parse::<usize>()
            {
                content_length = Some(len);
            }
            (name, val)
        })
        .collect();
    Ok((status, is_chunked, content_length, headers))
}

async fn fetch_single_hop(
    parsed: &ParsedUrl,
    tls_connector: &TlsConnector,
    blocked_ips: &[IpAddr],
    config: &UnfurlConfig,
) -> Result<SingleFetchResponse, UnfurlError> {
    let addrs = resolve_target_addrs(parsed, blocked_ips, config.allow_private_targets_for_test).await?;
    let mut stream = connect_target(parsed, &addrs, tls_connector).await?;

    let req = build_uniform_get_request(parsed);
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|_| UnfurlError::UpstreamFailed("write failed"))?;
    stream
        .flush()
        .await
        .map_err(|_| UnfurlError::UpstreamFailed("flush failed"))?;

    let mut head_buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = head_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|_| UnfurlError::UpstreamFailed("read head failed"))?;
        if n == 0 || head_buf.len() + n > MAX_RESPONSE_HEAD_BYTES {
            return Err(UnfurlError::UpstreamFailed("invalid or oversized response head"));
        }
        head_buf.extend_from_slice(&tmp[..n]);
    };

    let (status, is_chunked, content_length, headers) =
        parse_strict_unfurl_response_head(&head_buf[..header_end])?;

    // Redirects do not need body reads.
    if matches!(status, 301 | 302 | 303 | 307 | 308) {
        return Ok(SingleFetchResponse {
            status,
            headers,
            body: Vec::new(),
        });
    }

    let max_bytes = config.max_response_bytes;
    let leftover = &head_buf[header_end..];
    let body = if is_chunked {
        read_bounded_chunked_body(&mut stream, leftover, max_bytes).await?
    } else {
        read_bounded_plain_body(&mut stream, leftover, content_length, max_bytes).await?
    };

    Ok(SingleFetchResponse {
        status,
        headers,
        body,
    })
}

async fn read_bounded_plain_body(
    stream: &mut FetchStream,
    leftover: &[u8],
    content_length: Option<usize>,
    max_bytes: usize,
) -> Result<Vec<u8>, UnfurlError> {
    let cap = content_length.map(|cl| cl.min(max_bytes)).unwrap_or(max_bytes);
    let mut body = Vec::with_capacity(cap.min(64 * 1024));
    let initial_take = leftover.len().min(cap);
    body.extend_from_slice(&leftover[..initial_take]);

    let mut chunk = [0u8; 8192];
    while body.len() < cap {
        let want = (cap - body.len()).min(chunk.len());
        let n = stream
            .read(&mut chunk[..want])
            .await
            .map_err(|_| UnfurlError::UpstreamFailed("read body failed"))?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    Ok(body)
}

async fn read_bounded_chunked_body(
    stream: &mut FetchStream,
    leftover: &[u8],
    max_bytes: usize,
) -> Result<Vec<u8>, UnfurlError> {
    let max_raw_wire = max_bytes.saturating_add(64 * 1024);
    let mut raw = Vec::with_capacity(leftover.len().min(64 * 1024));
    let take = leftover.len().min(max_raw_wire);
    raw.extend_from_slice(&leftover[..take]);

    let mut tmp = [0u8; 8192];
    while raw.len() < max_raw_wire {
        if raw.windows(5).any(|w| w == b"0\r\n\r\n") {
            break;
        }
        let want = (max_raw_wire - raw.len()).min(tmp.len());
        let n = stream
            .read(&mut tmp[..want])
            .await
            .map_err(|_| UnfurlError::UpstreamFailed("read chunked body failed"))?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&tmp[..n]);
    }

    Ok(decode_chunked_prefix(&raw, max_bytes))
}

pub(crate) fn decode_chunked_prefix(raw: &[u8], max_bytes: usize) -> Vec<u8> {
    let mut pos = 0usize;
    let mut out = Vec::with_capacity(raw.len().min(max_bytes));
    while pos < raw.len() && out.len() < max_bytes {
        let Some(rel_end) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let Some(line_end) = pos.checked_add(rel_end) else {
            break;
        };
        let Ok(line) = std::str::from_utf8(&raw[pos..line_end]) else {
            break;
        };
        let size_hex = line.split(';').next().unwrap_or("").trim();
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            break;
        }
        let Ok(chunk_len) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        let Some(data_start) = line_end.checked_add(2) else {
            break;
        };
        pos = data_start;
        if chunk_len == 0 {
            break;
        }
        let available = raw.len().saturating_sub(pos);
        let remaining_cap = max_bytes.saturating_sub(out.len());
        let copy_len = chunk_len.min(available).min(remaining_cap);
        out.extend_from_slice(&raw[pos..pos + copy_len]);
        if out.len() >= max_bytes {
            break;
        }
        let Some(chunk_with_crlf) = chunk_len.checked_add(2) else {
            break;
        };
        if available < chunk_with_crlf {
            break;
        }
        let Some(next_pos) = pos.checked_add(chunk_with_crlf) else {
            break;
        };
        pos = next_pos;
    }
    out
}

/// Fetches and extracts sanitized link preview metadata from an external URL
/// inside the confidential SEV-SNP edge node, with SSRF protection, Canary-URL
/// stripping on every hop, randomized timing jitter, uniform stripped headers,
/// bounded 256 KiB reads, and a 6-second hard timeout.
pub async fn unfurl_url(
    req: &UnfurlRequest,
    tls_connector: &TlsConnector,
    blocked_ips: &[IpAddr],
    site_name: &str,
    config: &UnfurlConfig,
) -> Result<UnfurlResponse, UnfurlError> {
    let initial_parsed = parse_http_url(&req.url, config.allow_private_targets_for_test)?;
    let original_url = initial_parsed.to_canonical_url();

    let mut stripped_params: Vec<String> = Vec::new();
    let mut canary_warning = false;
    let mut current = if req.strip_canary {
        let (clean, removed) = strip_canary_params_from_parsed(&initial_parsed);
        if !removed.is_empty() {
            canary_warning = true;
            stripped_params.extend(removed);
        }
        clean
    } else {
        let (_, detected) = strip_canary_params_from_parsed(&initial_parsed);
        if !detected.is_empty() {
            canary_warning = true;
        }
        initial_parsed
    };

    timeout(config.timeout, async {
        let jitter_ms = sample_jitter_ms(config.jitter_range_ms);
        if jitter_ms > 0 {
            tokio::time::sleep(Duration::from_millis(jitter_ms)).await;
        }

        for hop in 0..=config.max_redirects {
            let resp = fetch_single_hop(&current, tls_connector, blocked_ips, config).await?;

            if matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
                if hop >= config.max_redirects {
                    return Err(UnfurlError::TooManyRedirects);
                }
                let location = resp
                    .headers
                    .iter()
                    .find(|(k, _)| k == "location")
                    .map(|(_, v)| v.as_str())
                    .ok_or(UnfurlError::UpstreamFailed("redirect missing location"))?;

                let next_raw = resolve_redirect_url(&current, location)?;
                let next_parsed =
                    parse_http_url(&next_raw, config.allow_private_targets_for_test)?;
                current = if req.strip_canary {
                    let (clean, removed) = strip_canary_params_from_parsed(&next_parsed);
                    if !removed.is_empty() {
                        canary_warning = true;
                        for name in removed {
                            if !stripped_params.contains(&name) {
                                stripped_params.push(name);
                            }
                        }
                    }
                    clean
                } else {
                    let (_, detected) = strip_canary_params_from_parsed(&next_parsed);
                    if !detected.is_empty() {
                        canary_warning = true;
                    }
                    next_parsed
                };
                continue;
            }

            if !(200..=299).contains(&resp.status) {
                return Err(UnfurlError::UpstreamStatus(resp.status));
            }

            let content_type = resp
                .headers
                .iter()
                .find(|(k, _)| k == "content-type")
                .map(|(_, v)| normalize_content_type(v))
                .filter(|ct| !ct.is_empty());

            let is_html = content_type
                .as_deref()
                .map(|ct| ct == "text/html" || ct == "application/xhtml+xml")
                .unwrap_or(true);

            let meta = if is_html {
                let html = String::from_utf8_lossy(&resp.body);
                let extracted = extract_html_metadata(
                    &html,
                    &current,
                    req.strip_canary,
                    config.allow_private_targets_for_test,
                );
                if is_bot_challenge_html(&html, &extracted) {
                    return Err(UnfurlError::UpstreamStatus(403));
                }
                extracted
            } else {
                ExtractedMetadata::default()
            };

            return Ok(UnfurlResponse {
                url: original_url,
                cleaned_url: current.to_canonical_url(),
                title: meta.title,
                description: meta.description,
                site_name: meta.site_name,
                image_url: meta.image_url,
                content_type,
                canary_params_stripped: stripped_params,
                canary_warning,
                fetched_by_site: site_name.to_string(),
            });
        }

        Err(UnfurlError::TooManyRedirects)
    })
    .await
    .map_err(|_| UnfurlError::Timeout)?
}

fn normalize_content_type(raw: &str) -> String {
    raw.split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ExtractedMetadata {
    pub title: Option<String>,
    pub description: Option<String>,
    pub site_name: Option<String>,
    pub image_url: Option<String>,
}

/// Extracts sanitized Open Graph / Twitter Card / `<title>` metadata from HTML.
/// Strips `<script>`, `<style>`, and HTML comments first, decodes entities, and
/// removes any HTML tags from extracted values so script injection is impossible.
pub fn extract_html_metadata(
    html: &str,
    base_url: &ParsedUrl,
    strip_canary_from_image: bool,
    allow_private_image: bool,
) -> ExtractedMetadata {
    let scrubbed = strip_non_metadata_blocks(html);
    let meta = parse_meta_tags(&scrubbed);

    let title_raw = meta
        .get("og:title")
        .or_else(|| meta.get("twitter:title"))
        .map(String::as_str)
        .or_else(|| extract_title_tag(&scrubbed));

    let desc_raw = meta
        .get("og:description")
        .or_else(|| meta.get("twitter:description"))
        .or_else(|| meta.get("description"))
        .map(String::as_str);

    let site_raw = meta
        .get("og:site_name")
        .or_else(|| meta.get("application-name"))
        .map(String::as_str);

    let img_raw = meta
        .get("og:image")
        .or_else(|| meta.get("og:image:url"))
        .or_else(|| meta.get("twitter:image"))
        .map(String::as_str);

    let image_url = img_raw.and_then(|raw| {
        let unescaped = decode_html_entities(raw).trim().to_string();
        let resolved = resolve_redirect_url(base_url, &unescaped).ok()?;
        let parsed = parse_http_url(&resolved, allow_private_image).ok()?;
        if strip_canary_from_image {
            let (clean, _) = strip_canary_params_from_parsed(&parsed);
            Some(clean.to_canonical_url())
        } else {
            Some(parsed.to_canonical_url())
        }
    });

    ExtractedMetadata {
        title: title_raw.and_then(|t| sanitize_extracted_text(t, 200)),
        description: desc_raw.and_then(|d| sanitize_extracted_text(d, 400)),
        site_name: site_raw.and_then(|s| sanitize_extracted_text(s, 100)),
        image_url,
    }
}

/// Returns true when the fetched HTML looks like an automated anti-bot / PoW
/// interstitial (Atomine Gate, Cloudflare, Anubis, DDoS-Guard) rather than real
/// page content.
pub fn is_bot_challenge_html(html: &str, meta: &ExtractedMetadata) -> bool {
    let mut prefix_end = html.len().min(64 * 1024);
    while prefix_end > 0 && !html.is_char_boundary(prefix_end) {
        prefix_end -= 1;
    }
    let lower = html[..prefix_end].to_ascii_lowercase();

    const MARKERS: &[&str] = &[
        "data-gate-state=\"working\"",
        "/__atomine_edge/verify",
        "/__atomine_gate/verify",
        "_cf_chl_opt",
        "cf-browser-verification",
        "/cdn-cgi/challenge-platform/",
        "id=\"anubis_challenge\"",
        "anubis_challenge",
        "checking your browser before accessing",
    ];
    if MARKERS.iter().any(|m| lower.contains(m)) {
        return true;
    }

    if meta.description.is_none()
        && meta.image_url.is_none()
        && let Some(title) = meta.title.as_deref()
    {
        let t = title.trim().to_ascii_lowercase();
        if matches!(
            t.as_str(),
            "security check"
                | "just a moment..."
                | "attention required! | cloudflare"
                | "making sure you're not a bot!"
                | "ddos-guard"
        ) {
            return true;
        }
    }

    false
}

/// Builds a minimal, sanitized `<head>`-only HTML document containing only safe
/// link-preview tags (`<title>`, OpenGraph/Twitter/description `<meta>` tags,
/// and canonical/icon/oEmbed `<link>` tags). Strips all scripts, styles, body
/// content, and unrelated markup so link-preview pass-through never exposes
/// full page content to scrapers.
pub fn build_link_preview_head_html(html: &str) -> String {
    let scrubbed = strip_non_metadata_blocks(html);
    let mut out = String::with_capacity(1024);
    out.push_str("<!doctype html>\n<html>\n<head>\n<meta charset=\"utf-8\">\n");

    if let Some(title_raw) = extract_title_tag(&scrubbed)
        && let Some(title) = sanitize_meta_value(title_raw, 200)
    {
        out.push_str("<title>");
        push_html_escaped(&mut out, &title);
        out.push_str("</title>\n");
    }

    let lower = scrubbed.to_ascii_lowercase();
    let bytes = scrubbed.as_bytes();
    let mut meta_count = 0usize;
    let mut i = 0usize;
    while meta_count < 64
        && let Some(rel) = lower[i..].find("<meta")
    {
        let start = i + rel;
        let after_name = start + 5;
        if let Some(&next_b) = bytes.get(after_name)
            && !matches!(next_b, b' ' | b'\t' | b'\r' | b'\n' | b'/' | b'>')
        {
            i = after_name;
            continue;
        }
        let Some(tag_end) = find_tag_end(&scrubbed, after_name) else {
            break;
        };
        let attrs = parse_html_attributes(&scrubbed[after_name..tag_end]);
        let (attr_name, key_raw) = if let Some(prop) = attrs.get("property") {
            ("property", prop.trim().to_ascii_lowercase())
        } else if let Some(name) = attrs.get("name") {
            ("name", name.trim().to_ascii_lowercase())
        } else {
            i = tag_end + 1;
            continue;
        };

        let allowed = match attr_name {
            "property" => {
                key_raw.starts_with("og:")
                    || key_raw.starts_with("article:")
                    || key_raw.starts_with("profile:")
                    || key_raw.starts_with("music:")
                    || key_raw.starts_with("video:")
            }
            "name" => {
                key_raw.starts_with("twitter:")
                    || matches!(
                        key_raw.as_str(),
                        "description"
                            | "theme-color"
                            | "author"
                            | "application-name"
                            | "fediverse:creator"
                    )
            }
            _ => false,
        };

        if allowed
            && is_safe_meta_key(&key_raw)
            && let Some(raw_content) = attrs.get("content")
            && let Some(content) = sanitize_meta_value(raw_content, 1024)
        {
            out.push_str("<meta ");
            out.push_str(attr_name);
            out.push_str("=\"");
            push_html_escaped(&mut out, &key_raw);
            out.push_str("\" content=\"");
            push_html_escaped(&mut out, &content);
            out.push_str("\">\n");
            meta_count += 1;
        }
        i = tag_end + 1;
    }

    let mut link_count = 0usize;
    let mut j = 0usize;
    while link_count < 16
        && let Some(rel) = lower[j..].find("<link")
    {
        let start = j + rel;
        let after_name = start + 5;
        if let Some(&next_b) = bytes.get(after_name)
            && !matches!(next_b, b' ' | b'\t' | b'\r' | b'\n' | b'/' | b'>')
        {
            j = after_name;
            continue;
        }
        let Some(tag_end) = find_tag_end(&scrubbed, after_name) else {
            break;
        };
        let attrs = parse_html_attributes(&scrubbed[after_name..tag_end]);
        let rel_val = attrs
            .get("rel")
            .map(|v| v.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let type_val = attrs
            .get("type")
            .map(|v| v.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let allowed_rel = matches!(
            rel_val.as_str(),
            "canonical" | "icon" | "shortcut icon" | "apple-touch-icon"
        ) || (rel_val == "alternate"
            && matches!(
                type_val.as_str(),
                "application/json+oembed" | "text/xml+oembed"
            ));

        if allowed_rel
            && let Some(raw_href) = attrs.get("href")
            && let Some(href) = sanitize_link_href(raw_href)
        {
            out.push_str("<link rel=\"");
            push_html_escaped(&mut out, &rel_val);
            out.push_str("\" href=\"");
            push_html_escaped(&mut out, &href);
            out.push('"');
            if !type_val.is_empty() && is_safe_meta_key(&type_val) {
                out.push_str(" type=\"");
                push_html_escaped(&mut out, &type_val);
                out.push('"');
            }
            if let Some(sizes) = attrs.get("sizes").and_then(|v| sanitize_meta_value(v, 32)) {
                out.push_str(" sizes=\"");
                push_html_escaped(&mut out, &sizes);
                out.push('"');
            }
            if let Some(title) = attrs.get("title").and_then(|v| sanitize_extracted_text(v, 120)) {
                out.push_str(" title=\"");
                push_html_escaped(&mut out, &title);
                out.push('"');
            }
            out.push_str(">\n");
            link_count += 1;
        }
        j = tag_end + 1;
    }

    out.push_str("</head>\n<body></body>\n</html>\n");
    out
}

fn is_safe_meta_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 64
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'-' | b'_' | b'.' | b'/' | b'+'))
}

fn sanitize_meta_value(raw: &str, max_chars: usize) -> Option<String> {
    let decoded = decode_html_entities(raw);
    let mut out = String::with_capacity(decoded.len().min(max_chars));
    let mut count = 0usize;
    for ch in decoded.chars() {
        if ch.is_control() {
            if matches!(ch, '\n' | '\r' | '\t') && count < max_chars {
                out.push(' ');
                count += 1;
            }
            continue;
        }
        if count >= max_chars {
            break;
        }
        out.push(ch);
        count += 1;
    }
    let trimmed = out.trim().to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

fn sanitize_link_href(raw: &str) -> Option<String> {
    let val = sanitize_meta_value(raw, 2048)?;
    let lower = val.to_ascii_lowercase();
    if lower.starts_with("http://")
        || lower.starts_with("https://")
        || (val.starts_with('/') && !val.starts_with("//"))
    {
        Some(val)
    } else {
        None
    }
}

fn push_html_escaped(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
}

fn strip_non_metadata_blocks(html: &str) -> String {
    let lower = html.to_ascii_lowercase();
    let bytes = html.as_bytes();
    let mut out = String::with_capacity(html.len().min(64 * 1024));
    let mut i = 0usize;

    while i < bytes.len() {
        if lower[i..].starts_with("<!--") {
            if let Some(end) = lower[i + 4..].find("-->") {
                i += 4 + end + 3;
                continue;
            }
            break;
        }
        if lower[i..].starts_with("<script")
            && bytes
                .get(i + 7)
                .is_none_or(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/'))
        {
            if let Some(end) = lower[i + 7..].find("</script>") {
                i += 7 + end + 9;
                continue;
            }
            break;
        }
        if lower[i..].starts_with("<style")
            && bytes
                .get(i + 6)
                .is_none_or(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/'))
        {
            if let Some(end) = lower[i + 6..].find("</style>") {
                i += 6 + end + 8;
                continue;
            }
            break;
        }
        let ch = html[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn parse_meta_tags(html: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let lower = html.to_ascii_lowercase();
    let bytes = html.as_bytes();
    let mut i = 0usize;

    while let Some(rel) = lower[i..].find("<meta") {
        let start = i + rel;
        let after_name = start + 5;
        if let Some(&next_b) = bytes.get(after_name)
            && !matches!(next_b, b' ' | b'\t' | b'\r' | b'\n' | b'/' | b'>')
        {
            i = after_name;
            continue;
        }
        let Some(tag_end) = find_tag_end(html, after_name) else {
            break;
        };
        let attrs = parse_html_attributes(&html[after_name..tag_end]);
        let key = attrs
            .get("property")
            .or_else(|| attrs.get("name"))
            .map(|k| k.trim().to_ascii_lowercase());
        let content = attrs.get("content").map(|v| v.trim());
        if let (Some(k), Some(c)) = (key, content)
            && !k.is_empty()
            && !c.is_empty()
        {
            out.entry(k).or_insert_with(|| c.to_string());
        }
        i = tag_end + 1;
    }

    out
}

fn find_tag_end(s: &str, start: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = start;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return Some(i),
            None => {}
        }
        i += 1;
    }
    None
}

fn parse_html_attributes(attr_slice: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let bytes = attr_slice.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        while i < bytes.len()
            && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n' | b'/')
        {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let name_start = i;
        while i < bytes.len()
            && !matches!(bytes[i], b'=' | b' ' | b'\t' | b'\r' | b'\n' | b'/' | b'>')
        {
            i += 1;
        }
        let name = attr_slice[name_start..i].to_ascii_lowercase();
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1; // skip '='
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let val = if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            i += 1;
            let val_start = i;
            while i < bytes.len() && bytes[i] != q {
                i += 1;
            }
            let slice = &attr_slice[val_start..i];
            if i < bytes.len() {
                i += 1;
            }
            slice
        } else {
            let val_start = i;
            while i < bytes.len()
                && !matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n' | b'>')
            {
                i += 1;
            }
            &attr_slice[val_start..i]
        };
        if !name.is_empty() {
            map.entry(name).or_insert_with(|| val.to_string());
        }
    }

    map
}

fn extract_title_tag(html: &str) -> Option<&str> {
    let lower = html.to_ascii_lowercase();
    let bytes = html.as_bytes();
    let mut i = 0usize;
    while let Some(rel) = lower[i..].find("<title") {
        let start = i + rel;
        let after = start + 6;
        if let Some(&next_b) = bytes.get(after)
            && !matches!(next_b, b' ' | b'\t' | b'\r' | b'\n' | b'>')
        {
            i = after;
            continue;
        }
        let open_end = find_tag_end(html, after)?;
        let content_start = open_end + 1;
        let close_rel = lower[content_start..].find("</title>")?;
        return Some(&html[content_start..content_start + close_rel]);
    }
    None
}

pub fn sanitize_extracted_text(raw: &str, max_chars: usize) -> Option<String> {
    let decoded = decode_html_entities(raw);
    let stripped = strip_html_tags(&decoded);
    let mut normalized = String::with_capacity(stripped.len().min(max_chars));
    let mut last_was_ws = true;
    let mut char_count = 0usize;

    for ch in stripped.chars() {
        if ch.is_control() {
            if matches!(ch, '\n' | '\r' | '\t') && !last_was_ws && char_count < max_chars {
                normalized.push(' ');
                last_was_ws = true;
                char_count += 1;
            }
            continue;
        }
        if ch.is_whitespace() {
            if !last_was_ws && char_count < max_chars {
                normalized.push(' ');
                last_was_ws = true;
                char_count += 1;
            }
            continue;
        }
        if char_count >= max_chars {
            break;
        }
        normalized.push(ch);
        last_was_ws = false;
        char_count += 1;
    }

    let trimmed = normalized.trim().to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

fn strip_html_tags(input: &str) -> String {
    let mut current = input.to_string();
    for _ in 0..4 {
        let mut out = String::with_capacity(current.len());
        let mut in_tag = false;
        let mut changed = false;
        for ch in current.chars() {
            match ch {
                '<' => {
                    in_tag = true;
                    changed = true;
                }
                '>' if in_tag => {
                    in_tag = false;
                }
                _ if !in_tag => out.push(ch),
                _ => {}
            }
        }
        current = out;
        if !changed {
            break;
        }
    }
    current.replace(['<', '>'], "")
}

fn decode_html_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'&'
            && let Some(semi_rel) = bytes[i + 1..].iter().take(12).position(|&b| b == b';')
        {
            let entity = &input[i + 1..i + 1 + semi_rel];
            if let Some(decoded) = decode_single_entity(entity) {
                out.push_str(&decoded);
                i += semi_rel + 2;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn decode_single_entity(entity: &str) -> Option<String> {
    match entity {
        "amp" | "AMP" => Some("&".to_string()),
        "lt" | "LT" => Some("<".to_string()),
        "gt" | "GT" => Some(">".to_string()),
        "quot" | "QUOT" => Some("\"".to_string()),
        "apos" => Some("'".to_string()),
        "nbsp" => Some(" ".to_string()),
        "ndash" => Some("\u{2013}".to_string()),
        "mdash" => Some("\u{2014}".to_string()),
        "hellip" => Some("\u{2026}".to_string()),
        _ if entity.starts_with("#x") || entity.starts_with("#X") => {
            let code = u32::from_str_radix(&entity[2..], 16).ok()?;
            char::from_u32(code).filter(|c| !c.is_control()).map(|c| c.to_string())
        }
        _ if entity.starts_with('#') => {
            let code = entity[1..].parse::<u32>().ok()?;
            char::from_u32(code).filter(|c| !c.is_control()).map(|c| c.to_string())
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    use crate::proxy::build_tls_connector;

    #[test]
    fn strips_known_canary_params_and_preserves_normal_params() {
        let raw = "https://example.com/article?id=42&utm_source=newsletter&utm_campaign=leak&fbclid=IwAR123&gclid=abc&mc_eid=deadbeef&mc_cid=1234&ref=mail&trk=1&tracking=yes&yclid=9&msclkid=8&page=2#sec";
        let (cleaned, stripped) = strip_canary_url(raw).unwrap();
        assert_eq!(cleaned, "https://example.com/article?id=42&page=2");
        assert_eq!(
            stripped,
            vec![
                "utm_source",
                "utm_campaign",
                "fbclid",
                "gclid",
                "mc_eid",
                "mc_cid",
                "ref",
                "trk",
                "tracking",
                "yclid",
                "msclkid",
            ]
        );
    }

    #[test]
    fn detects_high_entropy_hex_uuid_and_base64url_canary_tokens_without_false_positives() {
        // High-entropy hex (32 chars), base64url (24 chars), and UUID
        let raw = "https://news.example/story?q=rust&hex_tok=a1b2c3d4e5f60718293a4b5c6d7e8f90&b64_tok=X9kP2mQ7rT4vW8zB3nL5yH1c&uid=550e8400-e29b-41d4-a716-446655440000&slug=hello-world-this-is-a-normal-slug&num=12345678901234567890";
        let (cleaned, stripped) = strip_canary_url(raw).unwrap();
        assert_eq!(
            cleaned,
            "https://news.example/story?q=rust&slug=hello-world-this-is-a-normal-slug&num=12345678901234567890"
        );
        assert_eq!(stripped, vec!["hex_tok", "b64_tok", "uid"]);
    }

    #[test]
    fn rejects_ssrf_private_ips_credentials_bad_schemes_and_onion_or_internal() {
        let cases = [
            ("http://127.0.0.1/admin", UnfurlError::ForbiddenIp),
            ("http://10.0.0.5/secret", UnfurlError::ForbiddenIp),
            ("http://172.16.0.1/internal", UnfurlError::ForbiddenIp),
            ("http://192.168.1.1/", UnfurlError::ForbiddenIp),
            ("http://169.254.169.254/latest/meta-data/", UnfurlError::ForbiddenIp),
            ("http://[::1]/", UnfurlError::ForbiddenIp),
            ("http://[fc00::1]/", UnfurlError::ForbiddenIp),
            ("http://[fe80::1]/", UnfurlError::ForbiddenIp),
            ("http://[::ffff:127.0.0.1]/", UnfurlError::ForbiddenIp),
            ("https://user:pass@example.com/", UnfurlError::CredentialsNotAllowed),
            ("https://example.com@127.0.0.1/", UnfurlError::CredentialsNotAllowed),
            ("http://service.internal/api", UnfurlError::ForbiddenHost),
            ("http://metadata.google.internal/", UnfurlError::ForbiddenHost),
            ("http://localhost/health", UnfurlError::ForbiddenHost),
            ("http://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/", UnfurlError::ForbiddenHost),
            ("ftp://example.com/file", UnfurlError::InvalidUrl("unsupported scheme")),
            ("javascript:alert(1)", UnfurlError::InvalidUrl("missing scheme")),
            ("https://93.184.216.34:22/", UnfurlError::DangerousPort),
        ];

        for (url, expected) in cases {
            assert_eq!(
                parse_http_url(url, false),
                Err(expected),
                "unexpected result for {url}"
            );
        }
    }

    #[test]
    fn extracts_sanitized_og_and_title_metadata_without_html_injection() {
        let base = parse_http_url("https://docs.example.org/blog/post", false).unwrap();
        let html = r#"
        <!doctype html>
        <html>
          <head>
            <!-- <meta property="og:title" content="Commented Trap"> -->
            <script>var x = '<meta property="og:title" content="Script Trap">';</script>
            <title>Fallback &amp; Title</title>
            <meta content="&lt;script&gt;alert(1)&lt;/script&gt;Privacy &amp; Security &mdash; Guide" property="og:title" />
            <meta name="description" content="Plain desc" />
            <meta property="og:description" content="<b>Zero-origin</b> preview with &quot;quotes&quot;." />
            <meta property="og:site_name" content="Elektrine Docs" />
            <meta property="og:image" content="/img/card.png?utm_source=tracker&amp;v=2" />
          </head>
          <body><h1>Hello</h1></body>
        </html>
        "#;

        let meta = extract_html_metadata(html, &base, true, false);
        assert_eq!(
            meta.title.as_deref(),
            Some("alert(1)Privacy & Security \u{2014} Guide")
        );
        assert_eq!(
            meta.description.as_deref(),
            Some("Zero-origin preview with \"quotes\".")
        );
        assert_eq!(meta.site_name.as_deref(), Some("Elektrine Docs"));
        assert_eq!(
            meta.image_url.as_deref(),
            Some("https://docs.example.org/img/card.png?v=2")
        );

        // Rejects javascript: and private-IP og:image URLs
        let xss_html = r#"<meta property="og:image" content="javascript:alert(1)"><title>Safe Title</title>"#;
        let xss_meta = extract_html_metadata(xss_html, &base, true, false);
        assert_eq!(xss_meta.title.as_deref(), Some("Safe Title"));
        assert_eq!(xss_meta.image_url, None);

        let ssrf_img_html = r#"<meta property="og:image" content="http://169.254.169.254/latest/meta-data/">"#;
        let ssrf_meta = extract_html_metadata(ssrf_img_html, &base, true, false);
        assert_eq!(ssrf_meta.image_url, None);
    }

    #[test]
    fn sample_jitter_stays_within_bounds() {
        assert_eq!(sample_jitter_ms((0, 0)), 0);
        assert_eq!(sample_jitter_ms((75, 75)), 75);
        for _ in 0..64 {
            let v = sample_jitter_ms((50, 250));
            assert!((50..=250).contains(&v), "out-of-range jitter: {v}");
        }
    }

    #[tokio::test]
    async fn live_unfurl_sends_uniform_headers_strips_redirect_canaries_and_caps_reads() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            // Hop 1: receives canary-stripped path, redirects with another canary param
            let (mut sock1, _) = listener.accept().await.unwrap();
            let mut buf1 = vec![0u8; 4096];
            let n1 = sock1.read(&mut buf1).await.unwrap();
            let req1 = String::from_utf8_lossy(&buf1[..n1]);
            assert!(req1.starts_with("GET /start?keep=1 HTTP/1.1\r\n"), "req1={req1}");
            assert!(req1.contains(&format!("User-Agent: {UNIFORM_USER_AGENT}\r\n")));
            assert!(req1.contains(&format!("Accept: {UNIFORM_ACCEPT}\r\n")));
            assert!(!req1.to_ascii_lowercase().contains("cookie:"));
            assert!(!req1.to_ascii_lowercase().contains("referer:"));
            assert!(!req1.to_ascii_lowercase().contains("accept-language:"));

            let redir = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port}/final?ok=yes&fbclid=redirTrack&secret_tok=Z9xK4mN8pQ2rT6vW1yB5cD7e\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            sock1.write_all(redir.as_bytes()).await.unwrap();

            // Hop 2: receives stripped final URL and streams > 300 KiB HTML; unfurler caps at 256 KiB
            let (mut sock2, _) = listener.accept().await.unwrap();
            let mut buf2 = vec![0u8; 4096];
            let n2 = sock2.read(&mut buf2).await.unwrap();
            let req2 = String::from_utf8_lossy(&buf2[..n2]);
            assert!(req2.starts_with("GET /final?ok=yes HTTP/1.1\r\n"), "req2={req2}");

            let mut body = String::from(
                "<!doctype html><html><head><title>Bounded Page</title><meta property=\"og:description\" content=\"Clean edge preview\"></head><body>",
            );
            body.push_str(&"x".repeat(320 * 1024));
            body.push_str("</body></html>");
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock2.write_all(head.as_bytes()).await;
            let _ = sock2.write_all(body.as_bytes()).await;
        });

        let tls = build_tls_connector();
        let cfg = UnfurlConfig::default()
            .with_jitter_range_ms(0, 0)
            .with_allow_private_targets_for_test(true);

        let res = unfurl_url(
            &UnfurlRequest {
                url: format!("http://127.0.0.1:{port}/start?keep=1&utm_source=email"),
                strip_canary: true,
            },
            &tls,
            &[],
            "edge-bg-snp1",
            &cfg,
        )
        .await
        .unwrap();

        assert_eq!(res.cleaned_url, format!("http://127.0.0.1:{port}/final?ok=yes"));
        assert_eq!(res.title.as_deref(), Some("Bounded Page"));
        assert_eq!(res.description.as_deref(), Some("Clean edge preview"));
        assert_eq!(res.content_type.as_deref(), Some("text/html"));
        assert_eq!(res.fetched_by_site, "edge-bg-snp1");
        assert!(res.canary_warning);
        assert_eq!(
            res.canary_params_stripped,
            vec!["utm_source", "fbclid", "secret_tok"]
        );
    }

    #[tokio::test]
    async fn enforces_max_two_redirects() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            for hop in 1..=4 {
                if let Ok((mut sock, _)) = listener.accept().await {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port}/hop{hop}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            }
        });

        let tls = build_tls_connector();
        let cfg = UnfurlConfig::default()
            .with_jitter_range_ms(0, 0)
            .with_allow_private_targets_for_test(true);

        let err = unfurl_url(
            &UnfurlRequest {
                url: format!("http://127.0.0.1:{port}/hop0"),
                strip_canary: true,
            },
            &tls,
            &[],
            "edge-test",
            &cfg,
        )
        .await
        .unwrap_err();

        assert_eq!(err, UnfurlError::TooManyRedirects);
    }

    #[tokio::test]
    async fn decodes_bounded_chunked_html_and_blocks_redirect_to_onion() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            // Connection 1: chunked response
            let (mut s1, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = s1.read(&mut buf).await;
            let chunk1 = "<head><title>Chunked Edge</title>";
            let chunk2 = "<meta property=\"og:site_name\" content=\"ChunkSite\"></head>";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                chunk1.len(),
                chunk1,
                chunk2.len(),
                chunk2
            );
            let _ = s1.write_all(resp.as_bytes()).await;

            // Connection 2: redirect to .onion (must be blocked even when allow_private is true)
            let (mut s2, _) = listener.accept().await.unwrap();
            let _ = s2.read(&mut buf).await;
            let redir = "HTTP/1.1 302 Found\r\nLocation: http://exampleonionaddr.onion/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = s2.write_all(redir.as_bytes()).await;
        });

        let tls = build_tls_connector();
        let cfg = UnfurlConfig::default()
            .with_jitter_range_ms(0, 0)
            .with_allow_private_targets_for_test(true);

        let ok = unfurl_url(
            &UnfurlRequest {
                url: format!("http://127.0.0.1:{port}/chunked"),
                strip_canary: true,
            },
            &tls,
            &[],
            "edge-chunk",
            &cfg,
        )
        .await
        .unwrap();
        assert_eq!(ok.title.as_deref(), Some("Chunked Edge"));
        assert_eq!(ok.site_name.as_deref(), Some("ChunkSite"));

        let err = unfurl_url(
            &UnfurlRequest {
                url: format!("http://127.0.0.1:{port}/to-onion"),
                strip_canary: true,
            },
            &tls,
            &[],
            "edge-chunk",
            &cfg,
        )
        .await
        .unwrap_err();
        assert_eq!(err, UnfurlError::ForbiddenHost);
    }

    #[test]
    fn decode_chunked_prefix_handles_usize_max_chunk_size_without_overflow() {
        let out = decode_chunked_prefix(b"ffffffffffffffff\r\nhello\r\n0\r\n\r\n", 1024);
        assert_eq!(out, b"hello\r\n0\r\n\r\n");
        let capped = decode_chunked_prefix(b"ffffffffffffffff\r\nhello world", 5);
        assert_eq!(capped, b"hello");
        assert!(decode_chunked_prefix(b"+5\r\nhello\r\n0\r\n\r\n", 1024).is_empty());
    }

    #[test]
    fn detects_bot_challenge_interstitials_and_builds_safe_head_only_preview_html() {
        let base = parse_http_url("https://elektrine.com/post/1", false).unwrap();
        let atomine_html = r#"<!doctype html><html data-gate-state="working"><head><title>Security Check</title></head><body><form action="/__atomine_edge/verify"></form></body></html>"#;
        let atomine_meta = extract_html_metadata(atomine_html, &base, true, false);
        assert!(is_bot_challenge_html(atomine_html, &atomine_meta));

        let cf_html = r#"<!doctype html><html><head><title>Just a moment...</title></head><body><script>window._cf_chl_opt={};</script></body></html>"#;
        let cf_meta = extract_html_metadata(cf_html, &base, true, false);
        assert!(is_bot_challenge_html(cf_html, &cf_meta));

        let page_html = r#"<!doctype html><html><head>
            <title>Alice &amp; Bob &lt;Post&gt;</title>
            <meta property="og:title" content="Alice's Post">
            <meta property="og:description" content="Hello from Elektrine">
            <meta property="og:image" content="https://elektrine.com/uploads/pic.webp">
            <meta name="twitter:card" content="summary_large_image">
            <meta name="csrf-token" content="secret-csrf-should-drop">
            <link rel="icon" href="/favicon.svg" type="image/svg+xml">
            <link rel="stylesheet" href="/assets/app.css">
            <link rel="canonical" href="javascript:alert(1)">
            <script>alert("xss")</script>
        </head><body><h1>Private body should never leak</h1></body></html>"#;
        let page_meta = extract_html_metadata(page_html, &base, true, false);
        assert!(!is_bot_challenge_html(page_html, &page_meta));

        let head_only = build_link_preview_head_html(page_html);
        assert!(head_only.contains("<title>Alice &amp; Bob &lt;Post&gt;</title>"));
        assert!(head_only.contains("property=\"og:title\" content=\"Alice&#39;s Post\""));
        assert!(head_only.contains("property=\"og:description\" content=\"Hello from Elektrine\""));
        assert!(head_only.contains("property=\"og:image\" content=\"https://elektrine.com/uploads/pic.webp\""));
        assert!(head_only.contains("name=\"twitter:card\" content=\"summary_large_image\""));
        assert!(head_only.contains("<link rel=\"icon\" href=\"/favicon.svg\" type=\"image/svg+xml\">"));
        assert!(!head_only.contains("secret-csrf-should-drop"));
        assert!(!head_only.contains("Private body should never leak"));
        assert!(!head_only.contains("javascript:alert(1)"));
        assert!(!head_only.contains("alert(\"xss\")"));
        assert!(!head_only.contains("app.css"));
    }

    #[test]
    fn high13_unfurl_response_head_rejects_bare_lf_bare_cr_and_framing_desync() {
        let ok = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 5\r\n\r\n";
        let (status, chunked, cl, _) = parse_strict_unfurl_response_head(ok).unwrap();
        assert_eq!(status, 200);
        assert!(!chunked);
        assert_eq!(cl, Some(5));

        let lf_lf_desync = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\n\nX-Smuggled: 1\r\n\r\n";
        assert!(parse_strict_unfurl_response_head(lf_lf_desync).is_err());

        let bare_lf = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\nContent-Length: 5\r\n\r\n";
        assert!(parse_strict_unfurl_response_head(bare_lf).is_err());

        let bare_cr = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\rContent-Length: 5\r\n\r\n";
        assert!(parse_strict_unfurl_response_head(bare_cr).is_err());

        let trailing = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nTRAILING";
        assert!(parse_strict_unfurl_response_head(trailing).is_err());
    }
}
