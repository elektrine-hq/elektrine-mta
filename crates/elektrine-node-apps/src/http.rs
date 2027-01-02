use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use data_encoding::HEXLOWER;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;

pub const MAX_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
pub const IO_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_CONCURRENT_CONNECTIONS: usize = 256;
const MAX_ADMIN_REPLAY_NONCES: usize = 4096;

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

impl HttpRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }

    pub fn query_param(&self, key: &str) -> Option<String> {
        for pair in self.query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = match pair.split_once('=') {
                Some((k, v)) => (k, v),
                None => (pair, ""),
            };
            if percent_decode(k) == key {
                return Some(percent_decode(v));
            }
        }
        None
    }

    pub fn bearer_token(&self) -> Option<&str> {
        let auth = self.header("authorization")?;
        let rest = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))?;
        let trimmed = rest.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        }
    }
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub content_type: String,
    pub extra_headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn json(status: u16, value: &serde_json::Value) -> Self {
        let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
        Self {
            status,
            content_type: "application/json; charset=utf-8".to_string(),
            extra_headers: vec![],
            body,
        }
    }

    pub fn activity_json(status: u16, value: &serde_json::Value) -> Self {
        let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
        Self {
            status,
            content_type: "application/activity+json; charset=utf-8".to_string(),
            extra_headers: vec![],
            body,
        }
    }

    pub fn html(status: u16, html: String, csp: &str) -> Self {
        Self {
            status,
            content_type: "text/html; charset=utf-8".to_string(),
            extra_headers: vec![("Content-Security-Policy".to_string(), csp.to_string())],
            body: html.into_bytes(),
        }
    }

    pub fn css(status: u16, css: String) -> Self {
        Self {
            status,
            content_type: "text/css; charset=utf-8".to_string(),
            extra_headers: vec![("Cache-Control".to_string(), "public, max-age=60".to_string())],
            body: css.into_bytes(),
        }
    }

    pub fn text(status: u16, content_type: &str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            content_type: content_type.to_string(),
            extra_headers: vec![],
            body: body.into(),
        }
    }

    pub fn redirect(status: u16, location: impl Into<String>) -> Self {
        Self {
            status,
            content_type: "text/plain; charset=utf-8".to_string(),
            extra_headers: vec![
                ("Location".to_string(), location.into()),
                ("Cache-Control".to_string(), "no-store".to_string()),
            ],
            body: Vec::new(),
        }
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.extra_headers.push((name.into(), value.into()));
        self
    }
}

pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "OK",
    }
}

pub async fn serve<F, Fut>(listen_addr: SocketAddr, handler: F) -> Result<(), String>
where
    F: Fn(HttpRequest) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = HttpResponse> + Send + 'static,
{
    serve_with_ws(listen_addr, handler, |_, _| async {}).await
}

pub async fn serve_with_ws<F, Fut, W, WFut>(
    listen_addr: SocketAddr,
    handler: F,
    ws_handler: W,
) -> Result<(), String>
where
    F: Fn(HttpRequest) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = HttpResponse> + Send + 'static,
    W: Fn(HttpRequest, TcpStream) -> WFut + Send + Sync + 'static,
    WFut: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind(listen_addr)
        .await
        .map_err(|e| format!("failed to bind {listen_addr}: {e}"))?;
    let handler = Arc::new(handler);
    let ws_handler = Arc::new(ws_handler);
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));

    loop {
        let (mut stream, _) = match listener.accept().await {
            Ok(pair) => pair,
            Err(e) => match e.kind() {
                std::io::ErrorKind::Interrupted
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::WouldBlock => continue,
                _ => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
        };
        let Ok(permit) = semaphore.clone().try_acquire_owned() else {
            let resp = HttpResponse::json(
                503,
                &serde_json::json!({"ok": false, "error": "server_busy"}),
            );
            let _ = timeout(Duration::from_secs(1), write_http_response(&mut stream, &resp)).await;
            continue;
        };
        let handler = Arc::clone(&handler);
        let ws_handler = Arc::clone(&ws_handler);
        tokio::spawn(async move {
            let _permit = permit;
            let _ = handle_connection(stream, handler, ws_handler).await;
        });
    }
}

async fn handle_connection<F, Fut, W, WFut>(
    mut stream: TcpStream,
    handler: Arc<F>,
    ws_handler: Arc<W>,
) -> Result<(), String>
where
    F: Fn(HttpRequest) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = HttpResponse> + Send + 'static,
    W: Fn(HttpRequest, TcpStream) -> WFut + Send + Sync + 'static,
    WFut: Future<Output = ()> + Send + 'static,
{
    let req = match timeout(IO_TIMEOUT, read_http_request(&mut stream)).await {
        Ok(Ok(req)) => req,
        Ok(Err(status)) => {
            let resp = HttpResponse::json(status, &serde_json::json!({"ok": false}));
            let _ = write_http_response(&mut stream, &resp).await;
            return Ok(());
        }
        Err(_) => return Ok(()),
    };

    let is_ws = req
        .header("upgrade")
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
        && req.header("sec-websocket-key").is_some();

    if is_ws {
        ws_handler(req, stream).await;
        return Ok(());
    }

    let resp = handler(req).await;
    let _ = timeout(IO_TIMEOUT, write_http_response(&mut stream, &resp)).await;
    Ok(())
}

const SINGLETON_SECURITY_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "authorization",
    "proxy-authorization",
    "signature",
    "signature-input",
    "digest",
    "content-digest",
    "date",
    "x-elektrine-timestamp",
    "x-elektrine-nonce",
    "x-elektrine-signature",
    "x-arblarg-domain",
    "x-arblarg-key-id",
    "x-arblarg-timestamp",
    "x-arblarg-content-digest",
    "x-arblarg-request-id",
    "x-arblarg-signature",
];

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

fn parse_http_request_head(
    head_bytes: &[u8],
) -> Result<(String, String, String, HashMap<String, String>), u16> {
    if has_bare_cr_or_lf(head_bytes) {
        return Err(400);
    }
    let mut raw_headers = [httparse::EMPTY_HEADER; 64];
    let mut parsed = httparse::Request::new(&mut raw_headers);
    match parsed.parse(head_bytes) {
        Ok(httparse::Status::Complete(parsed_len)) if parsed_len == head_bytes.len() => {}
        _ => return Err(400),
    }

    let method = parsed.method.ok_or(400u16)?.to_ascii_uppercase();
    let raw_target = parsed.path.ok_or(400u16)?;
    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (raw_target.to_string(), String::new()),
    };

    let mut headers: HashMap<String, String> = HashMap::new();
    for h in parsed.headers.iter() {
        let key = h.name.to_ascii_lowercase();
        let val = String::from_utf8_lossy(h.value).trim().to_string();
        if let Some(existing) = headers.get_mut(&key) {
            if SINGLETON_SECURITY_HEADERS.contains(&key.as_str()) {
                return Err(400);
            }
            if key == "cookie" {
                existing.push_str("; ");
            } else {
                existing.push_str(", ");
            }
            existing.push_str(&val);
        } else {
            headers.insert(key, val);
        }
    }

    Ok((method, path, query, headers))
}

async fn read_http_request(stream: &mut TcpStream) -> Result<HttpRequest, u16> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];

    let header_end = loop {
        let n = stream.read(&mut tmp).await.map_err(|_| 400u16)?;
        if n == 0 {
            return Err(400);
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(413);
        }
    };

    let (method, path, query, headers) = parse_http_request_head(&buf[..header_end])?;

    let is_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let content_length = match headers.get("content-length") {
        Some(raw) => {
            if is_chunked {
                // Reject ambiguous Transfer-Encoding + Content-Length (RFC 9112 smuggling defense).
                return Err(400);
            }
            let trimmed = raw.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(400);
            }
            let parsed_len = trimmed.parse::<usize>().map_err(|_| 400u16)?;
            if parsed_len > MAX_BODY_BYTES {
                return Err(413);
            }
            Some(parsed_len)
        }
        None => None,
    };

    let body = if is_chunked {
        read_chunked_request_body(stream, &buf[header_end..], MAX_BODY_BYTES).await?
    } else if let Some(expected_len) = content_length {
        let mut body = buf[header_end..].to_vec();
        while body.len() < expected_len {
            let remaining = expected_len - body.len();
            let chunk = remaining.min(tmp.len());
            let n = stream.read(&mut tmp[..chunk]).await.map_err(|_| 400u16)?;
            if n == 0 {
                return Err(400);
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(expected_len);
        body
    } else {
        Vec::new()
    };

    Ok(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
    })
}

async fn read_chunked_request_body<R: tokio::io::AsyncRead + Unpin>(
    stream: &mut R,
    initial: &[u8],
    max_body_bytes: usize,
) -> Result<Vec<u8>, u16> {
    let mut raw = initial.to_vec();
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut tmp = [0u8; 4096];
    let max_wire_bytes = max_body_bytes.saturating_add(64 * 1024);

    loop {
        // Ensure we have a chunk-size line ending in CRLF.
        let line_end = loop {
            if let Some(rel) = raw[pos..].windows(2).position(|w| w == b"\r\n") {
                break pos + rel;
            }
            if raw.len().saturating_sub(pos) > 4096 {
                return Err(400);
            }
            let n = stream.read(&mut tmp).await.map_err(|_| 400u16)?;
            if n == 0 {
                return Err(400);
            }
            raw.extend_from_slice(&tmp[..n]);
            if raw.len() > max_wire_bytes {
                return Err(413);
            }
        };

        let size_line = std::str::from_utf8(&raw[pos..line_end]).map_err(|_| 400u16)?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(400);
        }
        let chunk_len = usize::from_str_radix(size_hex, 16).map_err(|_| 400u16)?;
        pos = line_end + 2;

        if chunk_len == 0 {
            // Drain optional trailer section ending with CRLF (or immediate CRLF if no trailers).
            loop {
                if raw.len() >= pos + 2 && &raw[pos..pos + 2] == b"\r\n" {
                    return Ok(out);
                }
                if let Some(rel) = raw[pos..].windows(4).position(|w| w == b"\r\n\r\n") {
                    let _ = rel;
                    return Ok(out);
                }
                if raw.len().saturating_sub(pos) > MAX_HEADER_BYTES {
                    return Err(400);
                }
                let n = stream.read(&mut tmp).await.map_err(|_| 400u16)?;
                if n == 0 {
                    // Some proxies close cleanly right after "0\r\n\r\n"; if bytes were missing, reject.
                    return Err(400);
                }
                raw.extend_from_slice(&tmp[..n]);
            }
        }

        if chunk_len > max_body_bytes || out.len().saturating_add(chunk_len) > max_body_bytes {
            return Err(413);
        }

        let needed_end = pos
            .checked_add(chunk_len)
            .and_then(|v| v.checked_add(2))
            .ok_or(400u16)?;
        while raw.len() < needed_end {
            let n = stream.read(&mut tmp).await.map_err(|_| 400u16)?;
            if n == 0 {
                return Err(400);
            }
            raw.extend_from_slice(&tmp[..n]);
            if raw.len() > max_wire_bytes {
                return Err(413);
            }
        }

        if &raw[pos + chunk_len..needed_end] != b"\r\n" {
            return Err(400);
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos = needed_end;

        // Compact consumed prefix so large multi-chunk bodies don't grow `raw` unboundedly.
        if pos > 16 * 1024 {
            raw.drain(..pos);
            pos = 0;
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

async fn write_http_response(stream: &mut TcpStream, resp: &HttpResponse) -> Result<(), String> {
    let safe_ct = if resp.content_type.contains('\r')
        || resp.content_type.contains('\n')
        || resp.content_type.trim().is_empty()
    {
        "application/octet-stream"
    } else {
        resp.content_type.as_str()
    };
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n",
        resp.status,
        reason_phrase(resp.status),
        safe_ct,
        resp.body.len()
    );
    for (k, v) in &resp.extra_headers {
        if !k.contains('\r') && !k.contains('\n') && !v.contains('\r') && !v.contains('\n') {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    head.push_str("\r\n");

    stream
        .write_all(head.as_bytes())
        .await
        .map_err(|e| format!("write head: {e}"))?;
    stream
        .write_all(&resp.body)
        .await
        .map_err(|e| format!("write body: {e}"))?;
    stream.flush().await.map_err(|e| format!("flush: {e}"))?;
    Ok(())
}

pub const MAX_ADMIN_HMAC_SKEW_SECS: i64 = 300;

#[derive(Debug, Default)]
pub struct AdminReplayCache {
    seen: HashMap<String, i64>,
}

impl AdminReplayCache {
    pub fn check_and_insert(&mut self, nonce: &str, now_unix: i64) -> bool {
        self.seen
            .retain(|_, ts| now_unix.abs_diff(*ts) <= MAX_ADMIN_HMAC_SKEW_SECS as u64);
        if self.seen.contains_key(nonce) {
            return false;
        }
        if self.seen.len() >= MAX_ADMIN_REPLAY_NONCES {
            return false;
        }
        self.seen.insert(nonce.to_string(), now_unix);
        true
    }
}

fn global_admin_replay_cache() -> &'static Mutex<AdminReplayCache> {
    static CACHE: OnceLock<Mutex<AdminReplayCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(AdminReplayCache::default()))
}

/// Computes lowercase hex `HMAC-SHA256` binding `METHOD`, `path`, `timestamp`,
/// optional `nonce`, and raw `body`.
pub fn compute_admin_hmac_hex(
    token: &str,
    method: &str,
    path: &str,
    timestamp: i64,
    nonce: Option<&str>,
    body: &[u8],
) -> Option<String> {
    let mut mac = Hmac::<Sha256>::new_from_slice(token.as_bytes()).ok()?;
    mac.update(method.to_ascii_uppercase().as_bytes());
    mac.update(b"\n");
    mac.update(path.as_bytes());
    mac.update(b"\n");
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b"\n");
    if let Some(n) = nonce {
        mac.update(n.as_bytes());
        mac.update(b"\n");
    }
    mac.update(body);
    Some(HEXLOWER.encode(&mac.finalize().into_bytes()))
}

/// Verifies constant-time bearer auth plus `X-Elektrine-Timestamp` (+/- 300s),
/// mandatory `X-Elektrine-Nonce` (with fail-closed replay protection), and
/// `X-Elektrine-Signature` bound to `METHOD`, `path` (including `?query` when
/// non-empty), `ts`, `nonce`, and raw `body`.
pub fn verify_signed_admin_request(admin_token: &str, req: &HttpRequest, now_unix: i64) -> bool {
    verify_signed_admin_request_with_cache(admin_token, req, now_unix, None)
}

pub fn verify_signed_admin_request_with_cache(
    admin_token: &str,
    req: &HttpRequest,
    now_unix: i64,
    replay_cache: Option<&Mutex<AdminReplayCache>>,
) -> bool {
    if admin_token.is_empty() {
        return false;
    }
    let Some(tok) = req.bearer_token() else {
        return false;
    };
    if tok.len() != admin_token.len() || !bool::from(tok.as_bytes().ct_eq(admin_token.as_bytes())) {
        return false;
    }
    let Some(ts_str) = req.header("x-elektrine-timestamp") else {
        return false;
    };
    let Ok(ts) = ts_str.trim().parse::<i64>() else {
        return false;
    };
    if now_unix.abs_diff(ts) > MAX_ADMIN_HMAC_SKEW_SECS as u64 {
        return false;
    }
    let Some(raw_nonce) = req.header("x-elektrine-nonce") else {
        return false;
    };
    let nonce = raw_nonce.trim();
    if nonce.len() < 8
        || nonce.len() > 128
        || !nonce.bytes().all(|b| b.is_ascii_graphic())
    {
        return false;
    }
    let Some(sig_hex) = req.header("x-elektrine-signature") else {
        return false;
    };
    let sig_clean = sig_hex.trim().to_ascii_lowercase();
    let Ok(sig_bytes) = HEXLOWER.decode(sig_clean.as_bytes()) else {
        return false;
    };
    if sig_bytes.len() != 32 {
        return false;
    }
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(admin_token.as_bytes()) else {
        return false;
    };
    let canonical_path: std::borrow::Cow<'_, str> = if req.query.is_empty() {
        std::borrow::Cow::Borrowed(req.path.as_str())
    } else {
        std::borrow::Cow::Owned(format!("{}?{}", req.path, req.query))
    };
    mac.update(req.method.to_ascii_uppercase().as_bytes());
    mac.update(b"\n");
    mac.update(canonical_path.as_bytes());
    mac.update(b"\n");
    mac.update(ts.to_string().as_bytes());
    mac.update(b"\n");
    mac.update(nonce.as_bytes());
    mac.update(b"\n");
    mac.update(&req.body);
    if mac.verify_slice(&sig_bytes).is_err() {
        return false;
    }
    if let Some(cache_lock) = replay_cache {
        let mut cache = cache_lock.lock().unwrap_or_else(|e| e.into_inner());
        if !cache.check_and_insert(nonce, now_unix) {
            return false;
        }
    }
    true
}

pub fn verify_signed_admin_request_now(admin_token: &str, req: &HttpRequest) -> bool {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    verify_signed_admin_request_with_cache(
        admin_token,
        req,
        now,
        Some(global_admin_replay_cache()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signed_req_with_query(
        token: &str,
        ts: i64,
        nonce: Option<&str>,
        query: &str,
        body: &[u8],
    ) -> HttpRequest {
        let canonical_path = if query.is_empty() {
            "/api/admin/theme".to_string()
        } else {
            format!("/api/admin/theme?{query}")
        };
        let sig = compute_admin_hmac_hex(token, "POST", &canonical_path, ts, nonce, body).unwrap();
        let mut headers = HashMap::new();
        headers.insert("authorization".to_string(), format!("Bearer {token}"));
        headers.insert("x-elektrine-timestamp".to_string(), ts.to_string());
        if let Some(n) = nonce {
            headers.insert("x-elektrine-nonce".to_string(), n.to_string());
        }
        headers.insert("x-elektrine-signature".to_string(), sig);
        HttpRequest {
            method: "POST".to_string(),
            path: "/api/admin/theme".to_string(),
            query: query.to_string(),
            headers,
            body: body.to_vec(),
        }
    }

    fn signed_req(token: &str, ts: i64, nonce: Option<&str>, body: &[u8]) -> HttpRequest {
        signed_req_with_query(token, ts, nonce, "", body)
    }

    #[test]
    fn verify_signed_admin_request_enforces_hmac_freshness_binding_and_nonce_replay() {
        let tok = "admin_secret_tok";
        let now = 1_770_000_000i64;
        let body = br##"{"preset":"obsidian","accent":"#ff6a24"}"##;
        let default_nonce = Some("nonce-default-1234");

        let ok_req = signed_req(tok, now - 10, default_nonce, body);
        assert!(verify_signed_admin_request(tok, &ok_req, now));

        // L04: Missing X-Elektrine-Nonce MUST be rejected even with a valid signature.
        let no_nonce_req = signed_req(tok, now, None, body);
        assert!(!verify_signed_admin_request(tok, &no_nonce_req, now));

        // L04: Query string is bound into the HMAC canonical path; matching query succeeds,
        // while tampering or appending an unsigned query is rejected.
        let ok_query_req = signed_req_with_query(tok, now, Some("nonce-query-1234"), "limit=10", body);
        assert!(verify_signed_admin_request(tok, &ok_query_req, now));
        let mut tampered_query = ok_query_req.clone();
        tampered_query.query = "limit=999".to_string();
        assert!(!verify_signed_admin_request(tok, &tampered_query, now));
        let mut injected_query = ok_req.clone();
        injected_query.query = "force=1".to_string();
        assert!(!verify_signed_admin_request(tok, &injected_query, now));

        // C5: i64::MIN timestamp rejected cleanly without overflow panic.
        let min_ts_req = signed_req(tok, i64::MIN, default_nonce, body);
        assert!(!verify_signed_admin_request(tok, &min_ts_req, now));

        // Stale timestamp (> 300s) rejected.
        let stale_req = signed_req(tok, now - 301, default_nonce, body);
        assert!(!verify_signed_admin_request(tok, &stale_req, now));

        // Future timestamp (> 300s) rejected.
        let future_req = signed_req(tok, now + 301, default_nonce, body);
        assert!(!verify_signed_admin_request(tok, &future_req, now));

        // M14: Cross-endpoint or cross-method replay rejected.
        let mut wrong_path = signed_req(tok, now, default_nonce, body);
        wrong_path.path = "/_arblarg/api/admin/theme".to_string();
        assert!(!verify_signed_admin_request(tok, &wrong_path, now));

        let mut wrong_method = signed_req(tok, now, default_nonce, body);
        wrong_method.method = "PUT".to_string();
        assert!(!verify_signed_admin_request(tok, &wrong_method, now));

        // M14: Nonce replay rejected (fail-closed).
        let cache = Mutex::new(AdminReplayCache::default());
        let nonce_req = signed_req(tok, now, Some("nonce-12345678"), body);
        assert!(verify_signed_admin_request_with_cache(
            tok,
            &nonce_req,
            now,
            Some(&cache)
        ));
        assert!(!verify_signed_admin_request_with_cache(
            tok,
            &nonce_req,
            now,
            Some(&cache)
        ));

        // Tampered body rejected.
        let mut tampered = signed_req(tok, now, default_nonce, body);
        tampered.body = br#"{"preset":"brutalist"}"#.to_vec();
        assert!(!verify_signed_admin_request(tok, &tampered, now));

        // Missing signature header rejected even with valid bearer token.
        let mut bearer_only = signed_req(tok, now, default_nonce, body);
        bearer_only.headers.remove("x-elektrine-signature");
        assert!(!verify_signed_admin_request(tok, &bearer_only, now));

        // Wrong token rejected.
        assert!(!verify_signed_admin_request("wrong_tok", &ok_req, now));
    }

    #[tokio::test]
    async fn read_chunked_request_body_decodes_valid_and_rejects_oversize_or_malformed() {
        let wire = b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let mut cursor = std::io::Cursor::new(&wire[5..]);
        let decoded = read_chunked_request_body(&mut cursor, &wire[..5], 1024)
            .await
            .unwrap();
        assert_eq!(decoded, b"hello world");

        // Trailers are cleanly consumed.
        let with_trailer = b"4\r\ntest\r\n0\r\nX-Trailer: ok\r\n\r\n";
        let mut empty = std::io::Cursor::new(&[][..]);
        let decoded2 = read_chunked_request_body(&mut empty, with_trailer, 1024)
            .await
            .unwrap();
        assert_eq!(decoded2, b"test");

        // Oversize chunk returns 413.
        let big = b"100\r\nabc";
        let mut empty2 = std::io::Cursor::new(&[][..]);
        assert_eq!(
            read_chunked_request_body(&mut empty2, big, 16).await,
            Err(413)
        );

        // Malformed hex size returns 400.
        let bad = b"zzzz\r\nabc\r\n0\r\n\r\n";
        let mut empty3 = std::io::Cursor::new(&[][..]);
        assert_eq!(
            read_chunked_request_body(&mut empty3, bad, 1024).await,
            Err(400)
        );
    }

    #[test]
    fn rejects_duplicate_security_sensitive_headers_and_combines_list_headers() {
        for dup_hdr in [
            "Host: a.example\r\nHost: b.example",
            "Content-Length: 5\r\nContent-Length: 10",
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: identity",
            "Authorization: Bearer a\r\nAuthorization: Bearer b",
            "Signature: keyId=\"a\"\r\nSignature: keyId=\"b\"",
            "Digest: SHA-256=aaa\r\nDigest: SHA-256=bbb",
            "Date: Mon, 01 Jan 2026 00:00:00 GMT\r\nDate: Tue, 02 Jan 2026 00:00:00 GMT",
            "X-Elektrine-Signature: aaa\r\nX-Elektrine-Signature: bbb",
            "X-Arblarg-Domain: a.example\r\nX-Arblarg-Domain: b.example",
        ] {
            let raw = format!("POST /inbox HTTP/1.1\r\n{dup_hdr}\r\n\r\n");
            assert_eq!(
                parse_http_request_head(raw.as_bytes()),
                Err(400),
                "duplicate header must be rejected with 400: {dup_hdr}"
            );
        }

        // Non-singleton headers are combined per RFC 9110 rather than silently overwritten.
        let ok_raw = b"GET /users/alice HTTP/1.1\r\nHost: pds.example\r\nAccept: application/activity+json\r\nAccept: application/json\r\nCookie: a=1\r\nCookie: b=2\r\n\r\n";
        let (_, _, _, hdrs) = parse_http_request_head(ok_raw).unwrap();
        assert_eq!(
            hdrs.get("accept").map(String::as_str),
            Some("application/activity+json, application/json")
        );
        assert_eq!(hdrs.get("cookie").map(String::as_str), Some("a=1; b=2"));
    }

    #[test]
    fn high13_rejects_bare_lf_bare_cr_and_head_framing_desync() {
        // Bare LF-LF terminator before CRLF-CRLF causes httparse to stop early (parsed_len < header_end).
        let desync = b"GET / HTTP/1.1\r\nHost: pds.example\n\nSMUGGLED: yes\r\n\r\n";
        assert_eq!(parse_http_request_head(desync), Err(400));

        // Bare LF inside header section violates RFC 9112 section 2.2.
        let bare_lf = b"GET / HTTP/1.1\r\nHost: pds.example\nX-Test: 1\r\n\r\n";
        assert_eq!(parse_http_request_head(bare_lf), Err(400));

        // Bare CR inside header section violates RFC 9112 section 2.2.
        let bare_cr = b"GET / HTTP/1.1\r\nHost: pds.example\rX-Test: 1\r\n\r\n";
        assert_eq!(parse_http_request_head(bare_cr), Err(400));

        // Trailing bytes after CRLF-CRLF inside head_bytes slice must fail parsed_len == head_bytes.len().
        let trailing = b"GET / HTTP/1.1\r\nHost: pds.example\r\n\r\nEXTRA";
        assert_eq!(parse_http_request_head(trailing), Err(400));
    }
}
