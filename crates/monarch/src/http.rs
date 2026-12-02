use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use elektrine_core::zeroize_with_fence;
use serde_json::{Value as JsonValue, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

use crate::oracle::{MonarchBlindOracleConfig, MonarchOracleState};

pub const HTTP_IDLE_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(65);
pub const HTTP_REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(60);
pub const MAX_HTTP_HEAD_BYTES: usize = 16 * 1024;
pub const MAX_HTTP_HEADERS: usize = 64;
pub const MAX_ORACLE_HTTP_BODY_BYTES: usize = 64 * 1024;
const MAX_HTTP_CONCURRENT_CONNECTIONS: usize = 256;
const MAX_HTTP_REJECT_WRITERS: usize = 64;

pub struct ParsedHttpHead {
    pub method: String,
    pub raw_target: String,
    pub content_length: usize,
    pub client_wants_close: bool,
    pub api_key_hdr: Option<Zeroizing<String>>,
}

pub enum HttpHeadOutcome {
    EofOrTimeout,
    HeadTooLargeOrTooMany,
    InvalidFraming,
    Parsed(ParsedHttpHead),
}

pub async fn read_bounded_http_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<Option<usize>> {
    out.clear();
    loop {
        let avail = reader.fill_buf().await?;
        if avail.is_empty() {
            return Ok(Some(out.len()));
        }
        if let Some(nl_pos) = avail.iter().position(|&b| b == b'\n') {
            let take_len = nl_pos + 1;
            if out.len() + take_len > max_bytes {
                reader.consume(take_len);
                return Ok(None);
            }
            out.extend_from_slice(&avail[..take_len]);
            reader.consume(take_len);
            return Ok(Some(out.len()));
        }
        let avail_len = avail.len();
        if out.len() + avail_len > max_bytes {
            return Ok(None);
        }
        out.extend_from_slice(avail);
        reader.consume(avail_len);
    }
}

pub async fn read_http_head<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    req_line_bytes: &mut Vec<u8>,
    line_bytes: &mut Zeroizing<Vec<u8>>,
    head_buf: &mut Zeroizing<Vec<u8>>,
) -> io::Result<HttpHeadOutcome> {
    head_buf.clear();
    let req_read = loop {
        match tokio::time::timeout(
            HTTP_IDLE_KEEPALIVE_TIMEOUT,
            read_bounded_http_line(reader, req_line_bytes, MAX_HTTP_HEAD_BYTES),
        )
        .await
        {
            Ok(Ok(Some(0))) => return Ok(HttpHeadOutcome::EofOrTimeout),
            Ok(Ok(Some(n))) => {
                if req_line_bytes.as_slice() == b"\r\n" || req_line_bytes.as_slice() == b"\n" {
                    zeroize_with_fence(req_line_bytes);
                    continue;
                }
                break n;
            }
            Ok(Ok(None)) => {
                zeroize_with_fence(req_line_bytes);
                return Ok(HttpHeadOutcome::HeadTooLargeOrTooMany);
            }
            Ok(Err(e)) => return Err(e),
            Err(_) => return Ok(HttpHeadOutcome::EofOrTimeout),
        }
    };

    head_buf.extend_from_slice(req_line_bytes);
    zeroize_with_fence(req_line_bytes);

    let mut total_head_bytes = req_read;
    let mut header_count = 0usize;

    enum ReadHdr {
        Ok,
        HeadTooLargeOrTooMany,
        EofOrTimeout,
    }

    let hdr_status = tokio::time::timeout(HTTP_REQUEST_READ_TIMEOUT, async {
        loop {
            let remaining_budget = MAX_HTTP_HEAD_BYTES.saturating_sub(total_head_bytes);
            if remaining_budget == 0 {
                return Ok::<ReadHdr, io::Error>(ReadHdr::HeadTooLargeOrTooMany);
            }
            let Some(bytes) = read_bounded_http_line(reader, line_bytes, remaining_budget).await?
            else {
                zeroize_with_fence(&mut **line_bytes);
                return Ok(ReadHdr::HeadTooLargeOrTooMany);
            };
            total_head_bytes += bytes;

            if bytes == 0 {
                zeroize_with_fence(&mut **line_bytes);
                return Ok(ReadHdr::EofOrTimeout);
            }
            head_buf.extend_from_slice(line_bytes);
            let is_blank = line_bytes.as_slice() == b"\r\n" || line_bytes.as_slice() == b"\n";
            zeroize_with_fence(&mut **line_bytes);
            if is_blank {
                return Ok(ReadHdr::Ok);
            }

            header_count += 1;
            if header_count > MAX_HTTP_HEADERS {
                return Ok(ReadHdr::HeadTooLargeOrTooMany);
            }
        }
    })
    .await;

    match hdr_status {
        Ok(Ok(ReadHdr::Ok)) => {}
        Ok(Ok(ReadHdr::HeadTooLargeOrTooMany)) => {
            zeroize_with_fence(&mut **head_buf);
            return Ok(HttpHeadOutcome::HeadTooLargeOrTooMany);
        }
        Ok(Err(e)) => {
            zeroize_with_fence(&mut **head_buf);
            return Err(e);
        }
        _ => {
            zeroize_with_fence(&mut **head_buf);
            return Ok(HttpHeadOutcome::EofOrTimeout);
        }
    }

    let mut hdr_slots = [httparse::EMPTY_HEADER; MAX_HTTP_HEADERS];
    let mut req = httparse::Request::new(&mut hdr_slots);
    let parsed = match req.parse(head_buf) {
        Ok(httparse::Status::Complete(_)) => {
            let method = req.method.unwrap_or("").to_ascii_uppercase();
            let raw_target = req.path.unwrap_or("/").to_string();
            let mut content_length = 0usize;
            let mut saw_content_length = false;
            let mut client_wants_close = req.version == Some(0);
            let mut api_key_hdr: Option<Zeroizing<String>> = None;
            let mut framing_ok = true;

            for hdr in req.headers {
                let name = hdr.name.trim();
                let Ok(val_raw) = std::str::from_utf8(hdr.value) else {
                    framing_ok = false;
                    break;
                };
                let val = val_raw.trim();
                if name.eq_ignore_ascii_case("content-length") {
                    if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                        framing_ok = false;
                        break;
                    }
                    let Ok(parsed_len) = val.parse::<usize>() else {
                        framing_ok = false;
                        break;
                    };
                    if saw_content_length && parsed_len != content_length {
                        framing_ok = false;
                        break;
                    }
                    saw_content_length = true;
                    content_length = parsed_len;
                } else if name.eq_ignore_ascii_case("transfer-encoding") {
                    framing_ok = false;
                    break;
                } else if name.eq_ignore_ascii_case("connection") {
                    if val
                        .split(',')
                        .any(|tok| tok.trim().eq_ignore_ascii_case("close"))
                    {
                        client_wants_close = true;
                    } else if val
                        .split(',')
                        .any(|tok| tok.trim().eq_ignore_ascii_case("keep-alive"))
                    {
                        client_wants_close = false;
                    }
                } else if name.eq_ignore_ascii_case("x-api-key") {
                    api_key_hdr = Some(Zeroizing::new(val.to_string()));
                } else if name.eq_ignore_ascii_case("authorization")
                    && api_key_hdr.is_none()
                    && let Some(tok) = val
                        .strip_prefix("Bearer ")
                        .or_else(|| val.strip_prefix("bearer "))
                {
                    api_key_hdr = Some(Zeroizing::new(tok.trim().to_string()));
                }
            }

            if framing_ok {
                HttpHeadOutcome::Parsed(ParsedHttpHead {
                    method,
                    raw_target,
                    content_length,
                    client_wants_close,
                    api_key_hdr,
                })
            } else {
                HttpHeadOutcome::InvalidFraming
            }
        }
        _ => HttpHeadOutcome::InvalidFraming,
    };

    zeroize_with_fence(&mut **head_buf);
    Ok(parsed)
}

pub async fn write_json_response<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    status: u16,
    value: &JsonValue,
    keep_alive: bool,
) -> io::Result<()> {
    let bytes = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    write_raw_response(writer, status, "application/json", &bytes, keep_alive).await
}

pub async fn write_raw_response<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    status: u16,
    content_type: &str,
    body: &[u8],
    keep_alive: bool,
) -> io::Result<()> {
    write_raw_response_with_timeout(
        writer,
        status,
        content_type,
        body,
        keep_alive,
        Duration::from_secs(30),
    )
    .await
}

pub async fn write_raw_response_with_timeout<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    status: u16,
    content_type: &str,
    body: &[u8],
    keep_alive: bool,
    write_timeout: Duration,
) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        410 => "Gone",
        413 => "Payload Too Large",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Response",
    };
    let conn_hdr = if keep_alive {
        "keep-alive\r\nKeep-Alive: timeout=60"
    } else {
        "close"
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Connection: {conn_hdr}\r\n\r\n",
        body.len()
    );
    tokio::time::timeout(write_timeout, async {
        writer.write_all(head.as_bytes()).await?;
        writer.write_all(body).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "http response write timed out"))?
}

pub struct MonarchServer {
    api_key_sha256: [u8; 32],
    started_at_iso: String,
    started_instant: Instant,
    requests_total: AtomicU64,
    auth_failures_total: AtomicU64,
    http_semaphore: Arc<Semaphore>,
    pub oracle: MonarchOracleState,
}

impl MonarchServer {
    pub fn new(api_key: Zeroizing<String>, cfg: MonarchBlindOracleConfig) -> Arc<Self> {
        let api_key_sha256: [u8; 32] = Sha256::digest(api_key.trim().as_bytes()).into();
        Arc::new(Self {
            api_key_sha256,
            started_at_iso: format_iso8601_utc_now(),
            started_instant: Instant::now(),
            requests_total: AtomicU64::new(0),
            auth_failures_total: AtomicU64::new(0),
            http_semaphore: Arc::new(Semaphore::new(MAX_HTTP_CONCURRENT_CONNECTIONS)),
            oracle: MonarchOracleState::new(&cfg),
        })
    }

    pub fn verify_api_key(&self, candidate: Option<&str>) -> bool {
        let Some(raw) = candidate else {
            return false;
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return false;
        }
        let digest: [u8; 32] = Sha256::digest(trimmed.as_bytes()).into();
        bool::from(digest.ct_eq(&self.api_key_sha256))
    }

    pub async fn serve_http(self: Arc<Self>, listener: TcpListener) -> io::Result<()> {
        let reject_writers = Arc::new(Semaphore::new(MAX_HTTP_REJECT_WRITERS));

        loop {
            let (mut stream, _) = match listener.accept().await {
                Ok(pair) => pair,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let permit = match self.http_semaphore.clone().try_acquire_owned() {
                Ok(permit) => permit,
                Err(_) => {
                    match tokio::time::timeout(
                        Duration::from_millis(250),
                        self.http_semaphore.clone().acquire_owned(),
                    )
                    .await
                    {
                        Ok(Ok(permit)) => permit,
                        _ => {
                            if let Ok(reject_permit) = reject_writers.clone().try_acquire_owned() {
                                let body = r#"{"success":false,"error":"service busy"}"#;
                                let resp = format!(
                                    "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    body.len(),
                                    body
                                );
                                tokio::spawn(async move {
                                    let _reject_permit = reject_permit;
                                    let _ =
                                        tokio::time::timeout(Duration::from_secs(2), async move {
                                            let _ = stream.write_all(resp.as_bytes()).await;
                                            let _ = stream.shutdown().await;
                                        })
                                        .await;
                                });
                            } else {
                                drop(stream);
                            }
                            continue;
                        }
                    }
                }
            };
            let srv = Arc::clone(&self);
            tokio::spawn(async move {
                let _permit = permit;
                let _ = handle_http_connection(stream, srv).await;
            });
        }
    }
}

async fn handle_http_connection(mut stream: TcpStream, srv: Arc<MonarchServer>) -> io::Result<()> {
    let peer_is_loopback = stream
        .peer_addr()
        .map(|a| a.ip().is_loopback())
        .unwrap_or(false);
    let (read_half, mut write_half) = stream.split();
    let mut reader = BufReader::new(read_half);
    let mut req_line_bytes = Vec::with_capacity(512);
    let mut line_bytes = Zeroizing::new(Vec::with_capacity(512));
    let mut head_buf = Zeroizing::new(Vec::with_capacity(2048));

    loop {
        let head = match read_http_head(
            &mut reader,
            &mut req_line_bytes,
            &mut line_bytes,
            &mut head_buf,
        )
        .await?
        {
            HttpHeadOutcome::EofOrTimeout => return Ok(()),
            HttpHeadOutcome::HeadTooLargeOrTooMany => {
                write_json_response(
                    &mut write_half,
                    431,
                    &json!({"success": false, "error": "request header fields too large"}),
                    false,
                )
                .await?;
                return Ok(());
            }
            HttpHeadOutcome::InvalidFraming => {
                write_json_response(
                    &mut write_half,
                    400,
                    &json!({"success": false, "error": "invalid HTTP framing"}),
                    false,
                )
                .await?;
                return Ok(());
            }
            HttpHeadOutcome::Parsed(p) => p,
        };

        let path = head.raw_target.split('?').next().unwrap_or("/");
        let keep_alive = !head.client_wants_close;

        if head.method == "GET" && path == "/health" {
            if head.content_length > 0 {
                write_json_response(&mut write_half, 200, &json!({"ok": true}), false).await?;
                return Ok(());
            }
            write_json_response(&mut write_half, 200, &json!({"ok": true}), keep_alive).await?;
            if !keep_alive {
                return Ok(());
            }
            continue;
        }

        srv.requests_total.fetch_add(1, Ordering::Relaxed);

        if !srv.verify_api_key(head.api_key_hdr.as_deref().map(String::as_str)) {
            srv.auth_failures_total.fetch_add(1, Ordering::Relaxed);
            write_json_response(
                &mut write_half,
                401,
                &json!({"success": false, "error": "unauthorized"}),
                false,
            )
            .await?;
            return Ok(());
        }

        if head.content_length > MAX_ORACLE_HTTP_BODY_BYTES {
            write_json_response(
                &mut write_half,
                413,
                &json!({"success": false, "error": "payload too large"}),
                false,
            )
            .await?;
            return Ok(());
        }

        let mut body = Zeroizing::new(vec![0u8; head.content_length]);
        if head.content_length > 0 {
            match tokio::time::timeout(HTTP_REQUEST_READ_TIMEOUT, reader.read_exact(&mut body))
                .await
            {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => return Err(e),
                Err(_) => return Ok(()),
            }
        }

        match (head.method.as_str(), path) {
            ("GET", "/status") => {
                let mut status_obj = json!({
                    "ok": true,
                    "role": "monarch-oracle",
                    "started_at": srv.started_at_iso,
                    "oracle_only": true,
                });
                srv.oracle.populate_status_fields(&mut status_obj);
                write_json_response(&mut write_half, 200, &status_obj, keep_alive).await?;
            }
            ("POST", "/api/v1/blind/eval") => {
                let (status, resp_json) = srv.oracle.handle_eval(body).await;
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/blind/eval-r255") => {
                let (status, resp_json) = srv.oracle.handle_eval_r255(body).await;
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/blind/burner-encode") => {
                let (status, resp_json) = srv.oracle.handle_burner_encode(body);
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/blind/burner-decode") => {
                let (status, resp_json) = srv.oracle.handle_burner_decode(body);
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/blind/unseal") => {
                let (status, resp_json) = srv.oracle.handle_unseal(body, peer_is_loopback);
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/blind/retire-previous") => {
                let (status, resp_json) = srv.oracle.handle_retire_previous(body, peer_is_loopback);
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/blind/seal") => {
                let (status, resp_json) = srv.oracle.handle_seal(body, peer_is_loopback);
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            (
                _,
                "/api/v1/blind/eval"
                | "/api/v1/blind/eval-r255"
                | "/api/v1/blind/burner-encode"
                | "/api/v1/blind/burner-decode"
                | "/api/v1/blind/unseal"
                | "/api/v1/blind/retire-previous"
                | "/api/v1/blind/seal",
            ) => {
                zeroize_with_fence(&mut *body);
                write_json_response(
                    &mut write_half,
                    405,
                    &json!({"error": "method not allowed"}),
                    keep_alive,
                )
                .await?;
            }
            ("GET", "/metrics") => {
                let uptime = srv.started_instant.elapsed().as_secs();
                let prom = format!(
                    "# TYPE monarch_http_requests_total counter\n\
                     monarch_http_requests_total {}\n\
                     # TYPE monarch_http_auth_failures_total counter\n\
                     monarch_http_auth_failures_total {}\n\
                     # TYPE monarch_http_rate_limited_total counter\n\
                     monarch_http_rate_limited_total {}\n\
                     # TYPE monarch_uptime_seconds gauge\n\
                     monarch_uptime_seconds {}\n",
                    srv.requests_total.load(Ordering::Relaxed),
                    srv.auth_failures_total.load(Ordering::Relaxed),
                    srv.oracle.rate_limited_count(),
                    uptime,
                );
                write_raw_response(
                    &mut write_half,
                    200,
                    "text/plain; version=0.0.4; charset=utf-8",
                    prom.as_bytes(),
                    keep_alive,
                )
                .await?;
            }
            _ => {
                zeroize_with_fence(&mut *body);
                write_json_response(
                    &mut write_half,
                    404,
                    &json!({"success": false, "error": "not found"}),
                    keep_alive,
                )
                .await?;
            }
        }

        if !keep_alive {
            return Ok(());
        }
    }
}

fn format_iso8601_utc_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oracle::{MonarchBlindOracleConfig, generate_monarch_r255_ceremony};
    use data_encoding::HEXLOWER;
    use elektrine_core::{
        R255_ELEMENT_HEX_LEN, R255DleqProof, r255_hash_to_point, r255_verify_dleq_batch,
    };

    async fn raw_call(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        api_key: Option<&str>,
        body: Option<&str>,
    ) -> (u16, String) {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let payload = body.unwrap_or("");
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\n");
        if let Some(k) = api_key {
            req.push_str(&format!("X-API-Key: {k}\r\n"));
        }
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            payload.len(),
            payload
        ));
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let s = String::from_utf8_lossy(&buf);
        let (head, resp_body) = s.split_once("\r\n\r\n").unwrap();
        let code = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap();
        (code, resp_body.to_string())
    }

    #[tokio::test]
    async fn standalone_monarch_http_health_status_unseal_eval_seal() {
        let srv = MonarchServer::new(
            Zeroizing::new("standalone-test-key".into()),
            MonarchBlindOracleConfig::default(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn({
            let srv = Arc::clone(&srv);
            async move {
                let _ = srv.serve_http(listener).await;
            }
        });

        let (st, _) = raw_call(addr, "GET", "/health", None, None).await;
        assert_eq!(st, 200);

        let (st, _) = raw_call(addr, "GET", "/status", Some("wrong"), None).await;
        assert_eq!(st, 401);

        let ceremony = generate_monarch_r255_ceremony(1, 1).unwrap();
        let unseal_body = json!({ "share_token": ceremony.node_tokens[0].1.as_str() }).to_string();
        let (st, body) = raw_call(
            addr,
            "POST",
            "/api/v1/blind/unseal",
            Some("standalone-test-key"),
            Some(&unseal_body),
        )
        .await;
        assert_eq!(st, 200);
        let u: JsonValue = serde_json::from_str(&body).unwrap();
        assert_eq!(u["sealed"], json!(false));
        let pk_hex = u["r255_pubkey_hex"].as_str().unwrap();
        let pk: [u8; 32] = HEXLOWER
            .decode(pk_hex.as_bytes())
            .unwrap()
            .try_into()
            .unwrap();

        let (st, body) = raw_call(addr, "GET", "/status", Some("standalone-test-key"), None).await;
        assert_eq!(st, 200);
        let status: JsonValue = serde_json::from_str(&body).unwrap();
        assert_eq!(status["role"], json!("monarch-oracle"));
        assert_eq!(status["monarch_r255_enabled"], json!(true));

        let blinded = r255_hash_to_point("username", b"alice")
            .compress()
            .to_bytes();
        let eval_body = json!({ "blinded_hex": HEXLOWER.encode(&blinded) }).to_string();
        let (st, body) = raw_call(
            addr,
            "POST",
            "/api/v1/blind/eval-r255",
            Some("standalone-test-key"),
            Some(&eval_body),
        )
        .await;
        assert_eq!(st, 200);
        let ev: JsonValue = serde_json::from_str(&body).unwrap();
        let evaluated_hex = ev["evaluated_hex"].as_str().unwrap();
        assert_eq!(evaluated_hex.len(), R255_ELEMENT_HEX_LEN);
        let z: [u8; 32] = HEXLOWER
            .decode(evaluated_hex.as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        let proof = R255DleqProof {
            c_le: HEXLOWER
                .decode(ev["dleq_proof"]["c_hex"].as_str().unwrap().as_bytes())
                .unwrap()
                .try_into()
                .unwrap(),
            s_le: HEXLOWER
                .decode(ev["dleq_proof"]["s_hex"].as_str().unwrap().as_bytes())
                .unwrap()
                .try_into()
                .unwrap(),
        };
        assert!(r255_verify_dleq_batch(&pk, &[blinded], &[z], &proof).is_ok());

        let (st, _) = raw_call(
            addr,
            "POST",
            "/api/v1/blind/seal",
            Some("standalone-test-key"),
            Some("{}"),
        )
        .await;
        assert_eq!(st, 200);

        handle.abort();
    }
}
