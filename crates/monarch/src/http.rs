use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use data_encoding::{HEXLOWER, HEXLOWER_PERMISSIVE};
use elektrine_core::zeroize_with_fence;
use elektrine_ra_peer::{
    LocalRaIdentity, RaClientHello, RaPeerMode, RaSessionStore, RaVerifyPolicy,
    handshake::{
        DEFAULT_RA_HTTP_SESSION_TTL, VerifiedPeerIdentity, load_allowed_measurements_env_or_file,
    },
    parse_ra_mode_env, verify_ra_http_mac_hex,
};
use serde_json::{Value as JsonValue, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

use crate::frost::MonarchFrostState;
use crate::oracle::{MonarchBlindOracleConfig, MonarchOracleState};
use crate::p256_tls::MonarchP256State;
use crate::rsa_dkim::MonarchRsaDkimState;

pub const HTTP_PRE_AUTH_HEAD_TIMEOUT: Duration = Duration::from_secs(5);
pub const HTTP_IDLE_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(65);
pub const HTTP_REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(60);
pub const MAX_HTTP_HEAD_BYTES: usize = 16 * 1024;
pub const MAX_HTTP_HEADERS: usize = 64;
pub const MAX_ORACLE_HTTP_BODY_BYTES: usize = 64 * 1024;
pub const MAX_P256_IKNP_HTTP_BODY_BYTES: usize = 128 * 1024;
pub const MAX_P256_DKLS_HTTP_BODY_BYTES: usize = 256 * 1024;
pub const MAX_FROST_SIGN_HTTP_BODY_BYTES: usize = 128 * 1024;
pub const HTTP_BODY_CHUNK_BYTES: usize = 64 * 1024;
pub const MAX_LEADING_EMPTY_LINES: usize = 1;
pub const HTTP_HMAC_MAX_SKEW_SECS: i64 = 60;
pub const MAX_HMAC_NONCE_CACHE_ENTRIES: usize = 16_384;
const MAX_HTTP_CONCURRENT_CONNECTIONS: usize = 256;
const MAX_HTTP_REJECT_WRITERS: usize = 64;

pub struct ParsedHttpHead {
    pub method: String,
    pub raw_target: String,
    pub content_length: usize,
    pub client_wants_close: bool,
    pub api_key_hdr: Option<Zeroizing<String>>,
    pub key_id_hdr: Option<String>,
    pub hmac_timestamp: Option<String>,
    pub hmac_nonce: Option<String>,
    pub hmac_signature: Option<String>,
    pub ra_session_id: Option<String>,
    pub ra_signature: Option<String>,
}

#[allow(clippy::large_enum_variant)]
pub enum HttpHeadOutcome {
    EofOrTimeout,
    HeadTooLargeOrTooMany,
    InvalidFraming,
    Parsed(ParsedHttpHead),
}

pub fn parse_bool_env(val: Option<&str>, default: bool) -> bool {
    match val.map(|v| v.trim().to_ascii_lowercase()) {
        Some(ref s) if matches!(s.as_str(), "1" | "true" | "yes" | "on") => true,
        Some(ref s) if matches!(s.as_str(), "0" | "false" | "no" | "off") => false,
        _ => default,
    }
}

pub fn parse_http_require_hmac_env(val: Option<&str>) -> bool {
    parse_bool_env(val, true)
}

pub fn hmac_sha256_bytes(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK_LEN: usize = 64;
    let mut k_block = Zeroizing::new([0u8; BLOCK_LEN]);
    if key.len() > BLOCK_LEN {
        let hashed = Sha256::digest(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; BLOCK_LEN]);
    let mut opad = Zeroizing::new([0x5cu8; BLOCK_LEN]);
    for i in 0..BLOCK_LEN {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(*ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(*opad);
    outer.update(inner_hash);
    let out: [u8; 32] = outer.finalize().into();

    zeroize_with_fence(&mut *k_block);
    zeroize_with_fence(&mut *ipad);
    zeroize_with_fence(&mut *opad);
    out
}

pub fn compute_http_hmac_sha256_hex(
    secret: &[u8],
    method: &str,
    raw_target: &str,
    timestamp: &str,
    nonce: &str,
    body: &[u8],
) -> String {
    let body_hash_hex = HEXLOWER.encode(&Sha256::digest(body));
    let canonical = format!("{method}\n{raw_target}\n{timestamp}\n{nonce}\n{body_hash_hex}");
    HEXLOWER.encode(&hmac_sha256_bytes(secret, canonical.as_bytes()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NonceInsertOutcome {
    Accepted,
    Replayed,
    Saturated,
}

struct HmacNonceCache {
    seen: HashMap<String, i64>,
    order: VecDeque<(String, i64)>,
}

impl HmacNonceCache {
    fn new() -> Self {
        Self {
            seen: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn prune_expired(&mut self, now_secs: i64) {
        let cutoff = now_secs.saturating_sub(HTTP_HMAC_MAX_SKEW_SECS);
        while let Some((front_nonce, front_ts)) = self.order.front() {
            if *front_ts < cutoff {
                let nonce_owned = front_nonce.clone();
                let ts_owned = *front_ts;
                self.order.pop_front();
                if self.seen.get(&nonce_owned).copied() == Some(ts_owned) {
                    self.seen.remove(&nonce_owned);
                }
            } else {
                break;
            }
        }
    }

    fn is_replayed(&mut self, nonce: &str, now_secs: i64) -> bool {
        self.prune_expired(now_secs);
        self.seen.contains_key(nonce)
    }

    fn check_and_insert(&mut self, nonce: &str, ts: i64, now_secs: i64) -> NonceInsertOutcome {
        self.prune_expired(now_secs);
        if self.seen.contains_key(nonce) {
            return NonceInsertOutcome::Replayed;
        }
        // Fail closed when the cache is full of unexpired nonces rather than evicting
        // an unexpired entry and allowing a replay attack.
        if self.seen.len() >= MAX_HMAC_NONCE_CACHE_ENTRIES {
            return NonceInsertOutcome::Saturated;
        }
        self.seen.insert(nonce.to_string(), ts);
        self.order.push_back((nonce.to_string(), ts));
        NonceInsertOutcome::Accepted
    }
}

pub struct HmacReplayVerifier {
    secret: Zeroizing<Vec<u8>>,
    require_hmac: bool,
    nonce_cache: Arc<Mutex<HmacNonceCache>>,
}

struct ParsedHmacHeaders<'a> {
    ts_raw: &'a str,
    ts: i64,
    nonce: &'a str,
    sig_bytes: [u8; 32],
}

impl HmacReplayVerifier {
    pub fn from_api_key_and_env(api_key: &str) -> Self {
        let require_hmac = parse_http_require_hmac_env(
            std::env::var("ELEKTRINE_HTTP_REQUIRE_HMAC").ok().as_deref(),
        );
        let secret_str = std::env::var("ELEKTRINE_HTTP_HMAC_SECRET")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| api_key.trim().to_string());
        Self::new(Zeroizing::new(secret_str.into_bytes()), require_hmac)
    }

    pub fn new(secret: Zeroizing<Vec<u8>>, require_hmac: bool) -> Self {
        Self::new_with_shared_cache(secret, require_hmac, Arc::new(Mutex::new(HmacNonceCache::new())))
    }

    fn new_with_shared_cache(
        secret: Zeroizing<Vec<u8>>,
        require_hmac: bool,
        nonce_cache: Arc<Mutex<HmacNonceCache>>,
    ) -> Self {
        Self {
            secret,
            require_hmac,
            nonce_cache,
        }
    }

    fn shared_cache(&self) -> Arc<Mutex<HmacNonceCache>> {
        Arc::clone(&self.nonce_cache)
    }

    pub fn is_hmac_required(&self) -> bool {
        self.require_hmac
    }

    pub fn requires_verification(&self, head: &ParsedHttpHead) -> bool {
        self.require_hmac
            || head.hmac_timestamp.is_some()
            || head.hmac_nonce.is_some()
            || head.hmac_signature.is_some()
    }

    fn parse_and_validate_headers<'a>(
        &self,
        head: &'a ParsedHttpHead,
    ) -> Result<Option<ParsedHmacHeaders<'a>>, &'static str> {
        if !self.requires_verification(head) {
            return Ok(None);
        }
        let ts_raw = head
            .hmac_timestamp
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or("missing X-Elektrine-Timestamp")?;
        let nonce = head
            .hmac_nonce
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or("missing X-Elektrine-Nonce")?;
        let sig_raw = head
            .hmac_signature
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or("missing X-Elektrine-Signature")?;

        if nonce.len() < 8 || nonce.len() > 128 || !nonce.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("invalid X-Elektrine-Nonce");
        }

        let ts: i64 = ts_raw
            .parse()
            .map_err(|_| "invalid X-Elektrine-Timestamp")?;
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        if now_secs.abs_diff(ts) > HTTP_HMAC_MAX_SKEW_SECS as u64 {
            return Err("expired X-Elektrine-Timestamp");
        }

        let sig_hex = sig_raw
            .strip_prefix("sha256=")
            .or_else(|| sig_raw.strip_prefix("SHA256="))
            .unwrap_or(sig_raw);
        if sig_hex.len() != 64 {
            return Err("invalid X-Elektrine-Signature length");
        }
        let decoded = HEXLOWER_PERMISSIVE
            .decode(sig_hex.as_bytes())
            .map_err(|_| "invalid X-Elektrine-Signature hex")?;
        let sig_bytes: [u8; 32] = decoded
            .try_into()
            .map_err(|_| "invalid X-Elektrine-Signature length")?;

        Ok(Some(ParsedHmacHeaders {
            ts_raw,
            ts,
            nonce,
            sig_bytes,
        }))
    }

    pub fn preflight_headers(&self, head: &ParsedHttpHead) -> Result<(), &'static str> {
        if let Some(parsed) = self.parse_and_validate_headers(head)? {
            let now_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let mut cache = self.nonce_cache.lock().unwrap_or_else(|e| e.into_inner());
            if cache.is_replayed(parsed.nonce, now_secs) {
                return Err("replayed X-Elektrine-Nonce");
            }
        }
        Ok(())
    }

    pub fn verify_and_record(
        &self,
        head: &ParsedHttpHead,
        body: &[u8],
    ) -> Result<(), &'static str> {
        let Some(ParsedHmacHeaders {
            ts_raw,
            ts,
            nonce,
            sig_bytes: provided_sig,
        }) = self.parse_and_validate_headers(head)?
        else {
            return Ok(());
        };
        let body_hash_hex = HEXLOWER.encode(&Sha256::digest(body));
        let canonical = format!(
            "{}\n{}\n{ts_raw}\n{nonce}\n{body_hash_hex}",
            head.method, head.raw_target
        );
        let expected_sig = hmac_sha256_bytes(&self.secret, canonical.as_bytes());
        if !bool::from(expected_sig.ct_eq(&provided_sig)) {
            return Err("invalid X-Elektrine-Signature");
        }
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let mut cache = self.nonce_cache.lock().unwrap_or_else(|e| e.into_inner());
        match cache.check_and_insert(nonce, ts, now_secs) {
            NonceInsertOutcome::Accepted => Ok(()),
            NonceInsertOutcome::Replayed => Err("replayed X-Elektrine-Nonce"),
            NonceInsertOutcome::Saturated => Err("nonce cache saturated"),
        }
    }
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

/// Reads an HTTP/1.1 request body incrementally in bounded 64 KiB chunks under a
/// single non-resetting deadline, avoiding eager upfront allocation of declared
/// `Content-Length` bytes before data arrives on the wire.
pub async fn read_bounded_http_body<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    content_length: usize,
    timeout: Duration,
) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    if content_length == 0 {
        return Ok(Some(Zeroizing::new(Vec::new())));
    }
    let mut body = Zeroizing::new(Vec::with_capacity(
        content_length.min(HTTP_BODY_CHUNK_BYTES),
    ));
    let mut chunk = Zeroizing::new(vec![0u8; HTTP_BODY_CHUNK_BYTES]);
    let deadline = tokio::time::Instant::now() + timeout;

    while body.len() < content_length {
        let want = (content_length - body.len()).min(HTTP_BODY_CHUNK_BYTES);
        match tokio::time::timeout_at(deadline, reader.read(&mut chunk[..want])).await {
            Ok(Ok(0)) => {
                zeroize_with_fence(&mut *chunk);
                zeroize_with_fence(&mut *body);
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated HTTP request body",
                ));
            }
            Ok(Ok(n)) => {
                body.extend_from_slice(&chunk[..n]);
            }
            Ok(Err(e)) => {
                zeroize_with_fence(&mut *chunk);
                zeroize_with_fence(&mut *body);
                return Err(e);
            }
            Err(_) => {
                zeroize_with_fence(&mut *chunk);
                zeroize_with_fence(&mut *body);
                return Ok(None);
            }
        }
    }

    zeroize_with_fence(&mut *chunk);
    Ok(Some(body))
}

pub async fn read_http_head<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    req_line_bytes: &mut Vec<u8>,
    line_bytes: &mut Zeroizing<Vec<u8>>,
    head_buf: &mut Zeroizing<Vec<u8>>,
    authenticated_conn: bool,
) -> io::Result<HttpHeadOutcome> {
    if authenticated_conn {
        read_http_head_with_timeouts(
            reader,
            req_line_bytes,
            line_bytes,
            head_buf,
            HTTP_IDLE_KEEPALIVE_TIMEOUT,
            HTTP_REQUEST_READ_TIMEOUT,
            false,
        )
        .await
    } else {
        read_http_head_with_timeouts(
            reader,
            req_line_bytes,
            line_bytes,
            head_buf,
            HTTP_PRE_AUTH_HEAD_TIMEOUT,
            HTTP_PRE_AUTH_HEAD_TIMEOUT,
            true,
        )
        .await
    }
}

pub async fn read_http_head_with_timeouts<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    req_line_bytes: &mut Vec<u8>,
    line_bytes: &mut Zeroizing<Vec<u8>>,
    head_buf: &mut Zeroizing<Vec<u8>>,
    first_line_timeout: Duration,
    head_timeout: Duration,
    single_deadline_pre_auth: bool,
) -> io::Result<HttpHeadOutcome> {
    head_buf.clear();
    let first_line_deadline = tokio::time::Instant::now() + first_line_timeout;
    let mut leading_empty_lines = 0usize;
    let req_read = loop {
        match tokio::time::timeout_at(
            first_line_deadline,
            read_bounded_http_line(reader, req_line_bytes, MAX_HTTP_HEAD_BYTES),
        )
        .await
        {
            Ok(Ok(Some(0))) => return Ok(HttpHeadOutcome::EofOrTimeout),
            Ok(Ok(Some(n))) => {
                if req_line_bytes.as_slice() == b"\r\n" || req_line_bytes.as_slice() == b"\n" {
                    zeroize_with_fence(req_line_bytes);
                    leading_empty_lines += 1;
                    if leading_empty_lines > MAX_LEADING_EMPTY_LINES {
                        return Ok(HttpHeadOutcome::InvalidFraming);
                    }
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

    let hdr_deadline = if single_deadline_pre_auth {
        first_line_deadline
    } else {
        tokio::time::Instant::now() + head_timeout
    };

    let hdr_status = tokio::time::timeout_at(hdr_deadline, async {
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
            let mut key_id_hdr: Option<String> = None;
            let mut hmac_timestamp: Option<String> = None;
            let mut hmac_nonce: Option<String> = None;
            let mut hmac_signature: Option<String> = None;
            let mut ra_session_id: Option<String> = None;
            let mut ra_signature: Option<String> = None;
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
                } else if name.eq_ignore_ascii_case("x-elektrine-key-id") {
                    if !val.is_empty() {
                        key_id_hdr = Some(val.to_string());
                    }
                } else if name.eq_ignore_ascii_case("authorization")
                    && api_key_hdr.is_none()
                    && let Some(tok) = val
                        .strip_prefix("Bearer ")
                        .or_else(|| val.strip_prefix("bearer "))
                {
                    api_key_hdr = Some(Zeroizing::new(tok.trim().to_string()));
                } else if name.eq_ignore_ascii_case("x-elektrine-timestamp") {
                    hmac_timestamp = Some(val.to_string());
                } else if name.eq_ignore_ascii_case("x-elektrine-nonce") {
                    hmac_nonce = Some(val.to_string());
                } else if name.eq_ignore_ascii_case("x-elektrine-signature") {
                    hmac_signature = Some(val.to_string());
                } else if name.eq_ignore_ascii_case("x-elektrine-ra-session") {
                    ra_session_id = Some(val.to_string());
                } else if name.eq_ignore_ascii_case("x-elektrine-ra-signature") {
                    ra_signature = Some(val.to_string());
                }
            }

            if framing_ok {
                HttpHeadOutcome::Parsed(ParsedHttpHead {
                    method,
                    raw_target,
                    content_length,
                    client_wants_close,
                    api_key_hdr,
                    key_id_hdr,
                    hmac_timestamp,
                    hmac_nonce,
                    hmac_signature,
                    ra_session_id,
                    ra_signature,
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

pub fn is_monarch_control_path(path: &str) -> bool {
    matches!(
        path,
        "/api/v1/blind/unseal"
            | "/api/v1/blind/retire-previous"
            | "/api/v1/blind/seal"
            | "/api/v1/blind/r255/pss/propose"
            | "/api/v1/blind/r255/pss/apply"
            | "/api/v1/frost/unseal"
            | "/api/v1/frost/seal"
            | "/api/v1/frost/dkg/round1"
            | "/api/v1/frost/dkg/round2"
            | "/api/v1/frost/dkg/finalize"
            | "/api/v1/p256/unseal"
            | "/api/v1/p256/seal"
            | "/api/v1/p256/pss/propose"
            | "/api/v1/p256/pss/apply"
            | "/api/v1/p256/pss/recover-partial"
            | "/api/v1/p256/pss/recover-install"
            | "/api/v1/rsa-dkim/unseal"
            | "/api/v1/rsa-dkim/seal"
    )
}

pub fn is_monarch_p256_signing_path(path: &str) -> bool {
    matches!(
        path,
        "/api/v1/p256/ecdh-share"
            | "/api/v1/p256/sign/r1"
            | "/api/v1/p256/sign/r2"
            | "/api/v1/p256/sign/r3"
            | "/api/v1/p256/sign/r4"
            | "/api/v1/p256/sign/r5"
            | "/api/v1/p256/presign/r2"
            | "/api/v1/p256/presign/r3"
            | "/api/v1/p256/presign/r4"
            | "/api/v1/p256/presign/r5"
            | "/api/v1/p256/presign/sign"
    )
}

pub fn is_monarch_signing_path(path: &str) -> bool {
    matches!(
        path,
        "/api/v1/frost/commit" | "/api/v1/frost/sign" | "/api/v1/rsa-dkim/sign-partial"
    ) || is_monarch_p256_signing_path(path)
}

/// Returns `true` iff `ip` is in RFC 6598 CGNAT (`100.64.0.0/10`, used by WireGuard/NetBird meshes),
/// including IPv4-mapped IPv6 addresses (`::ffff:100.64.0.0/10`). Public and LAN IPs return `false`.
pub fn peer_is_mesh_cgnat(ip: std::net::IpAddr) -> bool {
    let v4 = match ip {
        std::net::IpAddr::V4(v4) => v4,
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4,
            None => return false,
        },
    };
    let octets = v4.octets();
    octets[0] == 100 && (octets[1] & 0xc0) == 64
}

pub fn peer_is_netbird_cgnat(ip: std::net::IpAddr) -> bool {
    peer_is_mesh_cgnat(ip)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlPeerKind {
    LoopbackOrUnix,
    NetbirdMesh,
    Remote,
}

pub fn load_monarch_admin_api_key_from_env() -> Option<Zeroizing<String>> {
    std::env::var("MONARCH_ADMIN_API_KEY")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(Zeroizing::new)
}

pub fn resolve_allow_mesh_admin(wg_mesh: Option<&str>) -> bool {
    parse_bool_env(wg_mesh.map(str::trim).filter(|s| !s.is_empty()), false)
}

pub fn load_monarch_admin_allow_mesh_from_env() -> bool {
    let wg_mesh = std::env::var("MONARCH_ADMIN_ALLOW_WG_MESH").ok();
    resolve_allow_mesh_admin(wg_mesh.as_deref())
}

pub struct MonarchServer {
    api_key_sha256: [u8; 32],
    hmac_verifier: HmacReplayVerifier,
    oracle_signing_hmac_verifier: HmacReplayVerifier,
    admin_api_key_sha256: Option<[u8; 32]>,
    admin_hmac_verifier: Option<HmacReplayVerifier>,
    admin_mesh_hmac_verifier: Option<HmacReplayVerifier>,
    admin_key_distinct_from_oracle: bool,
    disable_tcp_loopback_control: bool,
    allow_dev_loopback_control: bool,
    allow_wg_mesh_admin: bool,
    started_at_iso: String,
    started_instant: Instant,
    requests_total: AtomicU64,
    auth_failures_total: AtomicU64,
    http_semaphore: Arc<Semaphore>,
    pub oracle: MonarchOracleState,
    pub frost: MonarchFrostState,
    pub p256: MonarchP256State,
    pub rsa_dkim: MonarchRsaDkimState,
    ra_mode: std::sync::RwLock<RaPeerMode>,
    ra_identity: std::sync::RwLock<Option<Arc<LocalRaIdentity>>>,
    ra_last_error: std::sync::RwLock<Option<String>>,
    ra_retry_gate: std::sync::Mutex<Option<Instant>>,
    ra_policy: std::sync::RwLock<RaVerifyPolicy>,
    ra_sessions: RaSessionStore,
}

impl MonarchServer {
    pub fn new(api_key: Zeroizing<String>, cfg: MonarchBlindOracleConfig) -> Arc<Self> {
        let hmac_verifier = HmacReplayVerifier::from_api_key_and_env(&api_key);
        let admin_key = load_monarch_admin_api_key_from_env();
        let disable_tcp_loopback_control = parse_bool_env(
            std::env::var("MONARCH_DISABLE_LOOPBACK_CONTROL")
                .ok()
                .as_deref(),
            false,
        );
        let allow_dev_loopback_control = parse_bool_env(
            std::env::var("MONARCH_ALLOW_DEV_LOOPBACK_CONTROL")
                .ok()
                .as_deref(),
            false,
        );
        let allow_wg_mesh_admin = load_monarch_admin_allow_mesh_from_env();
        Self::new_with_all_options(
            api_key,
            cfg,
            hmac_verifier,
            admin_key,
            disable_tcp_loopback_control,
            allow_dev_loopback_control,
            allow_wg_mesh_admin,
        )
    }

    pub fn new_with_hmac_verifier(
        api_key: Zeroizing<String>,
        cfg: MonarchBlindOracleConfig,
        hmac_verifier: HmacReplayVerifier,
    ) -> Arc<Self> {
        Self::new_with_options(api_key, cfg, hmac_verifier, None, false)
    }

    pub fn new_with_options(
        api_key: Zeroizing<String>,
        cfg: MonarchBlindOracleConfig,
        hmac_verifier: HmacReplayVerifier,
        admin_api_key: Option<Zeroizing<String>>,
        disable_tcp_loopback_control: bool,
    ) -> Arc<Self> {
        Self::new_with_full_options(
            api_key,
            cfg,
            hmac_verifier,
            admin_api_key,
            disable_tcp_loopback_control,
            false,
        )
    }

    pub fn new_with_full_options(
        api_key: Zeroizing<String>,
        cfg: MonarchBlindOracleConfig,
        hmac_verifier: HmacReplayVerifier,
        admin_api_key: Option<Zeroizing<String>>,
        disable_tcp_loopback_control: bool,
        allow_wg_mesh_admin: bool,
    ) -> Arc<Self> {
        Self::new_with_all_options(
            api_key,
            cfg,
            hmac_verifier,
            admin_api_key,
            disable_tcp_loopback_control,
            false,
            allow_wg_mesh_admin,
        )
    }

    pub fn new_with_all_options(
        api_key: Zeroizing<String>,
        cfg: MonarchBlindOracleConfig,
        hmac_verifier: HmacReplayVerifier,
        admin_api_key: Option<Zeroizing<String>>,
        disable_tcp_loopback_control: bool,
        allow_dev_loopback_control: bool,
        allow_wg_mesh_admin: bool,
    ) -> Arc<Self> {
        let api_key_sha256: [u8; 32] = Sha256::digest(api_key.trim().as_bytes()).into();
        let hmac_secret_sha256: [u8; 32] = Sha256::digest(hmac_verifier.secret.as_slice()).into();
        // FROST and P-256 signing paths ALWAYS enforce mandatory HMAC-SHA256 + replay protection,
        // and MUST share the exact same Arc<Mutex<HmacNonceCache>> with `hmac_verifier` so a
        // nonce cannot be replayed once across X-API-Key vs X-Elektrine-Key-Id.
        let oracle_signing_hmac_verifier = HmacReplayVerifier::new_with_shared_cache(
            Zeroizing::new(hmac_verifier.secret.as_slice().to_vec()),
            true,
            hmac_verifier.shared_cache(),
        );
        let (
            admin_api_key_sha256,
            admin_hmac_verifier,
            admin_mesh_hmac_verifier,
            admin_key_distinct_from_oracle,
        ) = match admin_api_key {
            Some(ak) if !ak.trim().is_empty() => {
                let hash: [u8; 32] = Sha256::digest(ak.trim().as_bytes()).into();
                let distinct = !bool::from(hash.ct_eq(&api_key_sha256));
                let same_hmac_secret = bool::from(hash.ct_eq(&hmac_secret_sha256));
                let shared_admin_cache = if same_hmac_secret {
                    hmac_verifier.shared_cache()
                } else {
                    Arc::new(Mutex::new(HmacNonceCache::new()))
                };
                // Admin control and mesh admin verifiers share ONE Arc<Mutex<HmacNonceCache>>
                // so a captured admin nonce cannot be replayed across loopback vs mesh.
                let verifier = HmacReplayVerifier::new_with_shared_cache(
                    Zeroizing::new(ak.trim().as_bytes().to_vec()),
                    true,
                    Arc::clone(&shared_admin_cache),
                );
                let mesh_verifier = HmacReplayVerifier::new_with_shared_cache(
                    Zeroizing::new(ak.trim().as_bytes().to_vec()),
                    true,
                    shared_admin_cache,
                );
                (Some(hash), Some(verifier), Some(mesh_verifier), distinct)
            }
            _ => (None, None, None, false),
        };
        let ra_mode = parse_ra_mode_env("MONARCH_P256_RA_MODE", RaPeerMode::Auto);
        let ra_allowed_meas =
            load_allowed_measurements_env_or_file("MONARCH_RA_ALLOWED_EDGE_MEASUREMENTS", &["edge"]);
        if ra_mode == RaPeerMode::Required && ra_allowed_meas.is_empty() {
            eprintln!(
                "WARN: MONARCH_P256_RA_MODE=required has zero pinned edge measurements; RA handshakes will fail closed"
            );
        }
        let ra_policy = RaVerifyPolicy::for_roles(&["edge"], ra_allowed_meas);
        let (ra_identity, ra_last_error) = if ra_mode == RaPeerMode::Off {
            (None, None)
        } else {
            match LocalRaIdentity::capture_live("monarch") {
                Ok(id) => (Some(Arc::new(id)), None),
                Err(err) => {
                    if ra_mode == RaPeerMode::Required {
                        eprintln!(
                            "WARN: MONARCH_P256_RA_MODE=required initial SEV-SNP RA capture failed (will retry): {err}"
                        );
                    }
                    (None, Some(err))
                }
            }
        };
        Arc::new(Self {
            api_key_sha256,
            hmac_verifier,
            oracle_signing_hmac_verifier,
            admin_api_key_sha256,
            admin_hmac_verifier,
            admin_mesh_hmac_verifier,
            admin_key_distinct_from_oracle,
            disable_tcp_loopback_control,
            allow_dev_loopback_control,
            allow_wg_mesh_admin,
            started_at_iso: format_iso8601_utc_now(),
            started_instant: Instant::now(),
            requests_total: AtomicU64::new(0),
            auth_failures_total: AtomicU64::new(0),
            http_semaphore: Arc::new(Semaphore::new(MAX_HTTP_CONCURRENT_CONNECTIONS)),
            oracle: MonarchOracleState::new(&cfg),
            frost: MonarchFrostState::new(cfg.blind_rps, cfg.blind_burst),
            p256: MonarchP256State::new(cfg.blind_rps, cfg.blind_burst),
            rsa_dkim: MonarchRsaDkimState::new(cfg.blind_rps, cfg.blind_burst),
            ra_mode: std::sync::RwLock::new(ra_mode),
            ra_identity: std::sync::RwLock::new(ra_identity),
            ra_last_error: std::sync::RwLock::new(ra_last_error),
            ra_retry_gate: std::sync::Mutex::new(None),
            ra_policy: std::sync::RwLock::new(ra_policy),
            ra_sessions: RaSessionStore::new(DEFAULT_RA_HTTP_SESSION_TTL),
        })
    }

    /// Checks the dead-man's switch and, if expired, seals ALL Monarch subsystems
    /// (`oracle`, `frost`, `p256`, `rsa_dkim`) in RAM immediately.
    pub fn enforce_deadman_switch(&self) -> bool {
        if self.oracle.check_deadman_switch() {
            self.frost.seal_all();
            self.p256.seal_all();
            self.rsa_dkim.seal_all();
            return true;
        }
        false
    }

    pub fn seal_all_subsystems(&self, reason: &str) {
        let _ = self.oracle.auto_seal(reason);
        self.frost.seal_all();
        self.p256.seal_all();
        self.rsa_dkim.seal_all();
    }

    /// Configures Monarch's mutual AMD SEV-SNP RA peer authentication (used in tests
    /// or explicit operator setups).
    pub fn configure_ra_peer(
        &self,
        mode: RaPeerMode,
        identity: Option<Arc<LocalRaIdentity>>,
        policy: RaVerifyPolicy,
    ) {
        if let Ok(mut g) = self.ra_mode.write() {
            *g = mode;
        }
        if let Ok(mut g) = self.ra_identity.write() {
            *g = identity;
        }
        if let Ok(mut g) = self.ra_last_error.write() {
            *g = None;
        }
        if let Ok(mut g) = self.ra_policy.write() {
            *g = policy;
        }
    }

    /// Returns the live AMD SEV-SNP RA identity, retrying capture (throttled to
    /// once per 5 seconds) if the initial boot capture raced `unbound.service` or
    /// network readiness.
    pub fn ensure_ra_identity(&self) -> Option<Arc<LocalRaIdentity>> {
        let mode = self.ra_mode.read().map(|g| *g).unwrap_or(RaPeerMode::Auto);
        if mode == RaPeerMode::Off {
            return None;
        }
        if let Some(id) = self.ra_identity.read().ok().and_then(|g| g.clone()) {
            return Some(id);
        }
        let Ok(mut gate) = self.ra_retry_gate.lock() else {
            return None;
        };
        if let Some(id) = self.ra_identity.read().ok().and_then(|g| g.clone()) {
            return Some(id);
        }
        let now = Instant::now();
        if gate.is_some_and(|last| now.duration_since(last) < Duration::from_secs(5)) {
            return None;
        }
        *gate = Some(now);
        let capture_res = if tokio::runtime::Handle::try_current()
            .is_ok_and(|h| h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread)
        {
            tokio::task::block_in_place(|| LocalRaIdentity::capture_live("monarch"))
        } else {
            LocalRaIdentity::capture_live("monarch")
        };
        match capture_res {
            Ok(id) => {
                let arc = Arc::new(id);
                if let Ok(mut g) = self.ra_identity.write() {
                    *g = Some(Arc::clone(&arc));
                }
                if let Ok(mut g) = self.ra_last_error.write() {
                    *g = None;
                }
                Some(arc)
            }
            Err(err) => {
                if let Ok(mut g) = self.ra_last_error.write() {
                    *g = Some(err);
                }
                None
            }
        }
    }

    /// Returns true once a live AMD SEV-SNP RA identity is ready or RA is disabled.
    pub fn ra_identity_ready_or_off(&self) -> bool {
        let mode = self.ra_mode.read().map(|g| *g).unwrap_or(RaPeerMode::Auto);
        mode == RaPeerMode::Off
            || self.ra_identity.read().map(|g| g.is_some()).unwrap_or(false)
    }

    fn verify_p256_ra_peer(
        &self,
        head: &ParsedHttpHead,
        body: &[u8],
        peer_is_control: bool,
    ) -> Result<Option<VerifiedPeerIdentity>, (u16, &'static str)> {
        if peer_is_control {
            return Ok(None);
        }
        let mode = self.ra_mode.read().map(|g| *g).unwrap_or(RaPeerMode::Auto);
        let has_sid = head.ra_session_id.is_some();
        let has_sig = head.ra_signature.is_some();
        if !has_sid && !has_sig {
            if mode == RaPeerMode::Required {
                return Err((403, "sev_snp_peer_attestation_required"));
            }
            return Ok(None);
        }
        let (Some(sid), Some(sig)) = (head.ra_session_id.as_deref(), head.ra_signature.as_deref())
        else {
            return Err((403, "invalid_ra_signature"));
        };
        let Some(stored) = self.ra_sessions.get(sid) else {
            return Err((403, "ra_session_expired"));
        };
        let ts = head.hmac_timestamp.as_deref().unwrap_or("");
        let nonce = head.hmac_nonce.as_deref().unwrap_or("");
        if !verify_ra_http_mac_hex(
            &stored.session_mac_key,
            sid,
            &head.method,
            &head.raw_target,
            ts,
            nonce,
            body,
            sig,
        ) {
            return Err((403, "invalid_ra_signature"));
        }
        Ok(Some(stored.peer))
    }

    fn handle_ra_handshake(&self, body: &[u8]) -> (u16, JsonValue) {
        let mode = self.ra_mode.read().map(|g| *g).unwrap_or(RaPeerMode::Auto);
        if mode == RaPeerMode::Off {
            return (
                404,
                json!({"ok": false, "error": "ra_peer_disabled"}),
            );
        }
        let id = match self.ensure_ra_identity() {
            Some(id) => id,
            None => {
                let detail = self
                    .ra_last_error
                    .read()
                    .ok()
                    .and_then(|g| g.clone());
                return (
                    503,
                    json!({"ok": false, "error": "monarch_ra_unavailable", "detail": detail}),
                );
            }
        };
        let policy = match self.ra_policy.read() {
            Ok(g) => g.clone(),
            Err(_) => {
                return (
                    500,
                    json!({"ok": false, "error": "ra_policy_lock_error"}),
                );
            }
        };
        if mode == RaPeerMode::Required
            && policy.verify_opts.allowed_measurements.is_empty()
            && !policy.verify_opts.allow_unpinned_measurements
        {
            return (
                503,
                json!({"ok": false, "error": "ra_measurements_unpinned"}),
            );
        }
        let c_hello: RaClientHello = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => {
                return (
                    400,
                    json!({"ok": false, "error": format!("invalid ra client hello: {e}")}),
                );
            }
        };
        match id.respond_server_handshake("elektrine-edge-monarch-v1", &c_hello, &policy, None) {
            Ok((s_hello, keys)) => {
                let session_id = self.ra_sessions.insert(&keys);
                (
                    200,
                    json!({
                        "ok": true,
                        "session_id": session_id,
                        "server_hello": s_hello,
                    }),
                )
            }
            Err(err) => {
                self.auth_failures_total.fetch_add(1, Ordering::Relaxed);
                (
                    403,
                    json!({"ok": false, "error": format!("ra_peer_verification_failed: {err}")}),
                )
            }
        }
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

    pub fn verify_admin_api_key(&self, candidate: Option<&str>) -> bool {
        let Some(expected_hash) = self.admin_api_key_sha256 else {
            return false;
        };
        let Some(raw) = candidate else {
            return false;
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return false;
        }
        let digest: [u8; 32] = Sha256::digest(trimmed.as_bytes()).into();
        bool::from(digest.ct_eq(&expected_hash))
    }

    fn matches_key_id_fingerprint(expected_sha256: &[u8; 32], raw_key_id: &str, role_alias: &str) -> bool {
        let trimmed = raw_key_id.trim();
        if trimmed.eq_ignore_ascii_case(role_alias) {
            return true;
        }
        let hex_part = trimmed
            .strip_prefix("sha256=")
            .or_else(|| trimmed.strip_prefix("SHA256="))
            .unwrap_or(trimmed);
        if hex_part.len() != 16 {
            return false;
        }
        let Ok(bytes) = HEXLOWER_PERMISSIVE.decode(hex_part.as_bytes()) else {
            return false;
        };
        if bytes.len() != 8 {
            return false;
        }
        bool::from(bytes.as_slice().ct_eq(&expected_sha256[..8]))
    }

    fn matches_oracle_key_id(&self, key_id: Option<&str>) -> bool {
        key_id.is_some_and(|kid| Self::matches_key_id_fingerprint(&self.api_key_sha256, kid, "oracle"))
    }

    fn matches_admin_key_id(&self, key_id: Option<&str>) -> bool {
        let Some(ref admin_sha) = self.admin_api_key_sha256 else {
            return false;
        };
        key_id.is_some_and(|kid| Self::matches_key_id_fingerprint(admin_sha, kid, "admin"))
    }

    fn resolve_hmac_verifier_for_request<'a>(
        &'a self,
        path: &str,
        candidate_api_key: Option<&str>,
        candidate_key_id: Option<&str>,
        peer_kind: ControlPeerKind,
    ) -> Option<(&'a HmacReplayVerifier, bool)> {
        let using_key_id_only = candidate_api_key.is_none() && candidate_key_id.is_some();
        let admin_matched = if using_key_id_only {
            self.matches_admin_key_id(candidate_key_id)
        } else {
            self.verify_admin_api_key(candidate_api_key)
        };
        let oracle_matched = if using_key_id_only {
            self.matches_oracle_key_id(candidate_key_id)
        } else {
            self.verify_api_key(candidate_api_key)
        };
        // Key-ID authentication without a raw X-API-Key ALWAYS requires mandatory HMAC verification.
        let oracle_verifier = if using_key_id_only {
            &self.oracle_signing_hmac_verifier
        } else {
            &self.hmac_verifier
        };

        if is_monarch_control_path(path) {
            if peer_kind == ControlPeerKind::NetbirdMesh {
                if self.allow_wg_mesh_admin
                    && self.admin_key_distinct_from_oracle
                    && let Some(ref mesh_verifier) = self.admin_mesh_hmac_verifier
                    && admin_matched
                {
                    return Some((mesh_verifier, true));
                }
                return None;
            }
            let allow_control = peer_kind == ControlPeerKind::LoopbackOrUnix;
            if let Some(ref admin_verifier) = self.admin_hmac_verifier {
                if admin_matched {
                    return Some((admin_verifier, allow_control));
                }
                return None;
            }
            // Never grant control privileges to MONARCH_ORACLE_API_KEY when MONARCH_ADMIN_API_KEY
            // is unset, unless explicitly opted in via MONARCH_ALLOW_DEV_LOOPBACK_CONTROL=1.
            if self.allow_dev_loopback_control && allow_control && oracle_matched {
                return Some((oracle_verifier, true));
            }
            return None;
        }
        // FROST, P-256, and RSA-DKIM signing endpoints fail closed unless
        // `admin_hmac_verifier` is configured, and ALWAYS require mandatory HMAC-SHA256
        // + single-use nonce replay protection (both for admin and oracle callers).
        if is_monarch_signing_path(path) {
            let admin_verifier = self.admin_hmac_verifier.as_ref()?;
            if admin_matched {
                return match peer_kind {
                    ControlPeerKind::LoopbackOrUnix => Some((admin_verifier, true)),
                    ControlPeerKind::NetbirdMesh => {
                        if self.allow_wg_mesh_admin && self.admin_key_distinct_from_oracle {
                            self.admin_mesh_hmac_verifier
                                .as_ref()
                                .map(|mesh_v| (mesh_v, true))
                        } else {
                            None
                        }
                    }
                    ControlPeerKind::Remote => None,
                };
            }
            if oracle_matched {
                return Some((&self.oracle_signing_hmac_verifier, false));
            }
            return None;
        }
        if path == "/api/v1/ra/handshake" {
            if oracle_matched {
                return Some((&self.oracle_signing_hmac_verifier, false));
            }
            return None;
        }
        if oracle_matched {
            return Some((oracle_verifier, false));
        }
        if matches!(
            path,
            "/status"
                | "/api/v1/blind/heartbeat"
                | "/api/v1/blind/r255/pss/transport-pubkey"
                | "/api/v1/p256/keys"
                | "/api/v1/p256/tweaked-pubkey"
                | "/api/v1/p256/pss/transport-pubkey"
                | "/api/v1/rsa-dkim/keys"
        ) && let Some(ref admin_verifier) = self.admin_hmac_verifier
            && admin_matched
        {
            return match peer_kind {
                ControlPeerKind::LoopbackOrUnix => Some((admin_verifier, true)),
                ControlPeerKind::NetbirdMesh => {
                    if self.allow_wg_mesh_admin && self.admin_key_distinct_from_oracle {
                        self.admin_mesh_hmac_verifier
                            .as_ref()
                            .map(|mesh_v| (mesh_v, true))
                    } else {
                        None
                    }
                }
                ControlPeerKind::Remote => Some((admin_verifier, false)),
            };
        }
        None
    }

    pub async fn serve_unix_control(self: Arc<Self>, listener: UnixListener) -> io::Result<()> {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(pair) => pair,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let Ok(permit) = self.http_semaphore.clone().try_acquire_owned() else {
                drop(stream);
                continue;
            };
            let srv = Arc::clone(&self);
            tokio::spawn(async move {
                let _permit = permit;
                let _ = handle_http_stream(stream, ControlPeerKind::LoopbackOrUnix, srv).await;
            });
        }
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
            let peer_kind = match stream.peer_addr().map(|a| a.ip()) {
                Ok(ip) if ip.is_loopback() && !srv.disable_tcp_loopback_control => {
                    ControlPeerKind::LoopbackOrUnix
                }
                Ok(ip) if peer_is_mesh_cgnat(ip) => ControlPeerKind::NetbirdMesh,
                _ => ControlPeerKind::Remote,
            };
            tokio::spawn(async move {
                let _permit = permit;
                let _ = handle_http_stream(stream, peer_kind, srv).await;
            });
        }
    }
}

async fn handle_http_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    peer_kind: ControlPeerKind,
    srv: Arc<MonarchServer>,
) -> io::Result<()> {
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);
    let mut req_line_bytes = Vec::with_capacity(512);
    let mut line_bytes = Zeroizing::new(Vec::with_capacity(512));
    let mut head_buf = Zeroizing::new(Vec::with_capacity(2048));
    let mut conn_authenticated = false;

    loop {
        let head = match read_http_head(
            &mut reader,
            &mut req_line_bytes,
            &mut line_bytes,
            &mut head_buf,
            conn_authenticated,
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

        // HIGH-6: Unauthenticated /health always closes the connection so peers
        // cannot pin http_semaphore permits via keep-alive loops.
        if head.method == "GET" && path == "/health" {
            write_json_response(&mut write_half, 200, &json!({"ok": true}), false).await?;
            return Ok(());
        }

        srv.requests_total.fetch_add(1, Ordering::Relaxed);

        let Some((hmac_verifier, peer_is_control)) = srv.resolve_hmac_verifier_for_request(
            path,
            head.api_key_hdr.as_deref().map(String::as_str),
            head.key_id_hdr.as_deref(),
            peer_kind,
        ) else {
            srv.auth_failures_total.fetch_add(1, Ordering::Relaxed);
            write_json_response(
                &mut write_half,
                401,
                &json!({"success": false, "error": "unauthorized"}),
                false,
            )
            .await?;
            return Ok(());
        };

        if hmac_verifier.preflight_headers(&head).is_err() {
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

        let max_body_bytes = match (head.method.as_str(), path) {
            ("GET" | "DELETE" | "HEAD", _) => 0,
            ("POST", "/api/v1/frost/sign") => MAX_FROST_SIGN_HTTP_BODY_BYTES,
            ("POST", "/api/v1/p256/sign/r4" | "/api/v1/p256/presign/r4") => {
                MAX_P256_IKNP_HTTP_BODY_BYTES
            }
            ("POST", "/api/v1/p256/sign/r5" | "/api/v1/p256/presign/r5") => {
                MAX_P256_DKLS_HTTP_BODY_BYTES
            }
            _ => MAX_ORACLE_HTTP_BODY_BYTES,
        };

        if head.content_length > max_body_bytes {
            write_json_response(
                &mut write_half,
                413,
                &json!({"success": false, "error": "payload too large"}),
                false,
            )
            .await?;
            return Ok(());
        }

        let body_read_timeout = if head.api_key_hdr.is_none() && !conn_authenticated {
            HTTP_PRE_AUTH_HEAD_TIMEOUT
        } else {
            HTTP_REQUEST_READ_TIMEOUT
        };
        let mut body = match read_bounded_http_body(
            &mut reader,
            head.content_length,
            body_read_timeout,
        )
        .await?
        {
            Some(buf) => buf,
            None => return Ok(()),
        };

        if let Err(err) = hmac_verifier.verify_and_record(&head, &body) {
            zeroize_with_fence(&mut *body);
            if err == "nonce cache saturated" {
                write_json_response(
                    &mut write_half,
                    429,
                    &json!({"success": false, "error": "too many requests"}),
                    false,
                )
                .await?;
            } else {
                srv.auth_failures_total.fetch_add(1, Ordering::Relaxed);
                write_json_response(
                    &mut write_half,
                    401,
                    &json!({"success": false, "error": "unauthorized"}),
                    false,
                )
                .await?;
            }
            return Ok(());
        }

        conn_authenticated = true;

        // Enforce dead-man's switch before handling any signing/oracle request.
        if path != "/status" && path != "/metrics" && path != "/api/v1/blind/heartbeat" {
            let _ = srv.enforce_deadman_switch();
        }

        let verified_ra_peer: Option<VerifiedPeerIdentity> = if is_monarch_p256_signing_path(path) {
            match srv.verify_p256_ra_peer(&head, &body, peer_is_control) {
                Ok(peer) => peer,
                Err((status, err_code)) => {
                    zeroize_with_fence(&mut *body);
                    srv.auth_failures_total.fetch_add(1, Ordering::Relaxed);
                    write_json_response(
                        &mut write_half,
                        status,
                        &json!({"success": false, "error": err_code}),
                        keep_alive,
                    )
                    .await?;
                    continue;
                }
            }
        } else {
            None
        };

        match (head.method.as_str(), path) {
            ("GET", "/status") => {
                let mut status_obj = json!({
                    "ok": true,
                    "role": "monarch-oracle",
                    "started_at": srv.started_at_iso,
                    "oracle_only": true,
                    "ra_peer_mode": srv.ra_mode.read().map(|g| g.as_str()).unwrap_or("auto"),
                    "ra_peer_ready": srv.ra_identity.read().map(|g| g.is_some()).unwrap_or(false),
                    "ra_peer_error": srv.ra_last_error.read().ok().and_then(|g| g.clone()),
                    "ra_attested_sessions": srv.ra_sessions.active_count(),
                });
                srv.oracle.populate_status_fields(&mut status_obj);
                srv.frost.populate_status_fields(&mut status_obj);
                if let Some(obj) = status_obj.as_object_mut() {
                    obj.insert(
                        "p256_keys".to_string(),
                        json!(srv.p256.loaded_key_summaries()),
                    );
                    obj.insert(
                        "rsa_dkim_keys".to_string(),
                        json!(srv.rsa_dkim.loaded_key_summaries()),
                    );
                }
                write_json_response(&mut write_half, 200, &status_obj, keep_alive).await?;
            }
            ("POST", "/api/v1/ra/handshake") => {
                let (status, resp_json) = srv.handle_ra_handshake(&body);
                zeroize_with_fence(&mut *body);
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/blind/eval") => {
                let (status, resp_json) = srv.oracle.handle_eval(body).await;
                if status == 503 && resp_json["error"] == "monarch_auto_sealed" {
                    srv.frost.seal_all();
                    srv.p256.seal_all();
                    srv.rsa_dkim.seal_all();
                }
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/blind/eval-r255") => {
                let (status, resp_json) = srv.oracle.handle_eval_r255(body).await;
                if status == 503 && resp_json["error"] == "monarch_auto_sealed" {
                    srv.frost.seal_all();
                    srv.p256.seal_all();
                    srv.rsa_dkim.seal_all();
                }
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/blind/burner-encode") => {
                let (status, resp_json) = srv.oracle.handle_burner_encode(body);
                if status == 503 && resp_json["error"] == "monarch_auto_sealed" {
                    srv.frost.seal_all();
                    srv.p256.seal_all();
                    srv.rsa_dkim.seal_all();
                }
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/blind/burner-decode") => {
                let (status, resp_json) = srv.oracle.handle_burner_decode(body);
                if status == 503 && resp_json["error"] == "monarch_auto_sealed" {
                    srv.frost.seal_all();
                    srv.p256.seal_all();
                    srv.rsa_dkim.seal_all();
                }
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/blind/heartbeat") => {
                let (status, resp_json) = srv.oracle.handle_heartbeat(body, peer_is_control);
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("GET", "/api/v1/blind/r255/pss/transport-pubkey") => {
                let (status, resp_json) = srv.oracle.handle_r255_pss_transport_pubkey();
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/blind/r255/pss/propose") => {
                let (status, resp_json) = srv.oracle.handle_r255_pss_propose(body, peer_is_control);
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/blind/r255/pss/apply") => {
                let (status, resp_json) = srv.oracle.handle_r255_pss_apply(body, peer_is_control);
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/blind/unseal") => {
                let (status, resp_json) = srv.oracle.handle_unseal(body, peer_is_control);
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/blind/retire-previous") => {
                let (status, resp_json) = srv.oracle.handle_retire_previous(body, peer_is_control);
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/blind/seal") => {
                let (status, resp_json) = srv.oracle.handle_seal(body, peer_is_control);
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("GET", "/api/v1/frost/keys") => {
                let (status, resp_json) = srv.frost.handle_list_keys();
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/frost/commit") => {
                let (status, resp_json) = srv.frost.handle_commit(&mut body, peer_is_control);
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/frost/sign") => {
                let (status, resp_json) = srv.frost.handle_sign(&mut body, peer_is_control);
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/frost/unseal") => {
                let (status, resp_json) = srv.frost.handle_unseal(&mut body, peer_is_control);
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/frost/seal") => {
                let (status, resp_json) = srv.frost.handle_seal(&mut body, peer_is_control);
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/frost/dkg/round1") => {
                let (status, resp_json) = srv.frost.handle_dkg_round1(&mut body, peer_is_control);
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/frost/dkg/round2") => {
                let (status, resp_json) = srv.frost.handle_dkg_round2(&mut body, peer_is_control);
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/frost/dkg/finalize") => {
                let (status, resp_json) = srv.frost.handle_dkg_finalize(&mut body, peer_is_control);
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("GET", "/api/v1/p256/keys") => {
                let (status, resp_json) = srv.p256.handle_list_keys();
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/p256/tweaked-pubkey") => {
                let (status, resp_json) = srv.p256.handle_tweaked_pubkey(&mut body);
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/p256/unseal") => {
                let (status, resp_json) = srv.p256.handle_unseal(&mut body, peer_is_control);
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/p256/seal") => {
                let (status, resp_json) = srv.p256.handle_seal(&mut body, peer_is_control);
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/p256/sign/r1") => {
                let (status, resp_json) = srv.p256.handle_sign_r1(
                    &mut body,
                    peer_is_control,
                    verified_ra_peer.as_ref(),
                );
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/p256/sign/r2") => {
                let (status, resp_json) = srv.p256.handle_sign_r2(
                    &mut body,
                    peer_is_control,
                    verified_ra_peer.as_ref(),
                );
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/p256/sign/r3") => {
                let (status, resp_json) = srv.p256.handle_sign_r3(
                    &mut body,
                    peer_is_control,
                    verified_ra_peer.as_ref(),
                );
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/p256/sign/r4") => {
                let (status, resp_json) = srv.p256.handle_sign_r4(
                    &mut body,
                    peer_is_control,
                    verified_ra_peer.as_ref(),
                );
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/p256/sign/r5") => {
                let (status, resp_json) = srv.p256.handle_sign_r5(
                    &mut body,
                    peer_is_control,
                    verified_ra_peer.as_ref(),
                );
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/p256/presign/r2") => {
                let (status, resp_json) = srv.p256.handle_presign_r2(
                    &mut body,
                    peer_is_control,
                    verified_ra_peer.as_ref(),
                );
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/p256/presign/r3") => {
                let (status, resp_json) = srv.p256.handle_presign_r3(
                    &mut body,
                    peer_is_control,
                    verified_ra_peer.as_ref(),
                );
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/p256/presign/r4") => {
                let (status, resp_json) = srv.p256.handle_presign_r4(
                    &mut body,
                    peer_is_control,
                    verified_ra_peer.as_ref(),
                );
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/p256/presign/r5") => {
                let (status, resp_json) = srv.p256.handle_presign_r5(
                    &mut body,
                    peer_is_control,
                    verified_ra_peer.as_ref(),
                );
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/p256/presign/sign") => {
                let (status, resp_json) = srv.p256.handle_presign_sign(
                    &mut body,
                    peer_is_control,
                    verified_ra_peer.as_ref(),
                );
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/p256/ecdh-share") => {
                let (status, resp_json) = srv.p256.handle_ecdh_share(
                    &mut body,
                    peer_is_control,
                    verified_ra_peer.as_ref(),
                );
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("GET", "/api/v1/p256/pss/transport-pubkey") => {
                let (status, resp_json) = srv.p256.handle_pss_transport_pubkey();
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/p256/pss/propose") => {
                let (status, resp_json) = srv.p256.handle_pss_propose(&mut body, peer_is_control);
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/p256/pss/apply") => {
                let (status, resp_json) = srv.p256.handle_pss_apply(&mut body, peer_is_control);
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/p256/pss/recover-partial") => {
                let (status, resp_json) =
                    srv.p256.handle_pss_recover_partial(&mut body, peer_is_control);
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/p256/pss/recover-install") => {
                let (status, resp_json) =
                    srv.p256.handle_pss_recover_install(&mut body, peer_is_control);
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("GET", "/api/v1/rsa-dkim/keys") => {
                let (status, resp_json) = srv.rsa_dkim.handle_list_keys();
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/rsa-dkim/unseal") => {
                let (status, resp_json) = srv.rsa_dkim.handle_unseal(&mut body, peer_is_control);
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/rsa-dkim/seal") => {
                let (status, resp_json) = srv.rsa_dkim.handle_seal(&mut body, peer_is_control);
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            ("POST", "/api/v1/rsa-dkim/sign-partial") => {
                let (status, resp_json) = srv
                    .rsa_dkim
                    .handle_sign_partial_with_auth(&mut body, peer_is_control);
                write_json_response(&mut write_half, status, &resp_json, keep_alive).await?;
            }
            (
                _,
                "/api/v1/blind/eval"
                | "/api/v1/blind/eval-r255"
                | "/api/v1/blind/burner-encode"
                | "/api/v1/blind/burner-decode"
                | "/api/v1/blind/heartbeat"
                | "/api/v1/blind/r255/pss/transport-pubkey"
                | "/api/v1/blind/r255/pss/propose"
                | "/api/v1/blind/r255/pss/apply"
                | "/api/v1/blind/unseal"
                | "/api/v1/blind/retire-previous"
                | "/api/v1/blind/seal"
                | "/api/v1/frost/keys"
                | "/api/v1/frost/commit"
                | "/api/v1/frost/sign"
                | "/api/v1/frost/unseal"
                | "/api/v1/frost/seal"
                | "/api/v1/frost/dkg/round1"
                | "/api/v1/frost/dkg/round2"
                | "/api/v1/frost/dkg/finalize"
                | "/api/v1/p256/keys"
                | "/api/v1/p256/tweaked-pubkey"
                | "/api/v1/p256/unseal"
                | "/api/v1/p256/seal"
                | "/api/v1/p256/sign/r1"
                | "/api/v1/p256/sign/r2"
                | "/api/v1/p256/sign/r3"
                | "/api/v1/p256/sign/r4"
                | "/api/v1/p256/sign/r5"
                | "/api/v1/p256/presign/r2"
                | "/api/v1/p256/presign/r3"
                | "/api/v1/p256/presign/r4"
                | "/api/v1/p256/presign/r5"
                | "/api/v1/ra/handshake"
                | "/api/v1/p256/presign/sign"
                | "/api/v1/p256/ecdh-share"
                | "/api/v1/p256/pss/transport-pubkey"
                | "/api/v1/p256/pss/propose"
                | "/api/v1/p256/pss/apply"
                | "/api/v1/p256/pss/recover-partial"
                | "/api/v1/p256/pss/recover-install"
                | "/api/v1/rsa-dkim/keys"
                | "/api/v1/rsa-dkim/unseal"
                | "/api/v1/rsa-dkim/seal"
                | "/api/v1/rsa-dkim/sign-partial",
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
                     # TYPE monarch_auto_seals_total counter\n\
                     monarch_auto_seals_total {}\n\
                     # TYPE monarch_queries_last_hour gauge\n\
                     monarch_queries_last_hour {}\n\
                     # TYPE monarch_uptime_seconds gauge\n\
                     monarch_uptime_seconds {}\n",
                    srv.requests_total.load(Ordering::Relaxed),
                    srv.auth_failures_total.load(Ordering::Relaxed),
                    srv.oracle.rate_limited_count(),
                    srv.oracle.auto_seals_count(),
                    srv.oracle.queries_last_hour(),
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
    use tokio::net::TcpStream;

    async fn raw_call_unsigned(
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

    async fn raw_call(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        api_key: Option<&str>,
        body: Option<&str>,
    ) -> (u16, String) {
        static TEST_NONCE_SEQ: AtomicU64 = AtomicU64::new(1);
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let payload = body.unwrap_or("");
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\n");
        if let Some(k) = api_key {
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
                .to_string();
            let seq = TEST_NONCE_SEQ.fetch_add(1, Ordering::Relaxed);
            let nonce = format!("monarch-test-nonce-{}-{seq}", std::process::id());
            let sig = compute_http_hmac_sha256_hex(
                k.as_bytes(),
                method,
                path,
                &ts,
                &nonce,
                payload.as_bytes(),
            );
            req.push_str(&format!(
                "X-API-Key: {k}\r\n\
                 X-Elektrine-Timestamp: {ts}\r\n\
                 X-Elektrine-Nonce: {nonce}\r\n\
                 X-Elektrine-Signature: {sig}\r\n"
            ));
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
        let oracle_key = "standalone-test-key";
        let admin_key = "standalone-admin-key";
        let srv = MonarchServer::new_with_options(
            Zeroizing::new(oracle_key.into()),
            MonarchBlindOracleConfig::default(),
            HmacReplayVerifier::new(Zeroizing::new(oracle_key.as_bytes().to_vec()), true),
            Some(Zeroizing::new(admin_key.into())),
            false,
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
        // Oracle key MUST be rejected on control unseal.
        let (st, _) = raw_call(
            addr,
            "POST",
            "/api/v1/blind/unseal",
            Some(oracle_key),
            Some(&unseal_body),
        )
        .await;
        assert_eq!(st, 401);

        let (st, body) = raw_call(
            addr,
            "POST",
            "/api/v1/blind/unseal",
            Some(admin_key),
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

        let (st, body) = raw_call(addr, "GET", "/status", Some(oracle_key), None).await;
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
            Some(oracle_key),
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
            Some(admin_key),
            Some("{}"),
        )
        .await;
        assert_eq!(st, 200);

        handle.abort();
    }

    #[tokio::test]
    async fn loopback_control_rejects_oracle_key_when_admin_key_unset_unless_dev_opt_in() {
        let oracle_key = "oracle-only-key";
        let srv_default = MonarchServer::new_with_options(
            Zeroizing::new(oracle_key.into()),
            MonarchBlindOracleConfig::default(),
            HmacReplayVerifier::new(Zeroizing::new(oracle_key.as_bytes().to_vec()), true),
            None,
            false,
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let h1 = tokio::spawn({
            let srv = Arc::clone(&srv_default);
            async move {
                let _ = srv.serve_http(listener).await;
            }
        });
        let (st, _) = raw_call(
            addr,
            "POST",
            "/api/v1/blind/seal",
            Some(oracle_key),
            Some("{}"),
        )
        .await;
        assert_eq!(st, 401);
        h1.abort();

        // Explicit dev opt-in restores loopback oracle-key control for local testing.
        let srv_dev = MonarchServer::new_with_all_options(
            Zeroizing::new(oracle_key.into()),
            MonarchBlindOracleConfig::default(),
            HmacReplayVerifier::new(Zeroizing::new(oracle_key.as_bytes().to_vec()), true),
            None,
            false,
            true,
            false,
        );
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let h2 = tokio::spawn({
            let srv = Arc::clone(&srv_dev);
            async move {
                let _ = srv.serve_http(listener2).await;
            }
        });
        let (st, _) = raw_call(
            addr2,
            "POST",
            "/api/v1/blind/seal",
            Some(oracle_key),
            Some("{}"),
        )
        .await;
        assert_eq!(st, 200);
        h2.abort();
    }

    #[test]
    fn hmac_nonce_cache_fails_closed_when_saturated_without_evicting_unexpired_nonces() {
        let mut cache = HmacNonceCache::new();
        let now = 1_700_000_000i64;
        for i in 0..MAX_HMAC_NONCE_CACHE_ENTRIES {
            assert_eq!(
                cache.check_and_insert(&format!("nonce-{i:08}"), now, now),
                NonceInsertOutcome::Accepted
            );
        }
        // Cache is full of unexpired nonces: a brand-new nonce MUST fail closed (Saturated).
        assert_eq!(
            cache.check_and_insert("nonce-overflow-1", now, now),
            NonceInsertOutcome::Saturated
        );
        // Earliest unexpired nonce MUST still be present and rejected as Replayed (never evicted!).
        assert_eq!(
            cache.check_and_insert("nonce-00000000", now, now),
            NonceInsertOutcome::Replayed
        );
        // Once time advances past the skew window, expired nonces prune cleanly and new nonces succeed.
        let later = now + HTTP_HMAC_MAX_SKEW_SECS + 1;
        assert_eq!(
            cache.check_and_insert("nonce-after-expiry", later, later),
            NonceInsertOutcome::Accepted
        );
    }

    #[tokio::test]
    async fn read_http_head_caps_leading_empty_lines_and_enforces_single_deadline() {
        // 1 leading empty line (RFC 9112 §2.2) is accepted.
        let one_blank = b"\r\nGET /health HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let mut r1 = BufReader::new(&one_blank[..]);
        let mut rl = Vec::new();
        let mut lb = Zeroizing::new(Vec::new());
        let mut hb = Zeroizing::new(Vec::new());
        let out1 = read_http_head(&mut r1, &mut rl, &mut lb, &mut hb, false)
            .await
            .unwrap();
        assert!(matches!(out1, HttpHeadOutcome::Parsed(ref p) if p.raw_target == "/health"));

        // 2 leading empty lines must be rejected as InvalidFraming.
        let two_blanks = b"\r\n\r\nGET /health HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let mut r2 = BufReader::new(&two_blanks[..]);
        let out2 = read_http_head(&mut r2, &mut rl, &mut lb, &mut hb, false)
            .await
            .unwrap();
        assert!(matches!(out2, HttpHeadOutcome::InvalidFraming));

        // Non-resetting pre-auth single deadline across request line + headers.
        let (client, mut peer) = tokio::io::duplex(256);
        tokio::spawn(async move {
            let _ = peer.write_all(b"GET /status HTTP/1.1\r\n").await;
            tokio::time::sleep(Duration::from_millis(60)).await;
            let _ = peer.write_all(b"Host: localhost\r\n").await;
            tokio::time::sleep(Duration::from_millis(120)).await;
            let _ = peer.write_all(b"\r\n").await;
        });
        let mut slow_reader = BufReader::new(client);
        let out_timeout = read_http_head_with_timeouts(
            &mut slow_reader,
            &mut rl,
            &mut lb,
            &mut hb,
            Duration::from_millis(100),
            Duration::from_millis(100),
            true,
        )
        .await
        .unwrap();
        assert!(matches!(out_timeout, HttpHeadOutcome::EofOrTimeout));
    }

    #[tokio::test]
    async fn monarch_health_forces_connection_close_and_hmac_replay_guard() {
        let secret = "monarch-hmac-secret-key";
        let srv = MonarchServer::new_with_hmac_verifier(
            Zeroizing::new(secret.into()),
            MonarchBlindOracleConfig::default(),
            HmacReplayVerifier::new(Zeroizing::new(secret.as_bytes().to_vec()), true),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn({
            let srv = Arc::clone(&srv);
            async move {
                let _ = srv.serve_http(listener).await;
            }
        });

        // Unauthenticated GET /health with explicit keep-alive must still close.
        {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            stream
                .write_all(
                    b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n",
                )
                .await
                .unwrap();
            let mut resp = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut resp))
                .await
                .expect("/health must close socket instead of keeping connection alive")
                .unwrap();
            let s = String::from_utf8_lossy(&resp);
            assert!(s.starts_with("HTTP/1.1 200 OK\r\n"));
            assert!(
                s.to_ascii_lowercase().contains("connection: close"),
                "expected Connection: close on /health, got: {s}"
            );
        }

        // Unsigned request rejected when require_hmac = true.
        let (st, _) = raw_call_unsigned(addr, "GET", "/status", Some(secret), None).await;
        assert_eq!(st, 401);

        let now_ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .to_string();
        let nonce = "nonce-monarch-0001";
        let sig =
            compute_http_hmac_sha256_hex(secret.as_bytes(), "GET", "/status", &now_ts, nonce, b"");

        let send_signed = |ts: &str, n: &str, signature: &str| {
            let req = format!(
                "GET /status HTTP/1.1\r\nHost: localhost\r\nX-API-Key: {secret}\r\n\
                 X-Elektrine-Timestamp: {ts}\r\nX-Elektrine-Nonce: {n}\r\n\
                 X-Elektrine-Signature: {signature}\r\nConnection: close\r\n\r\n"
            );
            async move {
                let mut stream = TcpStream::connect(addr).await.unwrap();
                stream.write_all(req.as_bytes()).await.unwrap();
                let mut buf = Vec::new();
                stream.read_to_end(&mut buf).await.unwrap();
                let s = String::from_utf8_lossy(&buf);
                s.lines()
                    .next()
                    .unwrap()
                    .split_whitespace()
                    .nth(1)
                    .unwrap()
                    .parse::<u16>()
                    .unwrap()
            }
        };

        // Valid signed request succeeds.
        assert_eq!(send_signed(&now_ts, nonce, &sig).await, 200);
        // Replayed nonce fails 401.
        assert_eq!(send_signed(&now_ts, nonce, &sig).await, 401);
        // Bad signature fails 401.
        assert_eq!(
            send_signed(&now_ts, "nonce-monarch-0002", &"0".repeat(64)).await,
            401
        );
        // Stale timestamp fails 401.
        let stale_ts = (now_ts.parse::<i64>().unwrap() - 300).to_string();
        let stale_sig = compute_http_hmac_sha256_hex(
            secret.as_bytes(),
            "GET",
            "/status",
            &stale_ts,
            "nonce-monarch-0003",
            b"",
        );
        assert_eq!(
            send_signed(&stale_ts, "nonce-monarch-0003", &stale_sig).await,
            401
        );

        handle.abort();
    }

    #[tokio::test]
    async fn monarch_admin_api_key_and_unix_control_socket_isolate_control_endpoints() {
        let oracle_key = "oracle-data-plane-key";
        let admin_key = "monarch-admin-control-key";
        let srv = MonarchServer::new_with_options(
            Zeroizing::new(oracle_key.into()),
            MonarchBlindOracleConfig::default(),
            HmacReplayVerifier::new(Zeroizing::new(oracle_key.as_bytes().to_vec()), true),
            Some(Zeroizing::new(admin_key.into())),
            true,
        );

        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        let tcp_handle = tokio::spawn({
            let srv = Arc::clone(&srv);
            async move {
                let _ = srv.serve_http(tcp_listener).await;
            }
        });

        let sock_path = std::path::PathBuf::from(format!(
            "/tmp/mc-{}-{:08x}.sock",
            std::process::id(),
            uuid::Uuid::new_v4().as_u128() as u32
        ));
        let _ = std::fs::remove_file(&sock_path);
        let unix_listener = UnixListener::bind(&sock_path).unwrap();
        let unix_handle = tokio::spawn({
            let srv = Arc::clone(&srv);
            async move {
                let _ = srv.serve_unix_control(unix_listener).await;
            }
        });

        let build_req = |method: &str, path: &str, key: &str, nonce: &str, body: &str| {
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
                .to_string();
            let sig = compute_http_hmac_sha256_hex(
                key.as_bytes(),
                method,
                path,
                &ts,
                nonce,
                body.as_bytes(),
            );
            format!(
                "{method} {path} HTTP/1.1\r\nHost: localhost\r\nX-API-Key: {key}\r\n\
                 X-Elektrine-Timestamp: {ts}\r\nX-Elektrine-Nonce: {nonce}\r\n\
                 X-Elektrine-Signature: {sig}\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        };

        let send_tcp = |req: String| async move {
            let mut stream = TcpStream::connect(tcp_addr).await.unwrap();
            stream.write_all(req.as_bytes()).await.unwrap();
            let mut buf = Vec::new();
            stream.read_to_end(&mut buf).await.unwrap();
            let s = String::from_utf8_lossy(&buf);
            s.lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse::<u16>()
                .unwrap()
        };

        // 1. Regular oracle key can read /status over TCP.
        assert_eq!(
            send_tcp(build_req(
                "GET",
                "/status",
                oracle_key,
                "ctrl-nonce-0001",
                ""
            ))
            .await,
            200
        );

        // 2. Regular oracle key is REJECTED (401) on control endpoint /api/v1/blind/seal.
        assert_eq!(
            send_tcp(build_req(
                "POST",
                "/api/v1/blind/seal",
                oracle_key,
                "ctrl-nonce-0002",
                "{}"
            ))
            .await,
            401
        );

        // 3. Even with admin key, TCP loopback control is blocked (403) when disable_tcp_loopback_control = true.
        assert_eq!(
            send_tcp(build_req(
                "POST",
                "/api/v1/blind/seal",
                admin_key,
                "ctrl-nonce-0003",
                "{}"
            ))
            .await,
            403
        );

        // 4. Over the host-only Unix control socket, admin key succeeds (200) while oracle key is rejected (401).
        {
            let mut us = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
            us.write_all(
                build_req(
                    "POST",
                    "/api/v1/blind/seal",
                    oracle_key,
                    "ctrl-nonce-0004",
                    "{}",
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            let mut buf = Vec::new();
            us.read_to_end(&mut buf).await.unwrap();
            assert!(String::from_utf8_lossy(&buf).starts_with("HTTP/1.1 401 "));
        }
        {
            let mut us = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
            us.write_all(
                build_req(
                    "POST",
                    "/api/v1/blind/seal",
                    admin_key,
                    "ctrl-nonce-0005",
                    "{}",
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            let mut buf = Vec::new();
            us.read_to_end(&mut buf).await.unwrap();
            assert!(String::from_utf8_lossy(&buf).starts_with("HTTP/1.1 200 "));
        }

        tcp_handle.abort();
        unix_handle.abort();
        let _ = std::fs::remove_file(&sock_path);
    }

    #[tokio::test]
    async fn netbird_mesh_admin_control_requires_opt_in_distinct_admin_key_and_hmac() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        assert!(peer_is_netbird_cgnat(IpAddr::V4(Ipv4Addr::new(
            100, 64, 0, 1
        ))));
        assert!(peer_is_netbird_cgnat(IpAddr::V4(Ipv4Addr::new(
            100, 127, 255, 254
        ))));
        assert!(peer_is_netbird_cgnat(IpAddr::V6(
            Ipv4Addr::new(100, 99, 1, 2).to_ipv6_mapped()
        )));
        assert!(!peer_is_netbird_cgnat(IpAddr::V4(Ipv4Addr::new(
            100, 63, 255, 255
        ))));
        assert!(!peer_is_netbird_cgnat(IpAddr::V4(Ipv4Addr::new(
            100, 128, 0, 1
        ))));
        assert!(!peer_is_netbird_cgnat(IpAddr::V4(Ipv4Addr::new(
            192, 168, 1, 10
        ))));
        assert!(!peer_is_netbird_cgnat(IpAddr::V4(Ipv4Addr::new(
            94, 156, 77, 162
        ))));
        assert!(!peer_is_netbird_cgnat(IpAddr::V6(Ipv6Addr::LOCALHOST)));

        let oracle_key = "oracle-key-mesh-test";
        let admin_key = "admin-key-distinct-mesh-test";

        let run_stream = |srv: Arc<MonarchServer>, peer_kind: ControlPeerKind, req: String| async move {
            let (mut client, server) = tokio::io::duplex(4096);
            let h = tokio::spawn(async move {
                let _ = handle_http_stream(server, peer_kind, srv).await;
            });
            client.write_all(req.as_bytes()).await.unwrap();
            let _ = client.shutdown().await;
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await.unwrap();
            let _ = h.await;
            String::from_utf8_lossy(&resp)
                .lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse::<u16>()
                .unwrap()
        };

        let signed_seal = |key: &str, nonce: &str| {
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
                .to_string();
            let body = "{}";
            let sig = compute_http_hmac_sha256_hex(
                key.as_bytes(),
                "POST",
                "/api/v1/blind/seal",
                &ts,
                nonce,
                body.as_bytes(),
            );
            format!(
                "POST /api/v1/blind/seal HTTP/1.1\r\nHost: localhost\r\nX-API-Key: {key}\r\n\
                 X-Elektrine-Timestamp: {ts}\r\nX-Elektrine-Nonce: {nonce}\r\n\
                 X-Elektrine-Signature: {sig}\r\nContent-Type: application/json\r\n\
                 Content-Length: 2\r\nConnection: close\r\n\r\n{{}}"
            )
        };
        let unsigned_seal = |key: &str| {
            format!(
                "POST /api/v1/blind/seal HTTP/1.1\r\nHost: localhost\r\nX-API-Key: {key}\r\n\
                 Content-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
            )
        };

        // 1. Disabled by default: NetbirdMesh control request is rejected (401).
        let srv_default = MonarchServer::new_with_full_options(
            Zeroizing::new(oracle_key.to_string()),
            MonarchBlindOracleConfig::default(),
            HmacReplayVerifier::new(Zeroizing::new(oracle_key.as_bytes().to_vec()), false),
            Some(Zeroizing::new(admin_key.to_string())),
            false,
            false,
        );
        assert_eq!(
            run_stream(
                srv_default,
                ControlPeerKind::NetbirdMesh,
                signed_seal(admin_key, "mesh-nonce-0001")
            )
            .await,
            401
        );

        // 2. Enabled, but admin_key == oracle_key: rejected (401) because keys must be distinct.
        let srv_same_key = MonarchServer::new_with_full_options(
            Zeroizing::new(oracle_key.to_string()),
            MonarchBlindOracleConfig::default(),
            HmacReplayVerifier::new(Zeroizing::new(oracle_key.as_bytes().to_vec()), false),
            Some(Zeroizing::new(oracle_key.to_string())),
            false,
            true,
        );
        assert_eq!(
            run_stream(
                srv_same_key,
                ControlPeerKind::NetbirdMesh,
                signed_seal(oracle_key, "mesh-nonce-0002")
            )
            .await,
            401
        );

        // 3. Enabled with distinct admin_key (even with global require_hmac = false):
        let srv_mesh = MonarchServer::new_with_full_options(
            Zeroizing::new(oracle_key.to_string()),
            MonarchBlindOracleConfig::default(),
            HmacReplayVerifier::new(Zeroizing::new(oracle_key.as_bytes().to_vec()), false),
            Some(Zeroizing::new(admin_key.to_string())),
            false,
            true,
        );
        // Unsigned mesh admin request is REJECTED (401) - HMAC is mandatory on mesh control.
        assert_eq!(
            run_stream(
                Arc::clone(&srv_mesh),
                ControlPeerKind::NetbirdMesh,
                unsigned_seal(admin_key)
            )
            .await,
            401
        );
        // Public/Remote IP is REJECTED (403) even with valid signed admin_key.
        assert_eq!(
            run_stream(
                Arc::clone(&srv_mesh),
                ControlPeerKind::Remote,
                signed_seal(admin_key, "mesh-nonce-0003")
            )
            .await,
            403
        );
        // NetBird mesh IP with distinct admin_key + valid HMAC SUCCEEDS (200).
        assert_eq!(
            run_stream(
                Arc::clone(&srv_mesh),
                ControlPeerKind::NetbirdMesh,
                signed_seal(admin_key, "mesh-nonce-0004")
            )
            .await,
            200
        );
        // Replay of the exact same nonce is REJECTED (401).
        assert_eq!(
            run_stream(
                srv_mesh,
                ControlPeerKind::NetbirdMesh,
                signed_seal(admin_key, "mesh-nonce-0004")
            )
            .await,
            401
        );
    }

    #[test]
    fn wg_mesh_env_controls_mesh_admin_access() {
        assert!(!resolve_allow_mesh_admin(None));
        assert!(!resolve_allow_mesh_admin(Some("")));
        assert!(!resolve_allow_mesh_admin(Some("0")));
        assert!(resolve_allow_mesh_admin(Some("1")));
        assert!(resolve_allow_mesh_admin(Some("true")));
    }

    #[test]
    fn require_hmac_env_defaults_to_true_with_explicit_opt_out() {
        assert!(parse_http_require_hmac_env(None));
        assert!(parse_http_require_hmac_env(Some("")));
        assert!(parse_http_require_hmac_env(Some("1")));
        assert!(parse_http_require_hmac_env(Some("true")));
        assert!(!parse_http_require_hmac_env(Some("0")));
        assert!(!parse_http_require_hmac_env(Some("false")));
        assert!(!parse_http_require_hmac_env(Some("no")));
        assert!(!parse_http_require_hmac_env(Some("off")));
    }

    #[test]
    fn hmac_timestamp_i64_min_is_rejected_without_overflow() {
        let verifier = HmacReplayVerifier::new(Zeroizing::new(b"secret".to_vec()), true);
        let head = ParsedHttpHead {
            method: "POST".to_string(),
            raw_target: "/api/v1/blind/seal".to_string(),
            content_length: 0,
            client_wants_close: true,
            api_key_hdr: None,
            key_id_hdr: None,
            hmac_timestamp: Some(i64::MIN.to_string()),
            hmac_nonce: Some("nonce-12345678".to_string()),
            hmac_signature: Some("0".repeat(64)),
            ra_session_id: None,
            ra_signature: None,
        };
        assert_eq!(
            verifier.preflight_headers(&head),
            Err("expired X-Elektrine-Timestamp")
        );
    }

    #[tokio::test]
    async fn frost_and_p256_signing_endpoints_require_admin_hmac_verifier_and_mandatory_hmac() {
        let oracle_key = "oracle-signing-test-key";
        let admin_key = "admin-signing-test-key";

        let run_stream = |srv: Arc<MonarchServer>, peer_kind: ControlPeerKind, req: String| async move {
            let (mut client, server) = tokio::io::duplex(4096);
            let h = tokio::spawn(async move {
                let _ = handle_http_stream(server, peer_kind, srv).await;
            });
            client.write_all(req.as_bytes()).await.unwrap();
            let _ = client.shutdown().await;
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await.unwrap();
            let _ = h.await;
            String::from_utf8_lossy(&resp)
                .lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse::<u16>()
                .unwrap()
        };

        let signed_post = |path: &str, key: &str, nonce: &str, body: &str| {
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
                .to_string();
            let sig = compute_http_hmac_sha256_hex(
                key.as_bytes(),
                "POST",
                path,
                &ts,
                nonce,
                body.as_bytes(),
            );
            format!(
                "POST {path} HTTP/1.1\r\nHost: localhost\r\nX-API-Key: {key}\r\n\
                 X-Elektrine-Timestamp: {ts}\r\nX-Elektrine-Nonce: {nonce}\r\n\
                 X-Elektrine-Signature: {sig}\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        };
        let unsigned_post = |path: &str, key: &str, body: &str| {
            format!(
                "POST {path} HTTP/1.1\r\nHost: localhost\r\nX-API-Key: {key}\r\n\
                 Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        };

        // 1. When admin_hmac_verifier is missing (admin_api_key = None), ALL FROST & P-256
        //    signing endpoints MUST fail closed (401) even with a signed oracle key.
        let srv_no_admin = MonarchServer::new_with_options(
            Zeroizing::new(oracle_key.into()),
            MonarchBlindOracleConfig::default(),
            HmacReplayVerifier::new(Zeroizing::new(oracle_key.as_bytes().to_vec()), true),
            None,
            false,
        );
        for (idx, path) in [
            "/api/v1/frost/commit",
            "/api/v1/frost/sign",
            "/api/v1/p256/sign/r1",
            "/api/v1/p256/presign/sign",
        ]
        .iter()
        .enumerate()
        {
            assert_eq!(
                run_stream(
                    Arc::clone(&srv_no_admin),
                    ControlPeerKind::LoopbackOrUnix,
                    signed_post(path, oracle_key, &format!("noadmin-nonce-{idx:04}"), "{}"),
                )
                .await,
                401,
                "expected {path} to fail closed when admin_hmac_verifier is missing"
            );
        }

        // 2. When admin_hmac_verifier IS configured, even if global require_hmac = false,
        //    unsigned requests to FROST and P-256 signing endpoints MUST be rejected (401)
        //    on both loopback and mesh for both admin_key and oracle_key.
        let srv_with_admin = MonarchServer::new_with_full_options(
            Zeroizing::new(oracle_key.into()),
            MonarchBlindOracleConfig::default(),
            HmacReplayVerifier::new(Zeroizing::new(oracle_key.as_bytes().to_vec()), false),
            Some(Zeroizing::new(admin_key.into())),
            false,
            true,
        );
        assert_eq!(
            run_stream(
                Arc::clone(&srv_with_admin),
                ControlPeerKind::LoopbackOrUnix,
                unsigned_post("/api/v1/frost/commit", admin_key, r#"{"key_id":"kt_log"}"#),
            )
            .await,
            401
        );
        assert_eq!(
            run_stream(
                Arc::clone(&srv_with_admin),
                ControlPeerKind::NetbirdMesh,
                unsigned_post("/api/v1/frost/commit", admin_key, r#"{"key_id":"kt_log"}"#),
            )
            .await,
            401
        );
        assert_eq!(
            run_stream(
                Arc::clone(&srv_with_admin),
                ControlPeerKind::LoopbackOrUnix,
                unsigned_post(
                    "/api/v1/p256/sign/r1",
                    oracle_key,
                    r#"{"key_id":"tls_p256"}"#
                ),
            )
            .await,
            401
        );
        // Remote IP using admin_key on signing path is rejected (401).
        assert_eq!(
            run_stream(
                Arc::clone(&srv_with_admin),
                ControlPeerKind::Remote,
                signed_post(
                    "/api/v1/frost/commit",
                    admin_key,
                    "remote-admin-nonce-0001",
                    r#"{"key_id":"kt_log"}"#,
                ),
            )
            .await,
            401
        );
        // Properly HMAC-signed admin request over mesh passes auth (404 key not unsealed, not 401).
        assert_eq!(
            run_stream(
                Arc::clone(&srv_with_admin),
                ControlPeerKind::NetbirdMesh,
                signed_post(
                    "/api/v1/frost/commit",
                    admin_key,
                    "mesh-admin-sign-0001",
                    r#"{"key_id":"kt_log"}"#,
                ),
            )
            .await,
            404
        );
        // Properly HMAC-signed oracle request passes auth (404 key not unsealed, not 401).
        assert_eq!(
            run_stream(
                Arc::clone(&srv_with_admin),
                ControlPeerKind::LoopbackOrUnix,
                signed_post(
                    "/api/v1/frost/commit",
                    oracle_key,
                    "oracle-sign-0001",
                    r#"{"key_id":"kt_log"}"#,
                ),
            )
            .await,
            404
        );

        // /api/v1/p256/tweaked-pubkey is reachable by authenticated admin & oracle peers.
        let ceremony = crate::p256_tls::generate_p256_ceremony("tls_p256", 2, 3).unwrap();
        srv_with_admin
            .p256
            .unseal_token(&ceremony.node_tokens[0].1)
            .unwrap();
        assert_eq!(
            run_stream(
                Arc::clone(&srv_with_admin),
                ControlPeerKind::LoopbackOrUnix,
                signed_post(
                    "/api/v1/p256/tweaked-pubkey",
                    admin_key,
                    "admin-tweak-pk-0001",
                    r#"{"key_id":"tls_p256","tweak_domain":"example.com","tweak_epoch":1}"#,
                ),
            )
            .await,
            200
        );
        assert_eq!(
            run_stream(
                srv_with_admin,
                ControlPeerKind::LoopbackOrUnix,
                signed_post(
                    "/api/v1/p256/tweaked-pubkey",
                    oracle_key,
                    "oracle-tweak-pk-0002",
                    r#"{"key_id":"tls_p256","tweak_domain":"*.bad.example","tweak_epoch":1}"#,
                ),
            )
            .await,
            400
        );
    }

    #[tokio::test]
    async fn frost_sign_allows_large_config_bundle_body_while_other_endpoints_stay_64k_capped() {
        let oracle_key = "oracle-large-body-key";
        let admin_key = "admin-large-body-key";
        let srv = MonarchServer::new_with_full_options(
            Zeroizing::new(oracle_key.into()),
            MonarchBlindOracleConfig::default(),
            HmacReplayVerifier::new(Zeroizing::new(oracle_key.as_bytes().to_vec()), true),
            Some(Zeroizing::new(admin_key.into())),
            false,
            true,
        );

        let run_stream = |srv: Arc<MonarchServer>,
                          path: &'static str,
                          nonce: &'static str,
                          body: String| async move {
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
                .to_string();
            let sig = compute_http_hmac_sha256_hex(
                admin_key.as_bytes(),
                "POST",
                path,
                &ts,
                nonce,
                body.as_bytes(),
            );
            let req = format!(
                "POST {path} HTTP/1.1\r\nHost: localhost\r\nX-API-Key: {admin_key}\r\n\
                 X-Elektrine-Timestamp: {ts}\r\nX-Elektrine-Nonce: {nonce}\r\n\
                 X-Elektrine-Signature: {sig}\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let (mut client, server) = tokio::io::duplex(256 * 1024);
            let h = tokio::spawn(async move {
                let _ = handle_http_stream(server, ControlPeerKind::LoopbackOrUnix, srv).await;
            });
            let writer = tokio::spawn(async move {
                client.write_all(req.as_bytes()).await.unwrap();
                let _ = client.shutdown().await;
                let mut resp = Vec::new();
                client.read_to_end(&mut resp).await.unwrap();
                resp
            });
            let resp = writer.await.unwrap();
            let _ = h.await;
            String::from_utf8_lossy(&resp)
                .lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse::<u16>()
                .unwrap()
        };

        // 80 KiB body exceeds the 64 KiB cap on normal endpoints (413) but is accepted on /api/v1/frost/sign (400 JSON parse, not 413).
        let medium_body = format!("{{\"pad\":\"{}\"}}", "a".repeat(80 * 1024));
        assert_eq!(
            run_stream(
                Arc::clone(&srv),
                "/api/v1/frost/commit",
                "large-commit-0001",
                medium_body.clone(),
            )
            .await,
            413
        );
        assert_eq!(
            run_stream(
                Arc::clone(&srv),
                "/api/v1/frost/sign",
                "large-sign-0001",
                medium_body,
            )
            .await,
            400
        );

        // Exceeding MAX_FROST_SIGN_HTTP_BODY_BYTES is still rejected with 413 before reading the body.
        let huge_len = MAX_FROST_SIGN_HTTP_BODY_BYTES + 1;
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .to_string();
        let req_huge = format!(
            "POST /api/v1/frost/sign HTTP/1.1\r\nHost: localhost\r\nX-API-Key: {admin_key}\r\n\
             X-Elektrine-Timestamp: {ts}\r\nX-Elektrine-Nonce: huge-sign-0001\r\n\
             X-Elektrine-Signature: {}\r\nContent-Type: application/json\r\n\
             Content-Length: {huge_len}\r\nConnection: close\r\n\r\n",
            "0".repeat(64)
        );
        let (mut client, server) = tokio::io::duplex(4096);
        let srv_huge = Arc::clone(&srv);
        let h = tokio::spawn(async move {
            let _ = handle_http_stream(server, ControlPeerKind::LoopbackOrUnix, srv_huge).await;
        });
        client.write_all(req_huge.as_bytes()).await.unwrap();
        let _ = client.shutdown().await;
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        let _ = h.await;
        let code = String::from_utf8_lossy(&resp)
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap();
        assert_eq!(code, 413);
    }

    #[tokio::test]
    async fn x_elektrine_key_id_hmac_auth_succeeds_without_raw_api_key_and_rejects_unsigned() {
        let oracle_key = "oracle-key-id-test-secret";
        let admin_key = "admin-key-id-test-secret";
        let srv = MonarchServer::new_with_options(
            Zeroizing::new(oracle_key.to_string()),
            MonarchBlindOracleConfig::default(),
            HmacReplayVerifier::new(Zeroizing::new(oracle_key.as_bytes().to_vec()), false),
            Some(Zeroizing::new(admin_key.to_string())),
            false,
        );

        let send_req = |srv: Arc<MonarchServer>, raw: String| async move {
            let (mut client, server) = tokio::io::duplex(16 * 1024);
            let h = tokio::spawn(async move {
                let _ = handle_http_stream(server, ControlPeerKind::LoopbackOrUnix, srv).await;
            });
            client.write_all(raw.as_bytes()).await.unwrap();
            let _ = client.shutdown().await;
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await.unwrap();
            let _ = h.await;
            String::from_utf8_lossy(&resp)
                .lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse::<u16>()
                .unwrap()
        };

        // X-Elektrine-Key-Id WITHOUT HMAC signature MUST fail closed (401) even when
        // legacy hmac_verifier has require_hmac=false!
        let unsigned = "GET /api/v1/p256/keys HTTP/1.1\r\nHost: localhost\r\nX-Elektrine-Key-Id: oracle\r\nConnection: close\r\n\r\n".to_string();
        assert_eq!(send_req(Arc::clone(&srv), unsigned).await, 401);

        // X-Elektrine-Key-Id WITH valid HMAC signature succeeds without transmitting X-API-Key!
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .to_string();
        let nonce = "keyid-hmac-nonce-001";
        let sig = compute_http_hmac_sha256_hex(
            oracle_key.as_bytes(),
            "GET",
            "/api/v1/p256/pss/transport-pubkey",
            &ts,
            nonce,
            b"",
        );
        let signed = format!(
            "GET /api/v1/p256/pss/transport-pubkey HTTP/1.1\r\nHost: localhost\r\n\
             X-Elektrine-Key-Id: oracle\r\nX-Elektrine-Timestamp: {ts}\r\n\
             X-Elektrine-Nonce: {nonce}\r\nX-Elektrine-Signature: {sig}\r\n\
             Connection: close\r\n\r\n"
        );
        assert_eq!(send_req(Arc::clone(&srv), signed).await, 200);

        // MED-12: Replaying the exact same nonce via X-API-Key MUST be rejected (401)
        // because hmac_verifier and oracle_signing_hmac_verifier share ONE nonce cache!
        let replayed_via_api_key = format!(
            "GET /api/v1/p256/pss/transport-pubkey HTTP/1.1\r\nHost: localhost\r\n\
             X-API-Key: {oracle_key}\r\nX-Elektrine-Timestamp: {ts}\r\n\
             X-Elektrine-Nonce: {nonce}\r\nX-Elektrine-Signature: {sig}\r\n\
             Connection: close\r\n\r\n"
        );
        assert_eq!(send_req(Arc::clone(&srv), replayed_via_api_key).await, 401);
    }

    #[tokio::test]
    async fn shared_admin_hmac_nonce_cache_blocks_loopback_to_mesh_replay_and_caps_pre_auth_body() {
        let oracle_key = "oracle-shared-cache-secret";
        let admin_key = "admin-shared-cache-secret";
        let srv = MonarchServer::new_with_full_options(
            Zeroizing::new(oracle_key.to_string()),
            MonarchBlindOracleConfig::default(),
            HmacReplayVerifier::new(Zeroizing::new(oracle_key.as_bytes().to_vec()), true),
            Some(Zeroizing::new(admin_key.to_string())),
            false,
            true,
        );

        let send_with_peer = |srv: Arc<MonarchServer>, peer: ControlPeerKind, raw: String| async move {
            let (mut client, server) = tokio::io::duplex(16 * 1024);
            let h = tokio::spawn(async move {
                let _ = handle_http_stream(server, peer, srv).await;
            });
            client.write_all(raw.as_bytes()).await.unwrap();
            let _ = client.shutdown().await;
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await.unwrap();
            let _ = h.await;
            String::from_utf8_lossy(&resp)
                .lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse::<u16>()
                .unwrap()
        };

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .to_string();
        let admin_nonce = "admin-mesh-shared-0001";
        let admin_sig = compute_http_hmac_sha256_hex(
            admin_key.as_bytes(),
            "GET",
            "/api/v1/p256/keys",
            &ts,
            admin_nonce,
            b"",
        );
        let admin_req = format!(
            "GET /api/v1/p256/keys HTTP/1.1\r\nHost: localhost\r\n\
             X-Elektrine-Key-Id: admin\r\nX-Elektrine-Timestamp: {ts}\r\n\
             X-Elektrine-Nonce: {admin_nonce}\r\nX-Elektrine-Signature: {admin_sig}\r\n\
             Connection: close\r\n\r\n"
        );
        // First request on loopback succeeds (200).
        assert_eq!(
            send_with_peer(
                Arc::clone(&srv),
                ControlPeerKind::LoopbackOrUnix,
                admin_req.clone()
            )
            .await,
            200
        );
        // Replaying the exact same request on NetbirdMesh MUST be rejected (401)!
        assert_eq!(
            send_with_peer(Arc::clone(&srv), ControlPeerKind::NetbirdMesh, admin_req).await,
            401
        );

        // Tight pre-auth body caps: >128 KiB on /api/v1/frost/sign or /api/v1/p256/sign/r4
        // MUST return 413 before reading body bytes (no 2 MiB pre-auth buffering).
        assert_eq!(MAX_FROST_SIGN_HTTP_BODY_BYTES, 128 * 1024);
        assert_eq!(MAX_P256_IKNP_HTTP_BODY_BYTES, 128 * 1024);
        assert_eq!(MAX_P256_DKLS_HTTP_BODY_BYTES, 256 * 1024);
        let oversized_pre_auth = format!(
            "POST /api/v1/frost/sign HTTP/1.1\r\nHost: localhost\r\n\
             X-Elektrine-Key-Id: oracle\r\nX-Elektrine-Timestamp: {ts}\r\n\
             X-Elektrine-Nonce: preauth-cap-0001\r\nX-Elektrine-Signature: {}\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n",
            "0".repeat(64),
            MAX_FROST_SIGN_HTTP_BODY_BYTES + 1
        );
        assert_eq!(
            send_with_peer(
                Arc::clone(&srv),
                ControlPeerKind::Remote,
                oversized_pre_auth
            )
            .await,
            413
        );
    }
}
