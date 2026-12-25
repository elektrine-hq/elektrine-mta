use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use data_encoding::BASE64;
use ring::digest;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

use crate::waf;
use crate::xor::{
    recombine_shares, split_shares, verify_origin_auth, verify_split_edge_auth,
    DEFAULT_AUTH_WINDOW_SECS, MAX_SHARES, MIN_SHARES,
};

const MAX_HTTP_HEAD_BYTES: usize = 64 * 1024;
const DEFAULT_MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
const SESSION_TIMEOUT: Duration = Duration::from_secs(15);
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(30);
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub upstream_addr: String,
    pub required_shares: usize,
    pub origin_auth_secret: Option<String>,
    pub allowed_origins: Vec<String>,
    pub strict: bool,
    pub protected_prefixes: Vec<String>,
    pub local_waf: bool,
    pub max_body_bytes: usize,
    pub shell_html: Option<Vec<u8>>,
    pub shell_csp: Option<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            upstream_addr: "127.0.0.1:3000".to_string(),
            required_shares: 2,
            origin_auth_secret: None,
            allowed_origins: Vec::new(),
            strict: true,
            protected_prefixes: vec!["/login".to_string(), "/api/".to_string()],
            local_waf: true,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            shell_html: None,
            shell_csp: None,
        }
    }
}

pub struct FissionState {
    pub cfg: ServerConfig,
    exchanges: Mutex<HashMap<String, PendingExchange>>,
    ws_groups: Mutex<HashMap<String, PendingWsGroup>>,
}

struct PendingExchange {
    total_shares: usize,
    created_at: Instant,
    edges: HashSet<String>,
    slots: HashMap<usize, (Vec<u8>, oneshot::Sender<ExchangeReply>)>,
}

struct ExchangeReply {
    status: u16,
    body: String,
}

struct PendingWsGroup {
    total_shares: usize,
    path: String,
    created_at: Instant,
    edges: HashSet<String>,
    slots: HashMap<usize, TcpStream>,
}

#[derive(Debug, Deserialize)]
struct ShareExchangeReq {
    sid: String,
    slot: usize,
    #[serde(default)]
    shares: Option<usize>,
    share_b64: String,
}

#[derive(Debug, Serialize)]
struct ShareExchangeResp {
    sid: String,
    slot: usize,
    shares: usize,
    share_b64: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct InnerHttpRequest {
    method: String,
    path: String,
    #[serde(default)]
    headers: Vec<(String, String)>,
    #[serde(default)]
    body_b64: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct InnerHttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body_b64: String,
}

#[derive(Debug)]
struct ParsedHttpRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    extra: Vec<u8>,
}

impl FissionState {
    pub fn new(cfg: ServerConfig) -> Arc<Self> {
        Arc::new(Self {
            cfg,
            exchanges: Mutex::new(HashMap::new()),
            ws_groups: Mutex::new(HashMap::new()),
        })
    }
}

pub async fn serve(listener: TcpListener, state: Arc<FissionState>) -> io::Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            let _ = handle_connection(stream, st).await;
        });
    }
}

async fn handle_connection(mut stream: TcpStream, state: Arc<FissionState>) -> io::Result<()> {
    let req = match read_http_request(&mut stream, state.cfg.max_body_bytes * 2 + 65_536).await {
        Ok(Some(r)) => r,
        Ok(None) => return Ok(()),
        Err(status) => {
            write_json_response(&mut stream, status, r#"{"error":"bad_request"}"#, &[]).await?;
            return Ok(());
        }
    };

    let path_only = req.path.split('?').next().unwrap_or(req.path.as_str());
    let req_origin = header_value(&req.headers, "origin").map(|s| s.to_string());
    let cors = cors_headers(&state.cfg.allowed_origins, req_origin.as_deref());

    if path_only == "/health" && req.method == "GET" {
        let body = serde_json::json!({
            "ok": true,
            "shares": state.cfg.required_shares,
            "strict": state.cfg.strict,
            "local_waf": state.cfg.local_waf,
            "shell_enabled": state.cfg.shell_html.is_some(),
        })
        .to_string();
        return write_json_response(&mut stream, 200, &body, &cors).await;
    }

    if path_only == "/api/split-xor/v1/exchange" {
        if req.method == "OPTIONS" {
            return write_empty_response(&mut stream, 204, &cors).await;
        }
        if req.method != "POST" {
            return write_json_response(&mut stream, 405, r#"{"error":"method_not_allowed"}"#, &cors)
                .await;
        }
        return handle_xor_exchange(stream, state, req, cors).await;
    }

    if path_only == "/api/split-xor/v1/ws" && req.method == "GET" {
        return handle_xor_ws(stream, state, req).await;
    }

    // Serve RAM-cached Blind-L4 SRI HTML shell for `/` or `/index.html` when configured.
    if matches!(path_only, "/" | "/index.html")
        && req.method == "GET"
        && let Some(ref html) = state.cfg.shell_html
    {
        let mut extra_headers = vec![
            ("Content-Type".to_string(), "text/html; charset=utf-8".to_string()),
            ("Cache-Control".to_string(), "no-store".to_string()),
            ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
            ("X-Frame-Options".to_string(), "DENY".to_string()),
            ("Referrer-Policy".to_string(), "no-referrer".to_string()),
        ];
        if let Some(ref csp) = state.cfg.shell_csp {
            extra_headers.push(("Content-Security-Policy".to_string(), csp.clone()));
        }
        return write_raw_response(&mut stream, 200, html, &extra_headers).await;
    }

    // Strict fail-closed check for non-XOR requests to protected prefixes.
    if state.cfg.strict && is_protected_path(path_only, &state.cfg.protected_prefixes) {
        return write_json_response(
            &mut stream,
            403,
            r#"{"error":"fission_required","detail":"route requires m-of-m XOR across distinct edges"}"#,
            &cors,
        )
        .await;
    }

    // Transparent pass-through reverse proxy for non-protected routes.
    match forward_http_to_upstream(
        &state.cfg.upstream_addr,
        &req.method,
        &req.path,
        &req.headers,
        &req.body,
    )
    .await
    {
        Ok(resp) => {
            let body = BASE64
                .decode(resp.body_b64.as_bytes())
                .unwrap_or_default();
            write_raw_response(&mut stream, resp.status, &body, &resp.headers).await
        }
        Err(_) => {
            write_json_response(&mut stream, 502, r#"{"error":"upstream_unreachable"}"#, &cors)
                .await
        }
    }
}

async fn handle_xor_exchange(
    mut stream: TcpStream,
    state: Arc<FissionState>,
    req: ParsedHttpRequest,
    cors: Vec<(String, String)>,
) -> io::Result<()> {
    let Some(edge_id) = validate_edge_request(&state.cfg, &req) else {
        return write_json_response(
            &mut stream,
            403,
            r#"{"error":"edge_auth_failed"}"#,
            &cors,
        )
        .await;
    };

    let parsed: ShareExchangeReq = match serde_json::from_slice(&req.body) {
        Ok(v) => v,
        Err(_) => {
            return write_json_response(&mut stream, 400, r#"{"error":"invalid_json"}"#, &cors)
                .await;
        }
    };

    if !valid_sid(&parsed.sid) {
        return write_json_response(&mut stream, 400, r#"{"error":"invalid_sid"}"#, &cors).await;
    }

    let total_shares = parsed.shares.unwrap_or(state.cfg.required_shares);
    if total_shares < state.cfg.required_shares
        || !(MIN_SHARES..=MAX_SHARES).contains(&total_shares)
        || parsed.slot == 0
        || parsed.slot > total_shares
    {
        return write_json_response(&mut stream, 400, r#"{"error":"invalid_slot_or_shares"}"#, &cors)
            .await;
    }

    let share_bytes = match BASE64.decode(parsed.share_b64.as_bytes()) {
        Ok(b) if b.len() <= state.cfg.max_body_bytes + 65_536 => b,
        _ => {
            return write_json_response(&mut stream, 400, r#"{"error":"invalid_share_b64"}"#, &cors)
                .await;
        }
    };

    enum LockOutcome {
        Waiting,
        Ready(PendingExchange),
        Reject(u16, &'static str),
    }

    let (tx, rx) = oneshot::channel::<ExchangeReply>();
    let outcome = {
        let mut map = state.exchanges.lock().unwrap();
        let now = Instant::now();
        map.retain(|_, v| now.duration_since(v.created_at) < SESSION_TIMEOUT);

        let entry = map.entry(parsed.sid.clone()).or_insert_with(|| PendingExchange {
            total_shares,
            created_at: now,
            edges: HashSet::new(),
            slots: HashMap::new(),
        });

        if entry.total_shares != total_shares {
            let aborted = map.remove(&parsed.sid).unwrap();
            abort_exchange(aborted, 400, r#"{"error":"share_count_mismatch"}"#);
            LockOutcome::Reject(400, r#"{"error":"share_count_mismatch"}"#)
        } else if entry.edges.contains(&edge_id) {
            let aborted = map.remove(&parsed.sid).unwrap();
            abort_exchange(aborted, 403, r#"{"error":"distinct_edges_required"}"#);
            LockOutcome::Reject(403, r#"{"error":"distinct_edges_required"}"#)
        } else if entry.slots.contains_key(&parsed.slot) {
            LockOutcome::Reject(409, r#"{"error":"duplicate_slot"}"#)
        } else {
            entry.edges.insert(edge_id);
            entry.slots.insert(parsed.slot, (share_bytes, tx));
            if entry.slots.len() == entry.total_shares {
                LockOutcome::Ready(map.remove(&parsed.sid).unwrap())
            } else {
                LockOutcome::Waiting
            }
        }
    };

    match outcome {
        LockOutcome::Reject(status, body) => {
            return write_json_response(&mut stream, status, body, &cors).await;
        }
        LockOutcome::Ready(complete) => {
            let st_clone = Arc::clone(&state);
            let sid_clone = parsed.sid.clone();
            tokio::spawn(async move {
                process_complete_exchange(st_clone, sid_clone, complete).await;
            });
        }
        LockOutcome::Waiting => {}
    }

    match timeout(SESSION_TIMEOUT, rx).await {
        Ok(Ok(reply)) => write_json_response(&mut stream, reply.status, &reply.body, &cors).await,
        _ => {
            {
                let mut map = state.exchanges.lock().unwrap();
                map.remove(&parsed.sid);
            }
            write_json_response(&mut stream, 504, r#"{"error":"share_rendezvous_timeout"}"#, &cors)
                .await
        }
    }
}

fn abort_exchange(pending: PendingExchange, status: u16, body: &str) {
    for (_, (_, sender)) in pending.slots {
        let _ = sender.send(ExchangeReply {
            status,
            body: body.to_string(),
        });
    }
}

async fn process_complete_exchange(
    state: Arc<FissionState>,
    sid: String,
    mut complete: PendingExchange,
) {
    let m = complete.total_shares;
    let mut ordered_shares = Vec::with_capacity(m);
    let mut senders = Vec::with_capacity(m);

    for slot in 1..=m {
        if let Some((bytes, tx)) = complete.slots.remove(&slot) {
            ordered_shares.push(bytes);
            senders.push((slot, tx));
        } else {
            return;
        }
    }

    let plaintext = match recombine_shares(&ordered_shares) {
        Ok(p) => p,
        Err(err) => {
            let msg = format!(r#"{{"error":"{err}"}}"#);
            for (_, tx) in senders {
                let _ = tx.send(ExchangeReply {
                    status: 400,
                    body: msg.clone(),
                });
            }
            return;
        }
    };

    let inner: InnerHttpRequest = match serde_json::from_slice(&plaintext) {
        Ok(v) => v,
        Err(_) => {
            for (_, tx) in senders {
                let _ = tx.send(ExchangeReply {
                    status: 400,
                    body: r#"{"error":"invalid_inner_request"}"#.to_string(),
                });
            }
            return;
        }
    };

    if !inner.path.starts_with('/') || inner.path.contains(['\r', '\n']) {
        for (_, tx) in senders {
            let _ = tx.send(ExchangeReply {
                status: 400,
                body: r#"{"error":"invalid_inner_path"}"#.to_string(),
            });
        }
        return;
    }

    let inner_body = match BASE64.decode(inner.body_b64.as_bytes()) {
        Ok(b) => b,
        Err(_) => {
            for (_, tx) in senders {
                let _ = tx.send(ExchangeReply {
                    status: 400,
                    body: r#"{"error":"invalid_inner_body_b64"}"#.to_string(),
                });
            }
            return;
        }
    };

    let inner_resp = if state.cfg.local_waf
        && let Err(verdict) = waf::inspect_request(
            &inner.path,
            &inner.headers,
            &inner_body,
            state.cfg.max_body_bytes,
        )
    {
        let body = serde_json::json!({
            "error": "waf_blocked",
            "rule": verdict.rule,
            "detail": verdict.detail,
        })
        .to_string();
        InnerHttpResponse {
            status: 403,
            headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            body_b64: BASE64.encode(body.as_bytes()),
        }
    } else {
        match forward_http_to_upstream(
            &state.cfg.upstream_addr,
            &inner.method,
            &inner.path,
            &inner.headers,
            &inner_body,
        )
        .await
        {
            Ok(resp) => resp,
            Err(_) => InnerHttpResponse {
                status: 502,
                headers: vec![("Content-Type".to_string(), "application/json".to_string())],
                body_b64: BASE64.encode(br#"{"error":"upstream_error"}"#),
            },
        }
    };

    let resp_json = match serde_json::to_vec(&inner_resp) {
        Ok(v) => v,
        Err(_) => return,
    };

    let resp_shares = match split_shares(&resp_json, m) {
        Ok(s) => s,
        Err(_) => return,
    };

    for ((slot, tx), share) in senders.into_iter().zip(resp_shares.into_iter()) {
        let body = serde_json::to_string(&ShareExchangeResp {
            sid: sid.clone(),
            slot,
            shares: m,
            share_b64: BASE64.encode(&share),
        })
        .unwrap_or_default();
        let _ = tx.send(ExchangeReply { status: 200, body });
    }
}

async fn handle_xor_ws(
    mut stream: TcpStream,
    state: Arc<FissionState>,
    req: ParsedHttpRequest,
) -> io::Result<()> {
    let Some(edge_id) = validate_edge_request(&state.cfg, &req) else {
        return write_json_response(&mut stream, 403, r#"{"error":"edge_auth_failed"}"#, &[]).await;
    };

    let Some(ws_key) = header_value(&req.headers, "sec-websocket-key").map(|s| s.to_string()) else {
        return write_json_response(&mut stream, 400, r#"{"error":"missing_ws_key"}"#, &[]).await;
    };

    let query = req.path.split_once('?').map(|(_, q)| q).unwrap_or("");
    let params = parse_query(query);
    let sid = params.get("sid").cloned().unwrap_or_default();
    let slot: usize = params.get("slot").and_then(|s| s.parse().ok()).unwrap_or(0);
    let shares: usize = params
        .get("shares")
        .and_then(|s| s.parse().ok())
        .unwrap_or(state.cfg.required_shares);
    let target_path = params
        .get("path")
        .cloned()
        .unwrap_or_else(|| "/ws".to_string());

    if !valid_sid(&sid)
        || shares < state.cfg.required_shares
        || !(MIN_SHARES..=MAX_SHARES).contains(&shares)
        || slot == 0
        || slot > shares
        || !target_path.starts_with('/')
        || target_path.contains(['\r', '\n'])
    {
        return write_json_response(&mut stream, 400, r#"{"error":"invalid_ws_params"}"#, &[]).await;
    }

    // Complete RFC 6455 handshake on this edge leg.
    let accept = compute_ws_accept(&ws_key);
    let handshake = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    stream.write_all(handshake.as_bytes()).await?;

    let ready_group: Option<PendingWsGroup> = {
        let mut map = state.ws_groups.lock().unwrap();
        let now = Instant::now();
        map.retain(|_, g| now.duration_since(g.created_at) < SESSION_TIMEOUT);

        let group = map.entry(sid.clone()).or_insert_with(|| PendingWsGroup {
            total_shares: shares,
            path: target_path.clone(),
            created_at: now,
            edges: HashSet::new(),
            slots: HashMap::new(),
        });

        if group.total_shares != shares || group.edges.contains(&edge_id) || group.slots.contains_key(&slot) {
            let _ = map.remove(&sid);
            return Ok(());
        }
        group.edges.insert(edge_id);
        group.slots.insert(slot, stream);

        if group.slots.len() == group.total_shares {
            map.remove(&sid)
        } else {
            None
        }
    };

    if let Some(group) = ready_group {
        let upstream_addr = state.cfg.upstream_addr.clone();
        tokio::spawn(async move {
            let _ = run_ws_relay(upstream_addr, group).await;
        });
    }

    Ok(())
}

async fn run_ws_relay(upstream_addr: String, mut group: PendingWsGroup) -> io::Result<()> {
    let m = group.total_shares;
    let mut edge_streams = Vec::with_capacity(m);
    for slot in 1..=m {
        let Some(s) = group.slots.remove(&slot) else {
            return Ok(());
        };
        edge_streams.push(s);
    }

    // Connect to local upstream WebSocket server.
    let mut upstream = timeout(UPSTREAM_TIMEOUT, TcpStream::connect(&upstream_addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "upstream_ws_connect_timeout"))??;

    let mut nonce = [0u8; 16];
    let _ = getrandom::fill(&mut nonce);
    let client_key = BASE64.encode(&nonce);
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\n\r\n",
        group.path, upstream_addr, client_key
    );
    upstream.write_all(req.as_bytes()).await?;

    let mut resp_buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 512];
    loop {
        let n = upstream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        resp_buf.extend_from_slice(&tmp[..n]);
        if resp_buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if resp_buf.len() > 8192 {
            return Ok(());
        }
    }
    if !resp_buf.starts_with(b"HTTP/1.1 101") {
        return Ok(());
    }

    let (mut up_read, mut up_write) = upstream.into_split();

    let mut edge_rxs = Vec::with_capacity(m);
    let mut edge_writes = Vec::with_capacity(m);

    for edge in edge_streams {
        let (mut er, ew) = edge.into_split();
        let (tx, rx) = mpsc::channel::<(u8, Vec<u8>)>(32);
        tokio::spawn(async move {
            while let Ok(Some((opcode, payload))) = read_ws_frame(&mut er).await {
                if opcode == 0x8 {
                    break;
                }
                if tx.send((opcode, payload)).await.is_err() {
                    break;
                }
            }
        });
        edge_rxs.push(rx);
        edge_writes.push(ew);
    }

    // Client -> Upstream: read 1 frame from each of the m edges, XOR-recombine, write masked frame upstream.
    let c2u = tokio::spawn(async move {
        loop {
            let mut shares = Vec::with_capacity(m);
            let mut opcode = 0x2u8;
            for (idx, rx) in edge_rxs.iter_mut().enumerate() {
                let Some((op, data)) = rx.recv().await else {
                    return;
                };
                if idx == 0 {
                    opcode = op;
                }
                shares.push(data);
            }
            let Ok(plain) = recombine_shares(&shares) else {
                return;
            };
            // Convert XOR'd binary share frames into text if valid UTF-8 and opcode was text, else preserve opcode.
            if write_ws_frame(&mut up_write, opcode, &plain, true)
                .await
                .is_err()
            {
                return;
            }
        }
    });

    // Upstream -> Clients: read frame from upstream, split into m XOR shares, write to each edge.
    let u2c = tokio::spawn(async move {
        while let Ok(Some((opcode, payload))) = read_ws_frame(&mut up_read).await {
            if opcode == 0x8 {
                for ew in &mut edge_writes {
                    let _ = write_ws_frame(ew, 0x8, &[], false).await;
                }
                break;
            }
            let Ok(shares) = split_shares(&payload, m) else {
                break;
            };
            for (ew, share) in edge_writes.iter_mut().zip(shares.iter()) {
                // Edge legs carry binary XOR share frames (opcode 0x2).
                if write_ws_frame(ew, 0x2, share, false).await.is_err() {
                    return;
                }
            }
        }
    });

    let _ = tokio::select! {
        _ = c2u => {}
        _ = u2c => {}
    };
    Ok(())
}

async fn read_ws_frame<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
) -> io::Result<Option<(u8, Vec<u8>)>> {
    let mut hdr = [0u8; 2];
    if r.read_exact(&mut hdr).await.is_err() {
        return Ok(None);
    }
    let opcode = hdr[0] & 0x0f;
    let masked = (hdr[1] & 0x80) != 0;
    let mut len = (hdr[1] & 0x7f) as usize;
    if len == 126 {
        let mut ext = [0u8; 2];
        r.read_exact(&mut ext).await?;
        len = u16::from_be_bytes(ext) as usize;
    } else if len == 127 {
        let mut ext = [0u8; 8];
        r.read_exact(&mut ext).await?;
        len = u64::from_be_bytes(ext) as usize;
    }
    if len > DEFAULT_MAX_BODY_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "ws_frame_too_large"));
    }
    let mut mask = [0u8; 4];
    if masked {
        r.read_exact(&mut mask).await?;
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut payload).await?;
    }
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
    }
    Ok(Some((opcode, payload)))
}

async fn write_ws_frame<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    opcode: u8,
    payload: &[u8],
    mask_client: bool,
) -> io::Result<()> {
    let mut out = Vec::with_capacity(14 + payload.len());
    out.push(0x80 | (opcode & 0x0f));
    let mask_bit = if mask_client { 0x80 } else { 0x00 };
    if payload.len() < 126 {
        out.push(mask_bit | (payload.len() as u8));
    } else if payload.len() <= u16::MAX as usize {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    if mask_client {
        let mut mask = [0u8; 4];
        let _ = getrandom::fill(&mut mask);
        out.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ mask[i & 3]);
        }
    } else {
        out.extend_from_slice(payload);
    }
    w.write_all(&out).await
}

fn compute_ws_accept(key: &str) -> String {
    let mut input = String::with_capacity(key.len() + WS_GUID.len());
    input.push_str(key.trim());
    input.push_str(WS_GUID);
    let d = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, input.as_bytes());
    BASE64.encode(d.as_ref())
}

async fn forward_http_to_upstream(
    upstream_addr: &str,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> io::Result<InnerHttpResponse> {
    let mut stream = timeout(UPSTREAM_TIMEOUT, TcpStream::connect(upstream_addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "upstream_connect_timeout"))??;

    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: close\r\n");
    for (k, v) in headers {
        let lower = k.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host" | "connection" | "content-length" | "transfer-encoding"
        ) || k.contains(['\r', '\n'])
            || v.contains(['\r', '\n'])
        {
            continue;
        }
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH") {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }

    let mut raw = Vec::new();
    timeout(UPSTREAM_TIMEOUT, stream.read_to_end(&mut raw))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "upstream_read_timeout"))??;

    parse_http_response(&raw)
}

fn parse_http_response(raw: &[u8]) -> io::Result<InnerHttpResponse> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut headers);
    let body_offset = match resp.parse(raw) {
        Ok(httparse::Status::Complete(n)) => n,
        _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "bad_upstream_response")),
    };
    let status = resp.code.unwrap_or(502);
    let mut out_headers = Vec::new();
    let mut is_chunked = false;
    for h in resp.headers {
        let name = h.name.to_string();
        let val = String::from_utf8_lossy(h.value).to_string();
        let lower = name.to_ascii_lowercase();
        if lower == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
            is_chunked = true;
            continue;
        }
        if matches!(lower.as_str(), "connection" | "content-length") {
            continue;
        }
        out_headers.push((name, val));
    }
    let raw_body = &raw[body_offset..];
    let decoded_body = if is_chunked {
        decode_chunked(raw_body)
    } else {
        raw_body.to_vec()
    };
    Ok(InnerHttpResponse {
        status,
        headers: out_headers,
        body_b64: BASE64.encode(&decoded_body),
    })
}

fn decode_chunked(mut input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = input.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_str = std::str::from_utf8(&input[..pos])
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let Ok(size) = usize::from_str_radix(size_str, 16) else {
            break;
        };
        input = &input[pos + 2..];
        if size == 0 || input.len() < size {
            break;
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size..];
        if input.starts_with(b"\r\n") {
            input = &input[2..];
        }
    }
    out
}

async fn read_http_request(
    stream: &mut TcpStream,
    max_body: usize,
) -> Result<Option<ParsedHttpRequest>, u16> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let head_end;

    loop {
        let n = match timeout(Duration::from_secs(10), stream.read(&mut tmp)).await {
            Ok(Ok(0)) if buf.is_empty() => return Ok(None),
            Ok(Ok(0)) => return Err(400),
            Ok(Ok(n)) => n,
            _ => return Err(408),
        };
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            head_end = pos + 4;
            break;
        }
        if buf.len() > MAX_HTTP_HEAD_BYTES {
            return Err(431);
        }
    }

    let mut headers_arr = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers_arr);
    match req.parse(&buf[..head_end]) {
        Ok(httparse::Status::Complete(_)) => {}
        _ => return Err(400),
    }

    let method = req.method.ok_or(400u16)?.to_string();
    let path = req.path.ok_or(400u16)?.to_string();
    let mut headers = Vec::new();
    let mut content_length: usize = 0;

    for h in req.headers {
        let k = h.name.to_string();
        let v = String::from_utf8_lossy(h.value).to_string();
        if k.eq_ignore_ascii_case("content-length") {
            content_length = v.trim().parse().map_err(|_| 400u16)?;
        }
        headers.push((k, v));
    }

    if content_length > max_body {
        return Err(413);
    }

    while buf.len() < head_end + content_length {
        let n = match timeout(Duration::from_secs(10), stream.read(&mut tmp)).await {
            Ok(Ok(0)) => return Err(400),
            Ok(Ok(n)) => n,
            _ => return Err(408),
        };
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > head_end + max_body + 65_536 {
            return Err(413);
        }
    }

    let body = buf[head_end..head_end + content_length].to_vec();
    let extra = buf[head_end + content_length..].to_vec();
    Ok(Some(ParsedHttpRequest {
        method,
        path,
        headers,
        body,
        extra,
    }))
}

fn validate_edge_request(cfg: &ServerConfig, req: &ParsedHttpRequest) -> Option<String> {
    let edge_id = header_value(&req.headers, "x-elektrine-split-edge")?
        .trim()
        .to_string();
    if edge_id.is_empty() || edge_id.len() > 128 {
        return None;
    }

    if let Some(ref secret) = cfg.origin_auth_secret {
        let host = header_value(&req.headers, "host").unwrap_or("");
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let split_ok = header_value(&req.headers, "x-elektrine-split-edge-auth")
            .map(|val| {
                verify_split_edge_auth(
                    secret,
                    &edge_id,
                    &req.method,
                    host,
                    &req.path,
                    val,
                    now,
                    DEFAULT_AUTH_WINDOW_SECS,
                )
            })
            .unwrap_or(false);

        let origin_ok = header_value(&req.headers, "x-elektrine-origin-auth")
            .map(|val| {
                verify_origin_auth(
                    secret,
                    &req.method,
                    host,
                    &req.path,
                    val,
                    now,
                    DEFAULT_AUTH_WINDOW_SECS,
                )
            })
            .unwrap_or(false);

        if !split_ok && !origin_ok {
            return None;
        }
    }

    let _ = &req.extra;
    Some(edge_id)
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn valid_sid(sid: &str) -> bool {
    (16..=128).contains(&sid.len()) && sid.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_protected_path(path: &str, prefixes: &[String]) -> bool {
    prefixes.iter().any(|p| !p.is_empty() && path.starts_with(p.as_str()))
}

fn parse_query(query: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            out.insert(k.to_string(), percent_decode(v));
        }
    }
    out
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
                && let Ok(val) = u8::from_str_radix(hex, 16)
            {
                out.push(val);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn cors_headers(allowed: &[String], origin: Option<&str>) -> Vec<(String, String)> {
    let mut out = vec![("Vary".to_string(), "Origin".to_string())];
    if let Some(orig) = origin
        && (allowed.is_empty() || allowed.iter().any(|a| a == orig || a == "*"))
    {
        out.push(("Access-Control-Allow-Origin".to_string(), orig.to_string()));
        out.push((
            "Access-Control-Allow-Methods".to_string(),
            "POST, GET, OPTIONS".to_string(),
        ));
        out.push((
            "Access-Control-Allow-Headers".to_string(),
            "Content-Type".to_string(),
        ));
        out.push((
            "Access-Control-Allow-Credentials".to_string(),
            "true".to_string(),
        ));
    }
    out
}

async fn write_empty_response(
    stream: &mut TcpStream,
    status: u16,
    headers: &[(String, String)],
) -> io::Result<()> {
    write_raw_response(stream, status, b"", headers).await
}

async fn write_json_response(
    stream: &mut TcpStream,
    status: u16,
    body: &str,
    extra: &[(String, String)],
) -> io::Result<()> {
    let mut hdrs = vec![("Content-Type".to_string(), "application/json".to_string())];
    hdrs.extend_from_slice(extra);
    write_raw_response(stream, status, body.as_bytes(), &hdrs).await
}

async fn write_raw_response(
    stream: &mut TcpStream,
    status: u16,
    body: &[u8],
    headers: &[(String, String)],
) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        403 => "Forbidden",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        502 => "Bad Gateway",
        504 => "Gateway Timeout",
        _ => "Status",
    };
    let mut out = format!("HTTP/1.1 {status} {reason}\r\nConnection: close\r\n");
    for (k, v) in headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    stream.write_all(out.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xor::sign_split_edge_auth;

    async fn spawn_mock_backend() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let Ok(Some(req)) = read_http_request(&mut sock, 1024 * 1024).await else {
                        return;
                    };
                    if req.path == "/ws" {
                        if let Some(key) = header_value(&req.headers, "sec-websocket-key") {
                            let accept = compute_ws_accept(key);
                            let hs = format!(
                                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                            );
                            let _ = sock.write_all(hs.as_bytes()).await;
                            while let Ok(Some((op, payload))) = read_ws_frame(&mut sock).await {
                                if op == 0x8 {
                                    break;
                                }
                                let mut reply = b"echo:".to_vec();
                                reply.extend_from_slice(&payload);
                                let _ = write_ws_frame(&mut sock, 0x1, &reply, false).await;
                            }
                        }
                        return;
                    }
                    let resp_body = serde_json::json!({
                        "method": req.method,
                        "path": req.path,
                        "echo": String::from_utf8_lossy(&req.body),
                    })
                    .to_string();
                    let _ = write_json_response(&mut sock, 200, &resp_body, &[]).await;
                });
            }
        });
        addr
    }

    async fn post_share(
        addr: &str,
        edge_id: &str,
        secret: Option<&str>,
        sid: &str,
        slot: usize,
        shares: usize,
        share: &[u8],
    ) -> (u16, String) {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let body = serde_json::json!({
            "sid": sid,
            "slot": slot,
            "shares": shares,
            "share_b64": BASE64.encode(share),
        })
        .to_string();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let auth_hdr = secret
            .map(|sec| {
                let sig = sign_split_edge_auth(
                    sec,
                    edge_id,
                    "POST",
                    "edge.customer.test",
                    "/api/split-xor/v1/exchange",
                    now,
                );
                format!("X-Elektrine-Split-Edge-Auth: {sig}\r\n")
            })
            .unwrap_or_default();
        let raw_req = format!(
            "POST /api/split-xor/v1/exchange HTTP/1.1\r\nHost: edge.customer.test\r\nContent-Type: application/json\r\nX-Elektrine-Split-Edge: {edge_id}\r\n{auth_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        s.write_all(raw_req.as_bytes()).await.unwrap();
        let mut raw_resp = Vec::new();
        s.read_to_end(&mut raw_resp).await.unwrap();
        let parsed = parse_http_response(&raw_resp).unwrap();
        let text = String::from_utf8(BASE64.decode(parsed.body_b64.as_bytes()).unwrap()).unwrap();
        (parsed.status, text)
    }

    #[tokio::test]
    async fn end_to_end_3_of_3_xor_with_auth_waf_strict_and_shell() {
        let backend = spawn_mock_backend().await;
        let secret = "super-origin-secret";
        let state = FissionState::new(ServerConfig {
            upstream_addr: backend,
            required_shares: 3,
            origin_auth_secret: Some(secret.to_string()),
            allowed_origins: vec!["https://customer.test".to_string()],
            strict: true,
            protected_prefixes: vec!["/login".to_string(), "/api/".to_string()],
            local_waf: true,
            max_body_bytes: 1024 * 1024,
            shell_html: Some(b"<!doctype html><html><body>SHELL</body></html>".to_vec()),
            shell_csp: Some("default-src 'none'".to_string()),
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let _ = serve(listener, state).await;
        });

        // 1. Direct GET / serves RAM-cached Blind-L4 HTML shell with CSP.
        let mut s = TcpStream::connect(&addr).await.unwrap();
        s.write_all(b"GET / HTTP/1.1\r\nHost: customer.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).await.unwrap();
        let resp = parse_http_response(&raw).unwrap();
        assert_eq!(resp.status, 200);
        assert!(BASE64.decode(resp.body_b64.as_bytes()).unwrap().ends_with(b"SHELL</body></html>"));

        // 2. Direct non-XOR POST /login fails closed (403 fission_required).
        let mut s2 = TcpStream::connect(&addr).await.unwrap();
        s2.write_all(b"POST /login HTTP/1.1\r\nHost: customer.test\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi")
            .await
            .unwrap();
        let mut raw2 = Vec::new();
        s2.read_to_end(&mut raw2).await.unwrap();
        assert_eq!(parse_http_response(&raw2).unwrap().status, 403);

        // 3. 3-of-3 XOR across 3 distinct authenticated edges succeeds.
        let inner = serde_json::to_vec(&InnerHttpRequest {
            method: "POST".to_string(),
            path: "/login".to_string(),
            headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            body_b64: BASE64.encode(br#"{"user":"alice"}"#),
        })
        .unwrap();
        let shares = split_shares(&inner, 3).unwrap();
        let sid = "aabbccddeeff00112233445566778899";

        let (r1, r2, r3) = tokio::join!(
            post_share(&addr, "edge-ca-01", Some(secret), sid, 1, 3, &shares[0]),
            post_share(&addr, "edge-nl-01", Some(secret), sid, 2, 3, &shares[1]),
            post_share(&addr, "edge-jp-01", Some(secret), sid, 3, 3, &shares[2]),
        );
        assert_eq!(r1.0, 200);
        assert_eq!(r2.0, 200);
        assert_eq!(r3.0, 200);

        let rs: Vec<Vec<u8>> = [&r1.1, &r2.1, &r3.1]
            .iter()
            .map(|txt| {
                let v: serde_json::Value = serde_json::from_str(txt).unwrap();
                BASE64.decode(v["share_b64"].as_str().unwrap().as_bytes()).unwrap()
            })
            .collect();
        let recombined: InnerHttpResponse =
            serde_json::from_slice(&recombine_shares(&rs).unwrap()).unwrap();
        assert_eq!(recombined.status, 200);
        let body_txt = String::from_utf8(BASE64.decode(recombined.body_b64.as_bytes()).unwrap()).unwrap();
        assert!(body_txt.contains("alice"));

        // 4. Duplicate edge fails closed (403 distinct_edges_required).
        let sid_dup = "11223344556677889900aabbccddeeff";
        let (d1, d2) = tokio::join!(
            post_share(&addr, "edge-ca-01", Some(secret), sid_dup, 1, 3, &shares[0]),
            post_share(&addr, "edge-ca-01", Some(secret), sid_dup, 2, 3, &shares[1]),
        );
        assert_eq!(d1.0, 403);
        assert_eq!(d2.0, 403);

        // 5. Local WAF catches SQLi AFTER XOR recombination.
        let sqli_inner = serde_json::to_vec(&InnerHttpRequest {
            method: "GET".to_string(),
            path: "/api/users?q=1' OR '1'='1".to_string(),
            headers: vec![],
            body_b64: String::new(),
        })
        .unwrap();
        let sqli_shares = split_shares(&sqli_inner, 3).unwrap();
        let sid_waf = "ffeeddccbbaa99887766554433221100";
        let (w1, w2, w3) = tokio::join!(
            post_share(&addr, "edge-ca-01", Some(secret), sid_waf, 1, 3, &sqli_shares[0]),
            post_share(&addr, "edge-nl-01", Some(secret), sid_waf, 2, 3, &sqli_shares[1]),
            post_share(&addr, "edge-jp-01", Some(secret), sid_waf, 3, 3, &sqli_shares[2]),
        );
        assert_eq!(w1.0, 200);
        let wrs: Vec<Vec<u8>> = [&w1.1, &w2.1, &w3.1]
            .iter()
            .map(|txt| {
                let v: serde_json::Value = serde_json::from_str(txt).unwrap();
                BASE64.decode(v["share_b64"].as_str().unwrap().as_bytes()).unwrap()
            })
            .collect();
        let waf_resp: InnerHttpResponse =
            serde_json::from_slice(&recombine_shares(&wrs).unwrap()).unwrap();
        assert_eq!(waf_resp.status, 403);
    }

    #[tokio::test]
    async fn end_to_end_2_of_2_websocket_xor_relay() {
        let backend = spawn_mock_backend().await;
        let state = FissionState::new(ServerConfig {
            upstream_addr: backend,
            required_shares: 2,
            origin_auth_secret: None,
            ..ServerConfig::default()
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let _ = serve(listener, state).await;
        });

        let sid = "0123456789abcdef0123456789abcdef";
        let mut s1 = TcpStream::connect(&addr).await.unwrap();
        let mut s2 = TcpStream::connect(&addr).await.unwrap();

        let hs1 = format!(
            "GET /api/split-xor/v1/ws?sid={sid}&slot=1&shares=2&path=/ws HTTP/1.1\r\nHost: e1.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nX-Elektrine-Split-Edge: ca-edge-01\r\n\r\n"
        );
        let hs2 = format!(
            "GET /api/split-xor/v1/ws?sid={sid}&slot=2&shares=2&path=/ws HTTP/1.1\r\nHost: e2.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nX-Elektrine-Split-Edge: nl-edge-01\r\n\r\n"
        );
        s1.write_all(hs1.as_bytes()).await.unwrap();
        s2.write_all(hs2.as_bytes()).await.unwrap();

        let mut b1 = [0u8; 256];
        let mut b2 = [0u8; 256];
        let n1 = s1.read(&mut b1).await.unwrap();
        let n2 = s2.read(&mut b2).await.unwrap();
        assert!(b1[..n1].starts_with(b"HTTP/1.1 101"));
        assert!(b2[..n2].starts_with(b"HTTP/1.1 101"));

        let shares = split_shares(b"secret-chat-msg", 2).unwrap();
        write_ws_frame(&mut s1, 0x2, &shares[0], true).await.unwrap();
        write_ws_frame(&mut s2, 0x2, &shares[1], true).await.unwrap();

        let (_, r1) = read_ws_frame(&mut s1).await.unwrap().unwrap();
        let (_, r2) = read_ws_frame(&mut s2).await.unwrap().unwrap();
        let plain = recombine_shares(&[r1, r2]).unwrap();
        assert_eq!(plain, b"echo:secret-chat-msg");
    }
}
