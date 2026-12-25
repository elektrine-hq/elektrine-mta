//! Monarch 2-of-N Threshold ECDSA P-256 (`rustls::sign::SigningKey` + `Signer`)
//! for `elektrine-edge`.
//!
//! Eliminates single-host TLS private key custody on Confidential Edge nodes:
//! - The edge node holds ONLY the public leaf certificate chain (P-256 leaf key)
//!   and NEVER possesses the TLS private key in RAM or disk.
//! - On every TLS 1.3 handshake `CertificateVerify`, `rustls` invokes
//!   `MonarchThresholdP256TlsSigner::sign(message)` with the RFC 8446 server
//!   `CertificateVerify` preimage.
//! - This signer executes the 5-round interactive 2-of-N P-256 threshold ECDSA
//!   signing protocol across pooled keep-alive WireGuard connections to Monarch
//!   nodes with `requester_node_id: self.node_id`.
//! - If Monarch quarantines this edge node (unexpected reboot or `CHIP_ID` swap),
//!   Monarch returns HTTP 403 and the TLS 1.3 handshake fails closed immediately.

use std::collections::{HashMap, VecDeque};
use std::env;
use std::fs;
use std::io::{BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use data_encoding::{BASE64, HEXLOWER, HEXLOWER_PERMISSIVE};
use ed25519_dalek::{Signer as Ed25519Signer, SigningKey as Ed25519SigningKey};
use elektrine_core::{
    P256Scalar, finalize_p256_threshold_signature, hmac_sha256_slices,
    is_valid_tls13_server_cert_verify_preimage,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, SubjectPublicKeyInfoDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{Error as RustlsError, ServerConfig, SignatureAlgorithm, SignatureScheme};
use serde_json::{Value as JsonValue, json};
use sha2::{Digest, Sha256};
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

use crate::attest::{sha256_hex, spki_sha256_from_pem};
use crate::enclave_tls::{
    RENEW_BEFORE_EXPIRY_SECS, assemble_pkcs10_p256_csr_pem, atomic_write, build_p256_spki_der,
    build_pkcs10_csr_cri_der, parse_leaf_not_after_unix,
};

const THRESHOLD_TLS_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const THRESHOLD_TLS_RPC_TIMEOUT: Duration = Duration::from_secs(4);
const MONARCH_NODE_COOLDOWN: Duration = Duration::from_secs(30);
const MAX_MONARCH_RESP_BYTES: usize = 256 * 1024;
const PRESIG_POOL_TARGET: usize = 64;
const PRESIG_POOL_LOW_WATERMARK: usize = 48;
const PRESIG_REFILL_WORKERS: usize = 4;
const MAX_IDLE_CONNS_PER_URL: usize = 16;
const PRESIG_MAX_AGE: Duration = Duration::from_secs(90);

fn run_blocking_monarch<T, F: FnOnce() -> T>(f: F) -> T {
    if tokio::runtime::Handle::try_current()
        .is_ok_and(|h| h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread)
    {
        tokio::task::block_in_place(f)
    } else {
        f()
    }
}

/// Per-URL persistent HTTP/1.1 keep-alive connection pool to Monarch nodes so
/// concurrent TLS handshakes reuse WireGuard TCP connections without serializing,
/// with automatic per-node health cooldown so one unreachable Monarch node never
/// stalls 2-of-3 quorum failover.
#[derive(Default)]
struct MonarchConnPool {
    idle: Mutex<HashMap<String, Vec<MonarchKeepAliveConn>>>,
    unhealthy_until: Mutex<HashMap<String, Instant>>,
}

impl std::fmt::Debug for MonarchConnPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MonarchConnPool").finish_non_exhaustive()
    }
}

impl MonarchConnPool {
    fn is_unhealthy(&self, base_url: &str) -> bool {
        let now = Instant::now();
        if let Ok(mut guard) = self.unhealthy_until.lock() {
            if let Some(&deadline) = guard.get(base_url) {
                if now < deadline {
                    return true;
                }
                guard.remove(base_url);
            }
        }
        false
    }

    fn mark_unhealthy(&self, base_url: &str) {
        if let Ok(mut guard) = self.unhealthy_until.lock() {
            guard.insert(base_url.to_string(), Instant::now() + MONARCH_NODE_COOLDOWN);
        }
        if let Ok(mut idle) = self.idle.lock() {
            idle.remove(base_url);
        }
    }

    fn mark_healthy(&self, base_url: &str) {
        if let Ok(mut guard) = self.unhealthy_until.lock() {
            guard.remove(base_url);
        }
    }

    fn ordered_pairs(&self, urls: &[String]) -> Vec<(usize, usize)> {
        let n = urls.len();
        let mut pairs = Vec::with_capacity(n.saturating_mul(n.saturating_sub(1)) / 2);
        for i in 0..n {
            for j in (i + 1)..n {
                let bad = usize::from(self.is_unhealthy(&urls[i]))
                    + usize::from(self.is_unhealthy(&urls[j]));
                pairs.push((bad, i, j));
            }
        }
        pairs.sort_unstable();
        pairs.into_iter().map(|(_, i, j)| (i, j)).collect()
    }

    fn checkout(&self, base_url: &str) -> Result<MonarchKeepAliveConn, String> {
        if let Ok(mut guard) = self.idle.lock()
            && let Some(list) = guard.get_mut(base_url)
            && let Some(conn) = list.pop()
        {
            return Ok(conn);
        }
        MonarchKeepAliveConn::new(base_url)
    }

    fn checkin(&self, base_url: &str, conn: MonarchKeepAliveConn) {
        if conn.stream.is_none() {
            return;
        }
        if let Ok(mut guard) = self.idle.lock() {
            let list = guard.entry(base_url.to_string()).or_default();
            if list.len() < MAX_IDLE_CONNS_PER_URL {
                list.push(conn);
            }
        }
    }

    fn post_json(
        &self,
        base_url: &str,
        path: &str,
        api_key: &str,
        body: &[u8],
        keep_alive: bool,
    ) -> Result<(u16, JsonValue), String> {
        let mut conn = self.checkout(base_url)?;
        let res = conn.post_json(path, api_key, body, keep_alive);
        match &res {
            Ok((status, _)) if *status == 200 => {
                self.mark_healthy(base_url);
                if keep_alive {
                    self.checkin(base_url, conn);
                }
            }
            Ok((status, _)) if *status >= 500 => {
                self.mark_unhealthy(base_url);
            }
            Ok(_) => {
                if keep_alive {
                    self.checkin(base_url, conn);
                }
            }
            Err(_) => {
                self.mark_unhealthy(base_url);
            }
        }
        res
    }
}

struct MonarchKeepAliveConn {
    host_port: String,
    addr: std::net::SocketAddr,
    stream: Option<TcpStream>,
}

impl MonarchKeepAliveConn {
    fn new(base_url: &str) -> Result<Self, String> {
        let trimmed = base_url.trim().trim_end_matches('/');
        let rest = trimmed.strip_prefix("http://").ok_or_else(|| {
            "Threshold-TLS Monarch URL must be internal WireGuard/loopback http://".to_string()
        })?;
        let host_port = rest.split('/').next().unwrap_or(rest).to_string();
        let addr: std::net::SocketAddr = host_port
            .parse()
            .map_err(|_| format!("invalid Monarch socket address: {host_port}"))?;
        let allowed = match addr.ip() {
            std::net::IpAddr::V4(v4) => {
                let o = v4.octets();
                v4.is_loopback() || (o[0] == 100 && (64..=127).contains(&o[1]))
            }
            std::net::IpAddr::V6(v6) => v6.is_loopback(),
        };
        if !allowed {
            return Err(format!(
                "refusing non-loopback/non-CGNAT Monarch URL: {host_port}"
            ));
        }
        Ok(Self {
            host_port,
            addr,
            stream: None,
        })
    }

    fn connect(&mut self) -> Result<&mut TcpStream, String> {
        if self.stream.is_none() {
            let stream = TcpStream::connect_timeout(&self.addr, THRESHOLD_TLS_CONNECT_TIMEOUT)
                .map_err(|e| format!("connect {} failed: {e}", self.addr))?;
            let _ = stream.set_read_timeout(Some(THRESHOLD_TLS_RPC_TIMEOUT));
            let _ = stream.set_write_timeout(Some(THRESHOLD_TLS_RPC_TIMEOUT));
            let _ = stream.set_nodelay(true);
            self.stream = Some(stream);
        }
        Ok(self.stream.as_mut().expect("stream initialized"))
    }

    fn post_json(
        &mut self,
        path: &str,
        api_key: &str,
        body: &[u8],
        keep_alive: bool,
    ) -> Result<(u16, JsonValue), String> {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
            .to_string();
        let mut nonce_raw = [0u8; 16];
        getrandom::fill(&mut nonce_raw).map_err(|e| format!("CSPRNG failed: {e}"))?;
        let nonce = HEXLOWER.encode(&nonce_raw);
        let body_hash = HEXLOWER.encode(&Sha256::digest(body));
        let canonical = format!("POST\n{path}\n{ts}\n{nonce}\n{body_hash}");
        let sig = HEXLOWER.encode(&hmac_sha256_slices(
            api_key.as_bytes(),
            &[canonical.as_bytes()],
        ));
        let conn_hdr = if keep_alive { "keep-alive" } else { "close" };
        let req_head = format!(
            "POST {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\n\
             X-API-Key: {api_key}\r\nX-Elektrine-Timestamp: {ts}\r\nX-Elektrine-Nonce: {nonce}\r\n\
             X-Elektrine-Signature: sha256={sig}\r\nContent-Length: {}\r\nConnection: {conn_hdr}\r\n\r\n",
            self.host_port,
            body.len()
        );
        let mut req_bytes = Vec::with_capacity(req_head.len() + body.len());
        req_bytes.extend_from_slice(req_head.as_bytes());
        req_bytes.extend_from_slice(body);

        let mut attempt = 0;
        loop {
            let reused = self.stream.is_some();
            let stream = self.connect()?;
            if let Err(e) = stream.write_all(&req_bytes).and_then(|()| stream.flush()) {
                self.stream = None;
                if reused && attempt == 0 {
                    attempt += 1;
                    continue;
                }
                return Err(format!("write request failed: {e}"));
            }

            let mut raw = Vec::new();
            let mut chunk = [0u8; 4096];
            let mut header_end: Option<usize> = None;
            let mut content_len: Option<usize> = None;
            let mut server_close = false;
            let read_res: Result<(), String> = loop {
                if let (Some(he), Some(cl)) = (header_end, content_len)
                    && raw.len() >= he + cl
                {
                    break Ok(());
                }
                match stream.read(&mut chunk) {
                    Ok(0) => {
                        if raw.is_empty() && reused && attempt == 0 {
                            break Err("stale_eof".to_string());
                        }
                        server_close = true;
                        break Ok(());
                    }
                    Ok(n) => {
                        if raw.len() + n > MAX_MONARCH_RESP_BYTES {
                            break Err("Monarch response exceeded 256 KiB limit".to_string());
                        }
                        raw.extend_from_slice(&chunk[..n]);
                        if header_end.is_none()
                            && let Some(sep) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                        {
                            header_end = Some(sep + 4);
                            if let Ok(head_str) = std::str::from_utf8(&raw[..sep]) {
                                for line in head_str.lines().skip(1) {
                                    if let Some((k, v)) = line.split_once(':') {
                                        if k.eq_ignore_ascii_case("content-length") {
                                            content_len = v.trim().parse::<usize>().ok();
                                        } else if k.eq_ignore_ascii_case("connection")
                                            && v.to_ascii_lowercase().contains("close")
                                        {
                                            server_close = true;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => {
                        if raw.is_empty() && reused && attempt == 0 {
                            break Err("stale_eof".to_string());
                        }
                        break Err(format!("read failed: {e}"));
                    }
                }
            };

            match read_res {
                Err(ref e) if e == "stale_eof" => {
                    self.stream = None;
                    attempt += 1;
                    continue;
                }
                Err(e) => {
                    self.stream = None;
                    return Err(e);
                }
                Ok(()) => {
                    if !keep_alive || server_close || content_len.is_none() {
                        self.stream = None;
                    }
                    let sep = raw
                        .windows(4)
                        .position(|w| w == b"\r\n\r\n")
                        .ok_or("malformed HTTP response from Monarch")?;
                    let head_str =
                        std::str::from_utf8(&raw[..sep]).map_err(|_| "non-UTF-8 HTTP head")?;
                    let status: u16 = head_str
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .and_then(|s| s.parse().ok())
                        .ok_or("missing HTTP status")?;
                    let body_start = sep + 4;
                    let body_slice = match content_len {
                        Some(cl) if raw.len() >= body_start + cl => &raw[body_start..body_start + cl],
                        _ => &raw[body_start..],
                    };
                    let resp_json: JsonValue = serde_json::from_slice(body_slice)
                        .map_err(|_| "invalid JSON response from Monarch")?;
                    return Ok((status, resp_json));
                }
            }
        }
    }
}

fn decode_32_hex(s: &str) -> Result<[u8; 32], String> {
    let v = HEXLOWER_PERMISSIVE
        .decode(s.trim().as_bytes())
        .map_err(|_| "invalid hex")?;
    if v.len() != 32 {
        return Err("expected 32 bytes".to_string());
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&v);
    Ok(arr)
}

// ----------------------------------------------------------------------------
// Monarch 2-of-N Threshold ECDSA P-256 (`secp256r1`) WebPKI Threshold-TLS 1.3
// ----------------------------------------------------------------------------

pub const THRESHOLD_P256_FULLCHAIN_FILE: &str = "threshold-p256.fullchain.pem";

#[derive(Clone)]
pub struct MonarchThresholdP256TlsConfig {
    pub node_id: String,
    pub key_id: String,
    pub platform_domain: String,
    pub monarch_urls: Vec<String>,
    pub api_key: Zeroizing<String>,
    pub group_public_key: [u8; 65],
    /// Disabled by default on internet-facing edge nodes because Monarch
    /// restricts `purpose = "csr"` to admin control peers.
    pub allow_edge_csr_signing: bool,
    /// Optional ephemeral Ed25519 Boot-Gate signing seed loaded from tmpfs
    /// (`/run/elektrine/boot-gate-key.bin` or `EDGE_BOOT_GATE_KEY_FILE`) used
    /// to authenticate `requester_node_id` on every Threshold-TLS RPC.
    pub boot_signing_seed: Option<Zeroizing<[u8; 32]>>,
}

impl std::fmt::Debug for MonarchThresholdP256TlsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MonarchThresholdP256TlsConfig")
            .field("node_id", &self.node_id)
            .field("key_id", &self.key_id)
            .field("platform_domain", &self.platform_domain)
            .field("monarch_urls", &self.monarch_urls)
            .field("allow_edge_csr_signing", &self.allow_edge_csr_signing)
            .field("has_boot_signing_seed", &self.boot_signing_seed.is_some())
            .field("api_key", &"[REDACTED]")
            .finish()
    }
}

fn load_boot_signing_seed_from_env() -> Option<Zeroizing<[u8; 32]>> {
    let path = env::var("EDGE_BOOT_GATE_KEY_FILE")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/run/elektrine/boot-gate-key.bin".to_string());
    let raw = fs::read(&path).ok()?;
    if raw.len() == 32 {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&raw);
        return Some(Zeroizing::new(arr));
    }
    if let Ok(s) = std::str::from_utf8(&raw) {
        let trimmed = s.trim();
        if let Ok(decoded) = HEXLOWER_PERMISSIVE.decode(trimmed.as_bytes())
            && decoded.len() == 32
        {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&decoded);
            return Some(Zeroizing::new(arr));
        }
    }
    None
}

fn attach_requester_auth(
    cfg: &MonarchThresholdP256TlsConfig,
    payload: &mut JsonValue,
    purpose: &str,
    context_digest_hex: &str,
) {
    let Some(obj) = payload.as_object_mut() else {
        return;
    };
    obj.insert("requester_node_id".to_string(), json!(cfg.node_id));
    let Some(seed) = cfg.boot_signing_seed.as_ref() else {
        return;
    };
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let canonical = format!(
        "elektrine-boot-gate-req-v1:{}:{}:{}:{}",
        purpose.trim(),
        cfg.node_id.trim(),
        ts,
        context_digest_hex.trim().to_ascii_lowercase(),
    );
    let sk = Ed25519SigningKey::from_bytes(seed);
    let sig = sk.sign(canonical.as_bytes());
    obj.insert("requester_ts".to_string(), json!(ts));
    obj.insert(
        "requester_sig_hex".to_string(),
        json!(HEXLOWER.encode(&sig.to_bytes())),
    );
}

fn p256_r1_ctx_hex(key_id: &str) -> String {
    HEXLOWER.encode(&Sha256::digest(key_id.as_bytes()))
}

fn p256_r2_ctx_hex(key_id: &str, peer_r_point_b64: &str, message: &[u8]) -> String {
    let peer_r = BASE64.decode(peer_r_point_b64.as_bytes()).unwrap_or_default();
    let mut h = Sha256::new();
    h.update(key_id.as_bytes());
    h.update(b"\0");
    h.update(&peer_r);
    h.update(b"\0");
    h.update(message);
    HEXLOWER.encode(&h.finalize())
}

fn p256_r3_ctx_hex(key_id: &str, session_id_hex: &str, message: &[u8]) -> String {
    let sid = HEXLOWER_PERMISSIVE
        .decode(session_id_hex.as_bytes())
        .unwrap_or_default();
    let mut h = Sha256::new();
    h.update(key_id.as_bytes());
    h.update(b"\0");
    h.update(&sid);
    h.update(b"\0");
    h.update(message);
    HEXLOWER.encode(&h.finalize())
}

fn p256_sess_ctx_hex(session_id_hex: &str, payload_b64: &str) -> String {
    let sid = HEXLOWER_PERMISSIVE
        .decode(session_id_hex.as_bytes())
        .unwrap_or_default();
    let raw = BASE64.decode(payload_b64.as_bytes()).unwrap_or_default();
    let mut h = Sha256::new();
    h.update(&sid);
    h.update(b"\0");
    h.update(&raw);
    HEXLOWER.encode(&h.finalize())
}

impl MonarchThresholdP256TlsConfig {
    pub fn from_env(site_name: &str, platform_domain: &str) -> Option<Self> {
        let enabled = env::var("EDGE_THRESHOLD_TLS_ENABLED")
            .ok()
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);
        if !enabled {
            return None;
        }
        let key_id = env::var("EDGE_THRESHOLD_TLS_KEY_ID")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "tls_p256".to_string());
        let urls: Vec<String> = env::var("EDGE_THRESHOLD_TLS_MONARCH_URLS")
            .ok()?
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if urls.len() < 2 {
            eprintln!("WARN: EDGE_THRESHOLD_TLS_ENABLED=true but fewer than 2 EDGE_THRESHOLD_TLS_MONARCH_URLS configured");
            return None;
        }
        let api_key = Zeroizing::new(
            env::var("EDGE_THRESHOLD_TLS_MONARCH_API_KEY")
                .ok()?
                .trim()
                .to_string(),
        );
        if api_key.is_empty() {
            eprintln!("WARN: EDGE_THRESHOLD_TLS_ENABLED=true but EDGE_THRESHOLD_TLS_MONARCH_API_KEY is empty");
            return None;
        }
        let pk_hex = env::var("EDGE_THRESHOLD_TLS_GROUP_PUBKEY_HEX").ok()?;
        let pk_raw = HEXLOWER_PERMISSIVE
            .decode(pk_hex.trim().as_bytes())
            .ok()?;
        let group_public_key: [u8; 65] = match pk_raw.try_into() {
            Ok(arr) => arr,
            Err(_) => {
                eprintln!("WARN: EDGE_THRESHOLD_TLS_GROUP_PUBKEY_HEX must be 65 bytes uncompressed (130 hex chars)");
                return None;
            }
        };
        let domain = platform_domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let node_id = site_name.trim().to_string();
        if domain.is_empty() || node_id.is_empty() {
            return None;
        }
        let allow_edge_csr_signing = env::var("EDGE_THRESHOLD_TLS_ALLOW_CSR_SIGNING")
            .ok()
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);
        Some(Self {
            node_id,
            key_id,
            platform_domain: domain,
            monarch_urls: urls,
            api_key,
            group_public_key,
            allow_edge_csr_signing,
            boot_signing_seed: load_boot_signing_seed_from_env(),
        })
    }

    pub fn spki_der(&self) -> Result<Vec<u8>, String> {
        build_p256_spki_der(&self.group_public_key)
    }

    pub fn spki_sha256_hex(&self) -> Result<String, String> {
        Ok(sha256_hex(&self.spki_der()?))
    }
}

#[derive(Clone, Debug)]
struct ReadyP256Presig {
    url_a: String,
    url_b: String,
    presig_id_a: String,
    presig_id_b: String,
    r_be: [u8; 32],
    created_at: Instant,
}

#[derive(Default)]
struct MonarchP256PresigPool {
    ready: Mutex<VecDeque<ReadyP256Presig>>,
    shutdown: AtomicBool,
}

impl std::fmt::Debug for MonarchP256PresigPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MonarchP256PresigPool").finish_non_exhaustive()
    }
}

impl MonarchP256PresigPool {
    fn pop_fresh(&self) -> Option<ReadyP256Presig> {
        let mut q = self.ready.lock().ok()?;
        while let Some(item) = q.pop_front() {
            if item.created_at.elapsed() < PRESIG_MAX_AGE {
                return Some(item);
            }
        }
        None
    }

    fn push(&self, item: ReadyP256Presig) {
        if let Ok(mut q) = self.ready.lock() {
            while let Some(front) = q.front() {
                if front.created_at.elapsed() >= PRESIG_MAX_AGE {
                    q.pop_front();
                } else {
                    break;
                }
            }
            if q.len() < PRESIG_POOL_TARGET * 2 {
                q.push_back(item);
            }
        }
    }

    fn fresh_len(&self) -> usize {
        if let Ok(mut q) = self.ready.lock() {
            while let Some(front) = q.front() {
                if front.created_at.elapsed() >= PRESIG_MAX_AGE {
                    q.pop_front();
                } else {
                    break;
                }
            }
            q.len()
        } else {
            0
        }
    }
}

#[derive(Debug)]
pub struct MonarchThresholdP256TlsSigningKey {
    cfg: Arc<MonarchThresholdP256TlsConfig>,
    conn_pool: Arc<MonarchConnPool>,
    presig_pool: Arc<MonarchP256PresigPool>,
    spki_der: Vec<u8>,
}

impl Drop for MonarchThresholdP256TlsSigningKey {
    fn drop(&mut self) {
        self.presig_pool.shutdown.store(true, Ordering::Relaxed);
    }
}

impl MonarchThresholdP256TlsSigningKey {
    pub fn new(cfg: MonarchThresholdP256TlsConfig) -> Result<Self, String> {
        let spki_der = cfg.spki_der()?;
        let cfg = Arc::new(cfg);
        let conn_pool = Arc::new(MonarchConnPool::default());
        let presig_pool = Arc::new(MonarchP256PresigPool::default());
        spawn_presig_refill_worker(
            Arc::clone(&cfg),
            Arc::clone(&conn_pool),
            Arc::clone(&presig_pool),
        );
        Ok(Self {
            cfg,
            conn_pool,
            presig_pool,
            spki_der,
        })
    }

    pub fn config(&self) -> &MonarchThresholdP256TlsConfig {
        &self.cfg
    }

    pub fn sign_pkcs10_csr_cri(&self, cri_der: &[u8]) -> Result<Vec<u8>, String> {
        if !self.cfg.allow_edge_csr_signing {
            return Err(
                "edge CSR signing is disabled on internet-facing edge nodes (Monarch restricts purpose=csr to admin control peers; renew the shared threshold fullchain on the control plane and distribute via config sync, or set EDGE_THRESHOLD_TLS_ALLOW_CSR_SIGNING=true on an authorized control peer)"
                    .to_string(),
            );
        }
        p256_quorum_sign(&self.cfg, &self.conn_pool, cri_der, Some("csr"))
    }
}

impl SigningKey for MonarchThresholdP256TlsSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        if offered.contains(&SignatureScheme::ECDSA_NISTP256_SHA256) {
            Some(Box::new(MonarchThresholdP256TlsSigner {
                cfg: Arc::clone(&self.cfg),
                conn_pool: Arc::clone(&self.conn_pool),
                presig_pool: Arc::clone(&self.presig_pool),
            }))
        } else {
            None
        }
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(self.spki_der.clone()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

#[derive(Debug)]
struct MonarchThresholdP256TlsSigner {
    cfg: Arc<MonarchThresholdP256TlsConfig>,
    conn_pool: Arc<MonarchConnPool>,
    presig_pool: Arc<MonarchP256PresigPool>,
}

impl Signer for MonarchThresholdP256TlsSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, RustlsError> {
        if !is_valid_tls13_server_cert_verify_preimage(message) {
            return Err(RustlsError::General(
                "Monarch Threshold-TLS P-256 refuses non-TLS1.3 CertificateVerify preimage"
                    .to_string(),
            ));
        }
        run_blocking_monarch(|| {
            // Fast path: 1-RTT parallel online signing from presignature pool!
            if let Some(presig) = self.presig_pool.pop_fresh() {
                match p256_presign_finish_online(
                    &self.cfg,
                    &self.conn_pool,
                    &presig,
                    message,
                    Some("tls13_cert_verify"),
                ) {
                    Ok(sig) => return Ok(sig),
                    Err((true, quarantined_err)) => return Err(quarantined_err),
                    Err((false, _err)) => {
                        // Fall through cleanly to full 5-round online quorum signing.
                    }
                }
            }
            p256_quorum_sign(
                &self.cfg,
                &self.conn_pool,
                message,
                Some("tls13_cert_verify"),
            )
        })
        .map_err(|e| RustlsError::General(format!("Monarch Threshold-TLS P-256 failed: {e}")))
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP256_SHA256
    }
}

fn spawn_presig_refill_worker(
    cfg: Arc<MonarchThresholdP256TlsConfig>,
    conn_pool: Arc<MonarchConnPool>,
    presig_pool: Arc<MonarchP256PresigPool>,
) {
    if cfg.monarch_urls.len() < 2 {
        return;
    }
    for worker_idx in 0..PRESIG_REFILL_WORKERS {
        let cfg = Arc::clone(&cfg);
        let conn_pool = Arc::clone(&conn_pool);
        let presig_pool = Arc::clone(&presig_pool);
        let _ = std::thread::Builder::new()
            .name(format!("monarch-p256-presig-{worker_idx}"))
            .spawn(move || {
                let mut backoff_ms = 200u64;
                while !presig_pool.shutdown.load(Ordering::Relaxed) {
                    let current = presig_pool.fresh_len();
                    if current >= PRESIG_POOL_LOW_WATERMARK {
                        std::thread::sleep(Duration::from_millis(150));
                        continue;
                    }
                    let mut produced = false;
                    for (i, j) in conn_pool.ordered_pairs(&cfg.monarch_urls) {
                        if presig_pool.shutdown.load(Ordering::Relaxed) {
                            return;
                        }
                        if let Ok(presig) = p256_generate_presig_pair(
                            &cfg,
                            &conn_pool,
                            &cfg.monarch_urls[i],
                            &cfg.monarch_urls[j],
                        ) {
                            presig_pool.push(presig);
                            produced = true;
                            backoff_ms = 200;
                            break;
                        }
                    }
                    if !produced {
                        std::thread::sleep(Duration::from_millis(backoff_ms));
                        backoff_ms = (backoff_ms * 2).min(5_000);
                    } else if presig_pool.fresh_len() >= PRESIG_POOL_TARGET {
                        std::thread::sleep(Duration::from_millis(150));
                    }
                }
            });
    }
}

fn p256_generate_presig_pair(
    cfg: &MonarchThresholdP256TlsConfig,
    pool: &MonarchConnPool,
    url_a: &str,
    url_b: &str,
) -> Result<ReadyP256Presig, String> {
    let post_pooled = |url: &str, path: &str, body: &[u8]| -> Result<(u16, JsonValue), String> {
        pool.post_json(url, path, &cfg.api_key, body, true)
    };

    let mut r1_json = json!({
        "key_id": cfg.key_id,
    });
    attach_requester_auth(cfg, &mut r1_json, "p256_r1", &p256_r1_ctx_hex(&cfg.key_id));
    let r1_body = serde_json::to_vec(&r1_json).map_err(|e| e.to_string())?;
    let (s1, r1) = post_pooled(url_b, "/api/v1/p256/sign/r1", &r1_body)?;
    if s1 != 200 {
        return Err(format!("presign r1 HTTP {s1}"));
    }
    let node_b = r1.get("node_id").and_then(|v| v.as_u64()).ok_or("r1 missing node_id")? as u16;
    let sess_b1 = r1.get("session_id").and_then(|v| v.as_str()).ok_or("r1 missing session_id")?;
    let r_point_b = r1.get("r_point_b64").and_then(|v| v.as_str()).ok_or("r1 missing r_point_b64")?;
    let base_ot_sender = r1
        .get("base_ot_sender_b64")
        .and_then(|v| v.as_str())
        .ok_or("r1 missing base_ot_sender_b64")?;

    let mut r2_json = json!({
        "key_id": cfg.key_id,
        "peer_node_id": node_b,
        "peer_r_point_b64": r_point_b,
        "base_ot_sender_b64": base_ot_sender,
    });
    attach_requester_auth(
        cfg,
        &mut r2_json,
        "p256_presign_r2",
        &p256_r2_ctx_hex(&cfg.key_id, r_point_b, b"presign"),
    );
    let r2_body = serde_json::to_vec(&r2_json).map_err(|e| e.to_string())?;
    let (s2, r2) = post_pooled(url_a, "/api/v1/p256/presign/r2", &r2_body)?;
    if s2 != 200 {
        return Err(format!("presign r2 HTTP {s2}"));
    }
    let node_a = r2.get("node_id").and_then(|v| v.as_u64()).ok_or("r2 missing node_id")? as u16;
    let sess_a2 = r2.get("session_id").and_then(|v| v.as_str()).ok_or("r2 missing session_id")?;
    let r_point_a = r2.get("r_point_b64").and_then(|v| v.as_str()).ok_or("r2 missing r_point_b64")?;
    let base_ot_reply = r2
        .get("base_ot_reply_b64")
        .and_then(|v| v.as_str())
        .ok_or("r2 missing base_ot_reply_b64")?;

    let mut r3_json = json!({
        "session_id": sess_b1,
        "key_id": cfg.key_id,
        "peer_node_id": node_a,
        "peer_r_point_b64": r_point_a,
        "base_ot_reply_b64": base_ot_reply,
    });
    attach_requester_auth(
        cfg,
        &mut r3_json,
        "p256_presign_r3",
        &p256_r3_ctx_hex(&cfg.key_id, sess_b1, b"presign"),
    );
    let r3_body = serde_json::to_vec(&r3_json).map_err(|e| e.to_string())?;
    let (s3, r3) = post_pooled(url_b, "/api/v1/p256/presign/r3", &r3_body)?;
    if s3 != 200 {
        return Err(format!("presign r3 HTTP {s3}"));
    }
    let sess_b3 = r3.get("session_id").and_then(|v| v.as_str()).ok_or("r3 missing session_id")?;
    let iknp_matrix = r3
        .get("iknp_matrix_b64")
        .and_then(|v| v.as_str())
        .ok_or("r3 missing iknp_matrix_b64")?;

    let mut r4_json = json!({
        "session_id": sess_a2,
        "iknp_matrix_b64": iknp_matrix,
    });
    attach_requester_auth(
        cfg,
        &mut r4_json,
        "p256_presign_r4",
        &p256_sess_ctx_hex(sess_a2, iknp_matrix),
    );
    let r4_body = serde_json::to_vec(&r4_json).map_err(|e| e.to_string())?;
    let (s4, r4) = post_pooled(url_a, "/api/v1/p256/presign/r4", &r4_body)?;
    if s4 != 200 {
        return Err(format!("presign r4 HTTP {s4}"));
    }
    let presig_id_a = r4
        .get("presig_id")
        .and_then(|v| v.as_str())
        .ok_or("r4 missing presig_id")?
        .to_string();
    let r_hex_a = r4.get("r_hex").and_then(|v| v.as_str()).ok_or("r4 missing r_hex")?;
    let mta_cts = r4
        .get("mta_cts_b64")
        .and_then(|v| v.as_str())
        .ok_or("r4 missing mta_cts_b64")?;

    let mut r5_json = json!({
        "session_id": sess_b3,
        "mta_cts_b64": mta_cts,
    });
    attach_requester_auth(
        cfg,
        &mut r5_json,
        "p256_presign_r5",
        &p256_sess_ctx_hex(sess_b3, mta_cts),
    );
    let r5_body = serde_json::to_vec(&r5_json).map_err(|e| e.to_string())?;
    let (s5, r5) = post_pooled(url_b, "/api/v1/p256/presign/r5", &r5_body)?;
    if s5 != 200 {
        return Err(format!("presign r5 HTTP {s5}"));
    }
    let presig_id_b = r5
        .get("presig_id")
        .and_then(|v| v.as_str())
        .ok_or("r5 missing presig_id")?
        .to_string();
    let r_hex_b = r5.get("r_hex").and_then(|v| v.as_str()).ok_or("r5 missing r_hex")?;
    if !r_hex_a.eq_ignore_ascii_case(r_hex_b) {
        return Err("presign r_hex mismatch".to_string());
    }
    let r_be = decode_32_hex(r_hex_a)?;
    Ok(ReadyP256Presig {
        url_a: url_a.to_string(),
        url_b: url_b.to_string(),
        presig_id_a,
        presig_id_b,
        r_be,
        created_at: Instant::now(),
    })
}

/// 1-RTT parallel online signing using a precomputed `(presig_id_a, presig_id_b)` pair.
fn p256_presign_finish_online(
    cfg: &MonarchThresholdP256TlsConfig,
    pool: &MonarchConnPool,
    presig: &ReadyP256Presig,
    message: &[u8],
    purpose: Option<&str>,
) -> Result<Vec<u8>, (bool, String)> {
    let msg_b64 = BASE64.encode(message);

    let mut body_a_json = json!({
        "presig_id": presig.presig_id_a,
        "key_id": cfg.key_id,
        "message_b64": msg_b64,
        "purpose": purpose,
    });
    attach_requester_auth(
        cfg,
        &mut body_a_json,
        "p256_presign_sign",
        &p256_r3_ctx_hex(&cfg.key_id, &presig.presig_id_a, message),
    );
    let body_a = serde_json::to_vec(&body_a_json).map_err(|e| (false, e.to_string()))?;
    let mut body_b_json = json!({
        "presig_id": presig.presig_id_b,
        "key_id": cfg.key_id,
        "message_b64": msg_b64,
        "purpose": purpose,
    });
    attach_requester_auth(
        cfg,
        &mut body_b_json,
        "p256_presign_sign",
        &p256_r3_ctx_hex(&cfg.key_id, &presig.presig_id_b, message),
    );
    let body_b = serde_json::to_vec(&body_b_json).map_err(|e| (false, e.to_string()))?;

    let api_key = cfg.api_key.as_str();
    let (res_a, res_b) = std::thread::scope(|s| {
        let ha = s.spawn(|| -> Result<(u16, JsonValue), String> {
            pool.post_json(&presig.url_a, "/api/v1/p256/presign/sign", api_key, &body_a, true)
        });
        let hb = s.spawn(|| -> Result<(u16, JsonValue), String> {
            pool.post_json(&presig.url_b, "/api/v1/p256/presign/sign", api_key, &body_b, true)
        });
        let ra = ha.join().unwrap_or_else(|_| Err("presign thread a panicked".to_string()));
        let rb = hb.join().unwrap_or_else(|_| Err("presign thread b panicked".to_string()));
        (ra, rb)
    });

    let (sa, va) = res_a.map_err(|e| (false, e))?;
    let (sb, vb) = res_b.map_err(|e| (false, e))?;
    if sa == 403 {
        return Err((true, format!("Monarch Boot-Gate denied node {}: {va}", cfg.node_id)));
    }
    if sb == 403 {
        return Err((true, format!("Monarch Boot-Gate denied node {}: {vb}", cfg.node_id)));
    }
    if sa != 200 || sb != 200 {
        return Err((false, format!("Monarch presign/sign HTTP {sa}/{sb}")));
    }
    let s1_hex = va
        .get("s_share_hex")
        .and_then(|v| v.as_str())
        .ok_or((false, "presign/sign A missing s_share_hex".into()))?;
    let s2_hex = vb
        .get("s_share_hex")
        .and_then(|v| v.as_str())
        .ok_or((false, "presign/sign B missing s_share_hex".into()))?;
    let s1_be = decode_32_hex(s1_hex).map_err(|e| (false, e))?;
    let s2_be = decode_32_hex(s2_hex).map_err(|e| (false, e))?;
    let msg_hash: [u8; 32] = Sha256::digest(message).into();
    finalize_p256_threshold_signature(
        &cfg.group_public_key,
        &msg_hash,
        &presig.r_be,
        P256Scalar::from_be_bytes_mod_n(&s1_be),
        P256Scalar::from_be_bytes_mod_n(&s2_be),
    )
    .map_err(|e| (false, format!("P-256 presignature verification failed: {e}")))
}

fn p256_quorum_sign(
    cfg: &MonarchThresholdP256TlsConfig,
    pool: &MonarchConnPool,
    message: &[u8],
    purpose: Option<&str>,
) -> Result<Vec<u8>, String> {
    let n = cfg.monarch_urls.len();
    if n < 2 {
        return Err("need at least 2 Monarch URLs for 2-of-N P-256 signing".to_string());
    }
    let mut last_err = String::from("no Monarch pair attempted");
    for (i, j) in pool.ordered_pairs(&cfg.monarch_urls) {
        match p256_sign_pair(
            cfg,
            pool,
            &cfg.monarch_urls[i],
            &cfg.api_key,
            &cfg.monarch_urls[j],
            &cfg.api_key,
            message,
            purpose,
        ) {
            Ok(sig) => return Ok(sig),
            Err((true, quarantined_err)) => return Err(quarantined_err),
            Err((false, err)) => {
                last_err = err;
            }
        }
    }
    Err(last_err)
}

/// Control-plane helper: signs a wildcard PKCS#10 CSR (`domain` + `*.domain`)
/// via a 2-of-N Monarch P-256 pair using per-node admin API keys (`purpose = "csr"`).
pub fn build_threshold_p256_csr_pem_pair(
    key_id: &str,
    platform_domain: &str,
    group_public_key: [u8; 65],
    url_a: &str,
    api_key_a: &str,
    url_b: &str,
    api_key_b: &str,
) -> Result<String, String> {
    let cfg = MonarchThresholdP256TlsConfig {
        node_id: "control-plane-csr".to_string(),
        key_id: key_id.trim().to_string(),
        platform_domain: platform_domain.trim().to_ascii_lowercase(),
        monarch_urls: vec![url_a.to_string(), url_b.to_string()],
        api_key: Zeroizing::new(api_key_a.to_string()),
        group_public_key,
        allow_edge_csr_signing: true,
        boot_signing_seed: None,
    };
    let spki_der = cfg.spki_der()?;
    let wildcard = format!("*.{}", cfg.platform_domain);
    let cri_der = build_pkcs10_csr_cri_der(
        &cfg.platform_domain,
        &[cfg.platform_domain.as_str(), wildcard.as_str()],
        &spki_der,
    );
    let pool = MonarchConnPool::default();
    let sig_der = p256_sign_pair(
        &cfg,
        &pool,
        url_a,
        api_key_a,
        url_b,
        api_key_b,
        &cri_der,
        Some("csr"),
    )
    .map_err(|(_, e)| e)?;
    Ok(assemble_pkcs10_p256_csr_pem(&cri_der, &sig_der))
}

#[allow(clippy::too_many_arguments)]
fn p256_sign_pair(
    cfg: &MonarchThresholdP256TlsConfig,
    pool: &MonarchConnPool,
    url_a: &str,
    api_key_a: &str,
    url_b: &str,
    api_key_b: &str,
    message: &[u8],
    purpose: Option<&str>,
) -> Result<Vec<u8>, (bool, String)> {
    let msg_b64 = BASE64.encode(message);
    let post_pooled = |url: &str, api_key: &str, path: &str, body: &[u8]| -> Result<(u16, JsonValue), (bool, String)> {
        pool.post_json(url, path, api_key, body, true)
            .map_err(|e| (false, e))
    };

    let mut r1_json = json!({
        "key_id": cfg.key_id,
    });
    attach_requester_auth(cfg, &mut r1_json, "p256_r1", &p256_r1_ctx_hex(&cfg.key_id));
    let r1_body = serde_json::to_vec(&r1_json).map_err(|e| (false, e.to_string()))?;
    let (s1, r1) = post_pooled(url_b, api_key_b, "/api/v1/p256/sign/r1", &r1_body)?;
    if s1 == 403 {
        return Err((true, format!("Monarch Boot-Gate denied node {}: {r1}", cfg.node_id)));
    }
    if s1 != 200 {
        return Err((false, format!("Monarch {url_b} r1 HTTP {s1}: {r1}")));
    }
    let node_b = r1.get("node_id").and_then(|v| v.as_u64()).ok_or((false, "r1 missing node_id".into()))? as u16;
    let sess_b1 = r1.get("session_id").and_then(|v| v.as_str()).ok_or((false, "r1 missing session_id".into()))?;
    let r_point_b = r1.get("r_point_b64").and_then(|v| v.as_str()).ok_or((false, "r1 missing r_point_b64".into()))?;
    let base_ot_sender = r1.get("base_ot_sender_b64").and_then(|v| v.as_str()).ok_or((false, "r1 missing base_ot_sender_b64".into()))?;

    let mut r2_json = json!({
        "key_id": cfg.key_id,
        "peer_node_id": node_b,
        "peer_r_point_b64": r_point_b,
        "base_ot_sender_b64": base_ot_sender,
        "message_b64": msg_b64,
        "purpose": purpose,
    });
    attach_requester_auth(
        cfg,
        &mut r2_json,
        "p256_r2",
        &p256_r2_ctx_hex(&cfg.key_id, r_point_b, message),
    );
    let r2_body = serde_json::to_vec(&r2_json).map_err(|e| (false, e.to_string()))?;
    let (s2, r2) = post_pooled(url_a, api_key_a, "/api/v1/p256/sign/r2", &r2_body)?;
    if s2 == 403 {
        return Err((true, format!("Monarch Boot-Gate denied node {}: {r2}", cfg.node_id)));
    }
    if s2 != 200 {
        return Err((false, format!("Monarch {url_a} r2 HTTP {s2}: {r2}")));
    }
    let node_a = r2.get("node_id").and_then(|v| v.as_u64()).ok_or((false, "r2 missing node_id".into()))? as u16;
    let sess_a2 = r2.get("session_id").and_then(|v| v.as_str()).ok_or((false, "r2 missing session_id".into()))?;
    let r_point_a = r2.get("r_point_b64").and_then(|v| v.as_str()).ok_or((false, "r2 missing r_point_b64".into()))?;
    let base_ot_reply = r2.get("base_ot_reply_b64").and_then(|v| v.as_str()).ok_or((false, "r2 missing base_ot_reply_b64".into()))?;

    let mut r3_json = json!({
        "session_id": sess_b1,
        "key_id": cfg.key_id,
        "peer_node_id": node_a,
        "peer_r_point_b64": r_point_a,
        "base_ot_reply_b64": base_ot_reply,
        "message_b64": msg_b64,
        "purpose": purpose,
    });
    attach_requester_auth(
        cfg,
        &mut r3_json,
        "p256_r3",
        &p256_r3_ctx_hex(&cfg.key_id, sess_b1, message),
    );
    let r3_body = serde_json::to_vec(&r3_json).map_err(|e| (false, e.to_string()))?;
    let (s3, r3) = post_pooled(url_b, api_key_b, "/api/v1/p256/sign/r3", &r3_body)?;
    if s3 == 403 {
        return Err((true, format!("Monarch Boot-Gate denied node {}: {r3}", cfg.node_id)));
    }
    if s3 != 200 {
        return Err((false, format!("Monarch {url_b} r3 HTTP {s3}: {r3}")));
    }
    let sess_b3 = r3.get("session_id").and_then(|v| v.as_str()).ok_or((false, "r3 missing session_id".into()))?;
    let iknp_matrix = r3.get("iknp_matrix_b64").and_then(|v| v.as_str()).ok_or((false, "r3 missing iknp_matrix_b64".into()))?;

    let mut r4_json = json!({
        "session_id": sess_a2,
        "iknp_matrix_b64": iknp_matrix,
    });
    attach_requester_auth(
        cfg,
        &mut r4_json,
        "p256_r4",
        &p256_sess_ctx_hex(sess_a2, iknp_matrix),
    );
    let r4_body = serde_json::to_vec(&r4_json).map_err(|e| (false, e.to_string()))?;
    let (s4, r4) = post_pooled(url_a, api_key_a, "/api/v1/p256/sign/r4", &r4_body)?;
    if s4 == 403 {
        return Err((true, format!("Monarch Boot-Gate denied node {}: {r4}", cfg.node_id)));
    }
    if s4 != 200 {
        return Err((false, format!("Monarch {url_a} r4 HTTP {s4}: {r4}")));
    }
    let r_hex_a = r4.get("r_hex").and_then(|v| v.as_str()).ok_or((false, "r4 missing r_hex".into()))?;
    let s1_hex = r4.get("s_share_hex").and_then(|v| v.as_str()).ok_or((false, "r4 missing s_share_hex".into()))?;
    let mta_cts = r4.get("mta_cts_b64").and_then(|v| v.as_str()).ok_or((false, "r4 missing mta_cts_b64".into()))?;

    let mut r5_json = json!({
        "session_id": sess_b3,
        "mta_cts_b64": mta_cts,
    });
    attach_requester_auth(
        cfg,
        &mut r5_json,
        "p256_r5",
        &p256_sess_ctx_hex(sess_b3, mta_cts),
    );
    let r5_body = serde_json::to_vec(&r5_json).map_err(|e| (false, e.to_string()))?;
    let (s5, r5) = post_pooled(url_b, api_key_b, "/api/v1/p256/sign/r5", &r5_body)?;
    if s5 == 403 {
        return Err((true, format!("Monarch Boot-Gate denied node {}: {r5}", cfg.node_id)));
    }
    if s5 != 200 {
        return Err((false, format!("Monarch {url_b} r5 HTTP {s5}: {r5}")));
    }
    let r_hex_b = r5.get("r_hex").and_then(|v| v.as_str()).ok_or((false, "r5 missing r_hex".into()))?;
    let s2_hex = r5.get("s_share_hex").and_then(|v| v.as_str()).ok_or((false, "r5 missing s_share_hex".into()))?;
    if !r_hex_a.eq_ignore_ascii_case(r_hex_b) {
        return Err((false, "Monarch P-256 r mismatch between peers".to_string()));
    }

    let r_be = decode_32_hex(r_hex_a).map_err(|e| (false, e))?;
    let s1_be = decode_32_hex(s1_hex).map_err(|e| (false, e))?;
    let s2_be = decode_32_hex(s2_hex).map_err(|e| (false, e))?;
    let msg_hash: [u8; 32] = Sha256::digest(message).into();
    finalize_p256_threshold_signature(
        &cfg.group_public_key,
        &msg_hash,
        &r_be,
        P256Scalar::from_be_bytes_mod_n(&s1_be),
        P256Scalar::from_be_bytes_mod_n(&s2_be),
    )
    .map_err(|e| (false, format!("P-256 threshold signature verification failed: {e}")))
}

/// Live hot-swappable `ResolvesServerCert` for `elektrine-edge` backed by the
/// Monarch 2-of-3 Threshold ECDSA P-256 `SigningKey`. Holds ZERO TLS private key.
#[derive(Debug)]
pub struct DynamicThresholdP256CertResolver {
    signing_key: Arc<MonarchThresholdP256TlsSigningKey>,
    platform_domain: String,
    spki_sha256_hex: String,
    fullchain_path: PathBuf,
    active: RwLock<Option<Arc<CertifiedKey>>>,
    active_not_after: RwLock<Option<u64>>,
    persist_lock: Mutex<()>,
}

impl DynamicThresholdP256CertResolver {
    pub fn new(
        cfg: MonarchThresholdP256TlsConfig,
        cert_dir: &Path,
        now_unix: u64,
    ) -> Result<Self, String> {
        let platform_domain = cfg.platform_domain.clone();
        let spki_sha256_hex = cfg.spki_sha256_hex()?;
        let signing_key = Arc::new(MonarchThresholdP256TlsSigningKey::new(cfg)?);
        let fullchain_path = cert_dir.join(THRESHOLD_P256_FULLCHAIN_FILE);
        let resolver = Self {
            signing_key,
            platform_domain,
            spki_sha256_hex,
            fullchain_path,
            active: RwLock::new(None),
            active_not_after: RwLock::new(None),
            persist_lock: Mutex::new(()),
        };
        if let Ok(pem) = fs::read_to_string(&resolver.fullchain_path) {
            let _ = resolver.install_signed_fullchain(&pem, now_unix);
        }
        Ok(resolver)
    }

    pub fn platform_domain(&self) -> &str {
        &self.platform_domain
    }

    pub fn spki_sha256_hex(&self) -> &str {
        &self.spki_sha256_hex
    }

    pub fn allow_edge_csr_signing(&self) -> bool {
        self.signing_key.config().allow_edge_csr_signing
    }

    pub fn is_ready(&self) -> bool {
        self.active.read().ok().is_some_and(|g| g.is_some())
    }

    pub fn matches_sni(&self, sni: &str) -> bool {
        let host = sni.trim().trim_end_matches('.').to_ascii_lowercase();
        host == self.platform_domain || host.ends_with(&format!(".{}", self.platform_domain))
    }

    pub fn needs_renewal(&self, now_unix: u64) -> bool {
        let Ok(pem) = fs::read_to_string(&self.fullchain_path) else {
            return true;
        };
        match self.validate_fullchain(&pem, now_unix) {
            Ok(not_after) => not_after <= now_unix.saturating_add(RENEW_BEFORE_EXPIRY_SECS),
            Err(_) => true,
        }
    }

    pub fn build_csr_pem(&self) -> Result<String, String> {
        let spki_der = self.signing_key.config().spki_der()?;
        let wildcard = format!("*.{}", self.platform_domain);
        let cri_der = build_pkcs10_csr_cri_der(
            &self.platform_domain,
            &[self.platform_domain.as_str(), wildcard.as_str()],
            &spki_der,
        );
        let sig_der = self.signing_key.sign_pkcs10_csr_cri(&cri_der)?;
        Ok(assemble_pkcs10_p256_csr_pem(&cri_der, &sig_der))
    }

    fn validate_fullchain(&self, fullchain_pem: &str, now_unix: u64) -> Result<u64, String> {
        let trimmed = fullchain_pem.trim();
        if trimmed.is_empty() {
            return Err("empty fullchain PEM".to_string());
        }
        let leaf_spki = spki_sha256_from_pem(trimmed)
            .ok_or_else(|| "could not extract leaf SPKI from signed fullchain".to_string())?;
        if !leaf_spki.eq_ignore_ascii_case(&self.spki_sha256_hex) {
            return Err(format!(
                "signed leaf SPKI mismatch (expected {}, got {leaf_spki})",
                self.spki_sha256_hex
            ));
        }
        let not_after = parse_leaf_not_after_unix(trimmed)
            .ok_or_else(|| "could not parse leaf certificate notAfter".to_string())?;
        if not_after <= now_unix.saturating_add(3600) {
            return Err("signed leaf certificate expired or expiring too soon".to_string());
        }
        Ok(not_after)
    }

    /// Installs `fullchain_pem` only if no cert is currently loaded or the
    /// incoming cert has a strictly later `notAfter` than the active cert.
    /// Returns `Ok(Some(not_after))` when installed/rotated, `Ok(None)` when
    /// unchanged.
    pub fn install_signed_fullchain_if_newer(
        &self,
        fullchain_pem: &str,
        now_unix: u64,
    ) -> Result<Option<u64>, String> {
        let incoming_not_after = self.validate_fullchain(fullchain_pem, now_unix)?;
        let current_not_after = self.active_not_after.read().ok().and_then(|g| *g);
        if self.is_ready()
            && current_not_after.is_some_and(|curr| incoming_not_after <= curr)
        {
            return Ok(None);
        }
        let installed = self.install_signed_fullchain(fullchain_pem, now_unix)?;
        Ok(Some(installed))
    }

    pub fn install_signed_fullchain(
        &self,
        fullchain_pem: &str,
        now_unix: u64,
    ) -> Result<u64, String> {
        let not_after = self.validate_fullchain(fullchain_pem, now_unix)?;
        let trimmed = fullchain_pem.trim();
        let certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_reader_iter(&mut BufReader::new(trimmed.as_bytes()))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("invalid certificate PEM: {e}"))?;
        if certs.is_empty() {
            return Err("no certificates found in PEM".to_string());
        }
        let ck = Arc::new(CertifiedKey::new(certs, self.signing_key.clone()));
        let _guard = self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(parent) = self.fullchain_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = atomic_write(&self.fullchain_path, format!("{trimmed}\n").as_bytes(), 0o644);
        let mut active = self
            .active
            .write()
            .map_err(|_| "threshold TLS cert resolver lock poisoned".to_string())?;
        *active = Some(ck);
        if let Ok(mut na) = self.active_not_after.write() {
            *na = Some(not_after);
        }
        Ok(not_after)
    }
}

impl ResolvesServerCert for DynamicThresholdP256CertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.active
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(Arc::clone))
    }
}

pub fn build_threshold_p256_tls_acceptor(
    resolver: Arc<DynamicThresholdP256CertResolver>,
) -> Result<TlsAcceptor, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("failed configuring TLS 1.3 versions: {e}"))?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    if let Ok(ticketer) = rustls::crypto::ring::Ticketer::new() {
        cfg.ticketer = ticketer;
    }
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn spawn_mock_p256_monarch_node(
        share: elektrine_core::P256ShamirKeyShare,
        quarantined: Arc<AtomicBool>,
        offline: Arc<AtomicBool>,
    ) -> String {
        use elektrine_core::{
            BaseOtSender, IKNP_KAPPA, IknpExtMatrix, IknpReceiver, IknpReceiverBatch, IknpSender,
            P256ThresholdNonce, PartyId, base_ot_receiver_respond, mta_p256_pack_choice_bits,
            ot_mta_p256_receiver, ot_mta_p256_sender,
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut r1_b: BTreeMap<String, (P256ThresholdNonce, BaseOtSender)> = BTreeMap::new();
            let mut r2_a: BTreeMap<String, ([u8; 32], [P256Scalar; 2], IknpSender)> =
                BTreeMap::new();
            let mut r3_b: BTreeMap<String, ([u8; 32], [P256Scalar; 2], IknpReceiverBatch)> =
                BTreeMap::new();
            let mut seq: u64 = 1;
            while let Ok((mut stream, _)) = listener.accept() {
                if offline.load(Ordering::Relaxed) {
                    continue;
                }
                let mut raw = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut expected_total: Option<usize> = None;
                loop {
                    let Ok(n) = stream.read(&mut tmp) else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&tmp[..n]);
                    if expected_total.is_none()
                        && let Some(sep) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        let head = String::from_utf8_lossy(&raw[..sep]);
                        let cl = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        expected_total = Some(sep + 4 + cl);
                    }
                    if let Some(total) = expected_total
                        && raw.len() >= total
                    {
                        break;
                    }
                }
                let text = String::from_utf8_lossy(&raw);
                let Some((head, body)) = text.split_once("\r\n\r\n") else {
                    continue;
                };
                let path = head.lines().next().unwrap().split_whitespace().nth(1).unwrap();
                let req: JsonValue = serde_json::from_str(body).unwrap_or_default();
                let (status, resp_json) = if quarantined.load(Ordering::Relaxed) {
                    (403u16, json!({ "error": "quarantined" }))
                } else if path == "/api/v1/p256/sign/r1" {
                    let nonce = P256ThresholdNonce::generate().unwrap();
                    let r_pt = nonce.pub_point;
                    let (base_ot, s_bytes) = BaseOtSender::start().unwrap();
                    let sid = format!("{:032x}", seq);
                    seq += 1;
                    r1_b.insert(sid.clone(), (nonce, base_ot));
                    (
                        200u16,
                        json!({
                            "ok": true,
                            "node_id": share.node_id,
                            "session_id": sid,
                            "r_point_b64": BASE64.encode(&r_pt),
                            "base_ot_sender_b64": BASE64.encode(&s_bytes),
                        }),
                    )
                } else if path == "/api/v1/p256/sign/r2" {
                    let peer_id = req["peer_node_id"].as_u64().unwrap() as u16;
                    let peer_r: [u8; 65] = BASE64
                        .decode(req["peer_r_point_b64"].as_str().unwrap().as_bytes())
                        .unwrap()
                        .try_into()
                        .unwrap();
                    let s_bytes: [u8; 32] = BASE64
                        .decode(req["base_ot_sender_b64"].as_str().unwrap().as_bytes())
                        .unwrap()
                        .try_into()
                        .unwrap();
                    let msg = BASE64
                        .decode(req["message_b64"].as_str().unwrap().as_bytes())
                        .unwrap();
                    let add = share.to_additive_2of2(PartyId::A, peer_id).unwrap();
                    let nonce = P256ThresholdNonce::generate().unwrap();
                    let r_pt = nonce.pub_point;
                    let msg_hash: [u8; 32] = Sha256::digest(&msg).into();
                    let (r_be, x_in) = nonce.prepare_mta_inputs(&add, &peer_r, &msg_hash).unwrap();
                    let mut delta = [0u8; 16];
                    getrandom::fill(&mut delta).unwrap();
                    let (base_r_keys, r_pts) = base_ot_receiver_respond(&s_bytes, delta).unwrap();
                    let iknp_s = IknpSender::from_base_receiver(base_r_keys);
                    let mut flat = Vec::with_capacity(IKNP_KAPPA * 32);
                    for p in &r_pts {
                        flat.extend_from_slice(p);
                    }
                    let sid = format!("{:032x}", seq);
                    seq += 1;
                    r2_a.insert(sid.clone(), (r_be, x_in, iknp_s));
                    (
                        200u16,
                        json!({
                            "ok": true,
                            "node_id": share.node_id,
                            "session_id": sid,
                            "r_point_b64": BASE64.encode(&r_pt),
                            "base_ot_reply_b64": BASE64.encode(&flat),
                        }),
                    )
                } else if path == "/api/v1/p256/sign/r3" {
                    let sid_in = req["session_id"].as_str().unwrap();
                    let (nonce, base_ot) = r1_b.remove(sid_in).unwrap();
                    let peer_id = req["peer_node_id"].as_u64().unwrap() as u16;
                    let peer_r: [u8; 65] = BASE64
                        .decode(req["peer_r_point_b64"].as_str().unwrap().as_bytes())
                        .unwrap()
                        .try_into()
                        .unwrap();
                    let reply_raw = BASE64
                        .decode(req["base_ot_reply_b64"].as_str().unwrap().as_bytes())
                        .unwrap();
                    let mut r_pts = [[0u8; 32]; IKNP_KAPPA];
                    for (i, slot) in r_pts.iter_mut().enumerate() {
                        slot.copy_from_slice(&reply_raw[i * 32..(i + 1) * 32]);
                    }
                    let msg = BASE64
                        .decode(req["message_b64"].as_str().unwrap().as_bytes())
                        .unwrap();
                    let add = share.to_additive_2of2(PartyId::B, peer_id).unwrap();
                    let msg_hash: [u8; 32] = Sha256::digest(&msg).into();
                    let (r_be, y_in) = nonce.prepare_mta_inputs(&add, &peer_r, &msg_hash).unwrap();
                    let base_s_keys = base_ot.finish(&r_pts).unwrap();
                    let mut iknp_r = IknpReceiver::from_base_sender(base_s_keys);
                    let choices = mta_p256_pack_choice_bits(&y_in);
                    let (mat, r_batch) = iknp_r.extend(&choices, 512).unwrap();
                    let mut mat_bytes = Vec::with_capacity(12 + mat.u_columns.len());
                    mat_bytes.extend_from_slice(&mat.batch_id.to_le_bytes());
                    mat_bytes.extend_from_slice(&(mat.num_ots as u32).to_le_bytes());
                    mat_bytes.extend_from_slice(&mat.u_columns);
                    let sid = format!("{:032x}", seq);
                    seq += 1;
                    r3_b.insert(sid.clone(), (r_be, y_in, r_batch));
                    (
                        200u16,
                        json!({
                            "ok": true,
                            "session_id": sid,
                            "iknp_matrix_b64": BASE64.encode(&mat_bytes),
                        }),
                    )
                } else if path == "/api/v1/p256/sign/r4" {
                    let sid_in = req["session_id"].as_str().unwrap();
                    let (r_be, x_in, mut iknp_s) = r2_a.remove(sid_in).unwrap();
                    let mat_raw = BASE64
                        .decode(req["iknp_matrix_b64"].as_str().unwrap().as_bytes())
                        .unwrap();
                    let mat = IknpExtMatrix {
                        batch_id: u64::from_le_bytes(mat_raw[0..8].try_into().unwrap()),
                        num_ots: u32::from_le_bytes(mat_raw[8..12].try_into().unwrap()) as usize,
                        u_columns: mat_raw[12..].to_vec(),
                    };
                    let s_batch = iknp_s.process_matrix(&mat).unwrap();
                    let (alpha, cts) = ot_mta_p256_sender(&x_in, &s_batch).unwrap();
                    let s1 = alpha[0].add(alpha[1]);
                    let mut cts_flat = Vec::with_capacity(cts.len() * 32);
                    for c in &cts {
                        cts_flat.extend_from_slice(c);
                    }
                    (
                        200u16,
                        json!({
                            "ok": true,
                            "r_hex": HEXLOWER.encode(&r_be),
                            "s_share_hex": HEXLOWER.encode(&s1.to_be_bytes()),
                            "mta_cts_b64": BASE64.encode(&cts_flat),
                        }),
                    )
                } else if path == "/api/v1/p256/sign/r5" {
                    let sid_in = req["session_id"].as_str().unwrap();
                    let (r_be, y_in, r_batch) = r3_b.remove(sid_in).unwrap();
                    let cts_raw = BASE64
                        .decode(req["mta_cts_b64"].as_str().unwrap().as_bytes())
                        .unwrap();
                    let cts: Vec<[u8; 32]> = cts_raw
                        .chunks_exact(32)
                        .map(|c| c.try_into().unwrap())
                        .collect();
                    let beta = ot_mta_p256_receiver(&y_in, &cts, &r_batch).unwrap();
                    let s2 = beta[0].add(beta[1]);
                    (
                        200u16,
                        json!({
                            "ok": true,
                            "r_hex": HEXLOWER.encode(&r_be),
                            "s_share_hex": HEXLOWER.encode(&s2.to_be_bytes()),
                        }),
                    )
                } else {
                    (404, json!({ "error": "not found" }))
                };
                let body_str = serde_json::to_string(&resp_json).unwrap();
                let resp = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body_str.len(),
                    body_str
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        format!("http://{addr}")
    }

    #[test]
    fn monarch_2of3_p256_threshold_tls_signs_certverify_csr_fails_over_and_quarantines() {
        let mut shares = elektrine_core::p256_shamir_keygen_dealer(2, 3).unwrap().into_iter();
        let sh1 = shares.next().unwrap();
        let sh2 = shares.next().unwrap();
        let sh3 = shares.next().unwrap();
        let group_pk = *sh1.group_pubkey();

        let q1 = Arc::new(AtomicBool::new(false));
        let q2 = Arc::new(AtomicBool::new(false));
        let q3 = Arc::new(AtomicBool::new(false));
        let off1 = Arc::new(AtomicBool::new(false));
        let off2 = Arc::new(AtomicBool::new(false));
        let off3 = Arc::new(AtomicBool::new(false));

        let u1 = spawn_mock_p256_monarch_node(sh1, Arc::clone(&q1), Arc::clone(&off1));
        let u2 = spawn_mock_p256_monarch_node(sh2, Arc::clone(&q2), Arc::clone(&off2));
        let u3 = spawn_mock_p256_monarch_node(sh3, Arc::clone(&q3), Arc::clone(&off3));

        let cfg = MonarchThresholdP256TlsConfig {
            node_id: "ca-edge-01".to_string(),
            key_id: "tls_p256".to_string(),
            platform_domain: "elektrine.com".to_string(),
            monarch_urls: vec![u1, u2, u3],
            api_key: Zeroizing::new("test-oracle-key".to_string()),
            group_public_key: group_pk,
            allow_edge_csr_signing: false,
            boot_signing_seed: Some(Zeroizing::new([0x42u8; 32])),
        };
        let key = MonarchThresholdP256TlsSigningKey::new(cfg.clone()).unwrap();
        let signer = key
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
            .expect("supports ECDSA_NISTP256_SHA256");

        // 1. Valid TLS 1.3 CertificateVerify succeeds via nodes 1+2.
        let preimage =
            elektrine_core::build_tls13_server_cert_verify_preimage(&[0xCDu8; 32]).unwrap();
        let sig1 = signer.sign(&preimage).expect("2-of-3 P-256 sign (1+2)");
        assert_eq!(sig1[0], 0x30);

        // 2. Take node 1 offline: fails over cleanly to nodes 2+3!
        off1.store(true, Ordering::Relaxed);
        let sig2 = signer
            .sign(&preimage)
            .expect("2-of-3 P-256 failover sign (2+3)");
        assert_eq!(sig2[0], 0x30);
        off1.store(false, Ordering::Relaxed);

        // 3. Edge CSR signing is gated off by default with an actionable error.
        let tmp_dir = std::env::temp_dir().join(format!(
            "elektrine-threshold-p256-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp_dir);
        let gated_resolver =
            DynamicThresholdP256CertResolver::new(cfg.clone(), &tmp_dir, 1_700_000_000).unwrap();
        let csr_err = gated_resolver
            .build_csr_pem()
            .expect_err("internet-facing edge CSR signing must fail closed by default");
        assert!(csr_err.contains("EDGE_THRESHOLD_TLS_ALLOW_CSR_SIGNING"));

        // 4. With explicit control-peer opt-in, build multi-SAN PKCS#10 CSR via 2-of-3 quorum.
        let mut admin_cfg = cfg;
        admin_cfg.allow_edge_csr_signing = true;
        let resolver =
            DynamicThresholdP256CertResolver::new(admin_cfg, &tmp_dir, 1_700_000_000).unwrap();
        assert!(resolver.matches_sni("elektrine.com"));
        assert!(resolver.matches_sni("edge-ca.elektrine.com"));
        assert!(!resolver.matches_sni("evil.example"));
        let csr_pem = resolver.build_csr_pem().expect("2-of-3 P-256 CSR");
        if let Ok(mut child) = std::process::Command::new("openssl")
            .args(["req", "-noout", "-verify", "-text"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(csr_pem.as_bytes());
            }
            let out = child.wait_with_output().unwrap();
            assert!(
                out.status.success(),
                "openssl req -verify failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let txt = String::from_utf8_lossy(&out.stdout);
            assert!(txt.contains("DNS:elektrine.com"));
            assert!(txt.contains("DNS:*.elektrine.com"));
            assert!(txt.contains("prime256v1"));
        }
        let _ = fs::remove_dir_all(&tmp_dir);

        // 4. Boot-Gate quarantine (HTTP 403) fails closed immediately without failing over!
        q2.store(true, Ordering::Relaxed);
        assert!(signer.sign(&preimage).is_err());
    }

    #[test]
    fn monarch_conn_pool_deprioritizes_unhealthy_node_for_quorum_pairs() {
        let pool = MonarchConnPool::default();
        let urls = vec![
            "http://100.127.250.5:18081".to_string(),
            "http://100.127.250.2:18081".to_string(),
            "http://100.127.250.7:18081".to_string(),
        ];
        assert_eq!(pool.ordered_pairs(&urls), vec![(0, 1), (0, 2), (1, 2)]);

        pool.mark_unhealthy(&urls[0]);
        assert!(pool.is_unhealthy(&urls[0]));
        assert_eq!(pool.ordered_pairs(&urls), vec![(1, 2), (0, 1), (0, 2)]);

        pool.mark_healthy(&urls[0]);
        assert!(!pool.is_unhealthy(&urls[0]));
        assert_eq!(pool.ordered_pairs(&urls), vec![(0, 1), (0, 2), (1, 2)]);
    }
}
