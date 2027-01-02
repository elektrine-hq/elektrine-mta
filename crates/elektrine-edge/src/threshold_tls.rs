//! Monarch 2-of-N Threshold ECDSA P-256 (`rustls::sign::SigningKey` + `Signer`)
//! for `elektrine-edge`.
//!
//! Eliminates single-host TLS private key custody on Confidential Edge nodes:
//! - The edge node holds ONLY the public leaf certificate chain (P-256 leaf key)
//!   and NEVER possesses the TLS private key in RAM or disk.
//! - On every TLS 1.3 handshake `CertificateVerify`, `rustls` invokes
//!   `MonarchThresholdP256TlsSigner::sign(message)` with the RFC 8446 server
//!   `CertificateVerify` preimage.
//! - This signer executes the 2-of-N P-256 threshold ECDSA signing protocol
//!   across pooled keep-alive WireGuard connections to Monarch nodes with
//!   `requester_node_id: self.node_id`.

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
use elektrine_core::{
    P256Scalar, derive_customer_tls_tweak, finalize_p256_threshold_signature, hmac_sha256_slices,
    is_valid_tls13_server_cert_verify_preimage, normalize_and_validate_tweak_domain,
    tweak_p256_pubkey_uncompressed,
};
use elektrine_ra_peer::{
    LocalRaIdentity, RaPeerMode, RaServerHello, RaVerifyPolicy, compute_ra_http_mac_hex,
    handshake::load_allowed_measurements_env_or_file, parse_ra_mode_env,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, SubjectPublicKeyInfoDer};
use rustls::server::{ClientHello, NoServerSessionStorage, ResolvesServerCert};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{Error as RustlsError, ServerConfig, SignatureAlgorithm, SignatureScheme};
use serde_json::{Value as JsonValue, json};
use sha2::{Digest, Sha256};
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

use crate::attest::{sha256_hex, spki_sha256_from_pem};
use crate::config_sync::CustomerThresholdTlsCert;
use crate::enclave_tls::{
    RENEW_BEFORE_EXPIRY_SECS, assemble_pkcs10_p256_csr_pem, atomic_write, build_p256_spki_der,
    build_pkcs10_csr_cri_der, parse_leaf_not_after_unix,
};

const THRESHOLD_TLS_CONNECT_TIMEOUT: Duration = Duration::from_millis(750);
#[cfg(not(test))]
const THRESHOLD_TLS_RPC_TIMEOUT: Duration = Duration::from_secs(3);
#[cfg(test)]
const THRESHOLD_TLS_RPC_TIMEOUT: Duration = Duration::from_secs(15);
const MONARCH_NODE_COOLDOWN_BASE: Duration = Duration::from_secs(30);
const MONARCH_NODE_COOLDOWN_MAX: Duration = Duration::from_secs(300);
const MAX_MONARCH_RESP_BYTES: usize = 512 * 1024;
#[cfg(not(test))]
const PRESIG_POOL_TARGET: usize = 64;
#[cfg(test)]
const PRESIG_POOL_TARGET: usize = 4;
#[cfg(not(test))]
const PRESIG_POOL_LOW_WATERMARK: usize = 48;
#[cfg(test)]
const PRESIG_POOL_LOW_WATERMARK: usize = 2;
#[cfg(not(test))]
const PRESIG_REFILL_WORKERS: usize = 4;
#[cfg(test)]
const PRESIG_REFILL_WORKERS: usize = 1;
const MAX_IDLE_CONNS_PER_URL: usize = 16;
const PRESIG_MAX_AGE: Duration = Duration::from_secs(90);
const EDGE_MONARCH_RA_CONTEXT: &str = "elektrine-edge-monarch-v1";
const EDGE_MONARCH_RA_SESSION_REFRESH_TTL: Duration = Duration::from_secs(50 * 60);
const EDGE_MONARCH_RA_LEGACY_BACKOFF: Duration = Duration::from_secs(60);

#[derive(Clone)]
pub struct EdgeMonarchRaConfig {
    pub mode: RaPeerMode,
    pub identity: Arc<RwLock<Option<Arc<LocalRaIdentity>>>>,
    retry_gate: Arc<Mutex<Option<Instant>>>,
    last_error: Arc<RwLock<Option<String>>>,
    pub policy: RaVerifyPolicy,
}

impl EdgeMonarchRaConfig {
    pub fn disabled() -> Self {
        Self {
            mode: RaPeerMode::Off,
            identity: Arc::new(RwLock::new(None)),
            retry_gate: Arc::new(Mutex::new(None)),
            last_error: Arc::new(RwLock::new(None)),
            policy: RaVerifyPolicy::for_roles(&["monarch"], Vec::new()),
        }
    }

    pub fn with_identity(
        mode: RaPeerMode,
        identity: Option<Arc<LocalRaIdentity>>,
        policy: RaVerifyPolicy,
    ) -> Self {
        Self {
            mode,
            identity: Arc::new(RwLock::new(identity)),
            retry_gate: Arc::new(Mutex::new(None)),
            last_error: Arc::new(RwLock::new(None)),
            policy,
        }
    }

    pub fn from_env() -> Self {
        let mode = parse_ra_mode_env("EDGE_MONARCH_RA_MODE", RaPeerMode::Auto);
        let allowed_measurements = load_allowed_measurements_env_or_file(
            "EDGE_MONARCH_RA_ALLOWED_MEASUREMENTS",
            &["mx", "edge", "monarch"],
        );
        if mode == RaPeerMode::Required && allowed_measurements.is_empty() {
            eprintln!(
                "WARN: EDGE_MONARCH_RA_MODE=required has zero pinned Monarch measurements; RA handshakes will fail closed"
            );
        }
        let policy = RaVerifyPolicy::for_roles(&["monarch"], allowed_measurements);
        let (identity, last_err) = if mode == RaPeerMode::Off {
            (None, None)
        } else {
            match LocalRaIdentity::capture_live("edge") {
                Ok(id) => (Some(Arc::new(id)), None),
                Err(err) => {
                    if mode == RaPeerMode::Required {
                        eprintln!(
                            "WARN: EDGE_MONARCH_RA_MODE=required initial SEV-SNP RA capture failed (will retry): {err}"
                        );
                    }
                    (None, Some(err))
                }
            }
        };
        Self {
            mode,
            identity: Arc::new(RwLock::new(identity)),
            retry_gate: Arc::new(Mutex::new(None)),
            last_error: Arc::new(RwLock::new(last_err)),
            policy,
        }
    }

    pub fn get_or_init_identity(&self) -> Option<Arc<LocalRaIdentity>> {
        if self.mode == RaPeerMode::Off {
            return None;
        }
        if let Some(id) = self.identity.read().ok().and_then(|g| g.clone()) {
            return Some(id);
        }
        let Ok(mut gate) = self.retry_gate.lock() else {
            return None;
        };
        if let Some(id) = self.identity.read().ok().and_then(|g| g.clone()) {
            return Some(id);
        }
        let now = Instant::now();
        if gate.is_some_and(|last| now.duration_since(last) < Duration::from_secs(5)) {
            return None;
        }
        *gate = Some(now);
        match run_blocking_monarch(|| LocalRaIdentity::capture_live("edge")) {
            Ok(id) => {
                let arc = Arc::new(id);
                if let Ok(mut g) = self.identity.write() {
                    *g = Some(Arc::clone(&arc));
                }
                if let Ok(mut g) = self.last_error.write() {
                    *g = None;
                }
                Some(arc)
            }
            Err(err) => {
                if let Ok(mut g) = self.last_error.write() {
                    *g = Some(err);
                }
                None
            }
        }
    }

    pub fn last_error(&self) -> Option<String> {
        self.last_error.read().ok().and_then(|g| g.clone())
    }

    pub fn is_ready_or_off(&self) -> bool {
        self.mode == RaPeerMode::Off
            || self.identity.read().map(|g| g.is_some()).unwrap_or(false)
    }

    fn should_use_ra(&self) -> bool {
        match self.mode {
            RaPeerMode::Off => false,
            RaPeerMode::Auto => self.get_or_init_identity().is_some(),
            RaPeerMode::Required => true,
        }
    }
}

pub fn spawn_edge_monarch_ra_warmup() {
    tokio::spawn(async move {
        let Ok(cfg) = tokio::task::spawn_blocking(|| default_edge_monarch_ra_config().clone()).await
        else {
            return;
        };
        if cfg.is_ready_or_off() {
            return;
        }
        let delays = [2u64, 4, 8, 15, 30, 60];
        for step in 0.. {
            let secs = delays[step.min(delays.len() - 1)];
            tokio::time::sleep(Duration::from_secs(secs)).await;
            if cfg.is_ready_or_off() {
                break;
            }
            let cfg_attempt = cfg.clone();
            if tokio::task::spawn_blocking(move || cfg_attempt.get_or_init_identity().is_some())
                .await
                .unwrap_or(false)
            {
                break;
            }
        }
    });
}

fn default_edge_monarch_ra_config() -> &'static EdgeMonarchRaConfig {
    static CFG: std::sync::OnceLock<EdgeMonarchRaConfig> = std::sync::OnceLock::new();
    CFG.get_or_init(EdgeMonarchRaConfig::from_env)
}

#[derive(Clone)]
struct CachedEdgeRaSession {
    session_id: String,
    session_mac_key: Zeroizing<[u8; 32]>,
    expires_at: Instant,
}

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
/// with automatic per-node health cooldown and mutual AMD SEV-SNP RA peer sessions.
pub(crate) struct MonarchConnPool {
    idle: Mutex<HashMap<String, Vec<MonarchKeepAliveConn>>>,
    unhealthy_until: Mutex<HashMap<String, (Instant, u32)>>,
    ra_cfg: EdgeMonarchRaConfig,
    ra_sessions: Mutex<HashMap<String, CachedEdgeRaSession>>,
    ra_legacy_until: Mutex<HashMap<String, Instant>>,
}

impl Default for MonarchConnPool {
    fn default() -> Self {
        Self::with_ra_config(default_edge_monarch_ra_config().clone())
    }
}

impl MonarchConnPool {
    fn with_ra_config(ra_cfg: EdgeMonarchRaConfig) -> Self {
        Self {
            idle: Mutex::new(HashMap::new()),
            unhealthy_until: Mutex::new(HashMap::new()),
            ra_cfg,
            ra_sessions: Mutex::new(HashMap::new()),
            ra_legacy_until: Mutex::new(HashMap::new()),
        }
    }
}

impl std::fmt::Debug for MonarchConnPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MonarchConnPool").finish_non_exhaustive()
    }
}

impl MonarchConnPool {
    fn is_unhealthy(&self, base_url: &str) -> bool {
        let now = Instant::now();
        if let Ok(guard) = self.unhealthy_until.lock()
            && let Some(&(deadline, _)) = guard.get(base_url)
        {
            return now < deadline;
        }
        false
    }

    fn failure_streak(&self, base_url: &str) -> u32 {
        self.unhealthy_until
            .lock()
            .ok()
            .and_then(|guard| guard.get(base_url).map(|&(_, streak)| streak))
            .unwrap_or(0)
    }

    fn mark_unhealthy(&self, base_url: &str) {
        if let Ok(mut guard) = self.unhealthy_until.lock() {
            let prev = guard.get(base_url).map(|&(_, s)| s).unwrap_or(0);
            let streak = prev.saturating_add(1).min(8);
            let mult = 1u32 << streak.saturating_sub(1).min(4);
            let cooldown = MONARCH_NODE_COOLDOWN_BASE
                .saturating_mul(mult)
                .min(MONARCH_NODE_COOLDOWN_MAX);
            guard.insert(base_url.to_string(), (Instant::now() + cooldown, streak));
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
                let streak_sum = self.failure_streak(&urls[i]) + self.failure_streak(&urls[j]);
                pairs.push((bad, streak_sum, i, j));
            }
        }
        pairs.sort_unstable();
        pairs.into_iter().map(|(_, _, i, j)| (i, j)).collect()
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

    fn is_ra_legacy(&self, base_url: &str) -> bool {
        if self.ra_cfg.mode == RaPeerMode::Required {
            return false;
        }
        let now = Instant::now();
        if let Ok(mut guard) = self.ra_legacy_until.lock()
            && let Some(&until) = guard.get(base_url)
        {
            if now < until {
                return true;
            }
            guard.remove(base_url);
        }
        false
    }

    fn mark_ra_legacy(&self, base_url: &str) {
        if let Ok(mut guard) = self.ra_legacy_until.lock() {
            guard.insert(
                base_url.to_string(),
                Instant::now() + EDGE_MONARCH_RA_LEGACY_BACKOFF,
            );
        }
    }

    fn evict_ra_session(&self, base_url: &str) {
        if let Ok(mut guard) = self.ra_sessions.lock() {
            guard.remove(base_url);
        }
    }

    fn ensure_ra_session(
        &self,
        base_url: &str,
        api_key: &str,
    ) -> Result<Option<CachedEdgeRaSession>, String> {
        if !self.ra_cfg.should_use_ra() || self.is_ra_legacy(base_url) {
            return Ok(None);
        }
        let now = Instant::now();
        if let Ok(guard) = self.ra_sessions.lock()
            && let Some(cached) = guard.get(base_url)
            && cached.expires_at > now
        {
            return Ok(Some(cached.clone()));
        }

        if self.ra_cfg.mode == RaPeerMode::Required
            && self.ra_cfg.policy.verify_opts.allowed_measurements.is_empty()
            && !self.ra_cfg.policy.verify_opts.allow_unpinned_measurements
        {
            return Err(
                "EDGE_MONARCH_RA_MODE=required has no pinned Monarch SEV-SNP measurements (fail-closed)"
                    .to_string(),
            );
        }

        let Some(id) = self.ra_cfg.get_or_init_identity() else {
            if self.ra_cfg.mode == RaPeerMode::Required {
                let detail = self
                    .ra_cfg
                    .last_error()
                    .unwrap_or_else(|| "unknown".to_string());
                return Err(format!(
                    "EDGE_MONARCH_RA_MODE=required but local AMD SEV-SNP identity is unavailable ({detail})"
                ));
            }
            return Ok(None);
        };

        let (mut hs_state, c_hello) = id.begin_client_handshake(EDGE_MONARCH_RA_CONTEXT)?;
        let hs_body = serde_json::to_vec(&c_hello)
            .map_err(|e| format!("serialize Monarch RA handshake failed: {e}"))?;
        let mut conn = self.checkout(base_url)?;
        let hs_res = conn.post_json("/api/v1/ra/handshake", api_key, &hs_body, true, None);
        let (mut status, mut resp_json) = match hs_res {
            Ok(pair) => {
                if pair.0 == 200 {
                    self.checkin(base_url, conn);
                }
                pair
            }
            Err(e) => {
                self.mark_unhealthy(base_url);
                return Err(format!("Monarch RA handshake transport failed: {e}"));
            }
        };

        // Rolling UKI upgrade compatibility: if Monarch is still running a pre-v2 UKI that
        // rejects RA client hello v2, retry once with legacy v1 when allowed by policy.
        if status == 403
            && self.ra_cfg.policy.allow_legacy_v1_hello
            && resp_json
                .get("error")
                .and_then(|v| v.as_str())
                .is_some_and(|e| e.contains("unsupported RA client hello version 2"))
        {
            let (v1_state, v1_hello) = id.begin_client_handshake_v1(EDGE_MONARCH_RA_CONTEXT)?;
            let v1_body = serde_json::to_vec(&v1_hello)
                .map_err(|e| format!("serialize Monarch RA v1 handshake failed: {e}"))?;
            let mut retry_conn = self.checkout(base_url)?;
            let retry_res =
                retry_conn.post_json("/api/v1/ra/handshake", api_key, &v1_body, true, None);
            let retry_pair = match retry_res {
                Ok(pair) => {
                    if pair.0 == 200 {
                        self.checkin(base_url, retry_conn);
                    }
                    pair
                }
                Err(e) => {
                    self.mark_unhealthy(base_url);
                    return Err(format!("Monarch RA v1 handshake transport failed: {e}"));
                }
            };
            hs_state = v1_state;
            status = retry_pair.0;
            resp_json = retry_pair.1;
        }

        if status == 404 || status == 503 {
            if self.ra_cfg.mode == RaPeerMode::Auto {
                self.mark_ra_legacy(base_url);
                return Ok(None);
            }
            return Err(format!(
                "EDGE_MONARCH_RA_MODE=required but Monarch {base_url} returned HTTP {status} on /api/v1/ra/handshake"
            ));
        }
        if status != 200 || resp_json.get("ok").and_then(|v| v.as_bool()) != Some(true) {
            let err_msg = resp_json
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            return Err(format!(
                "Monarch {base_url} rejected SEV-SNP RA handshake: HTTP {status} ({err_msg})"
            ));
        }
        let session_id = resp_json
            .get("session_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "Monarch RA handshake missing session_id".to_string())?
            .to_string();
        let s_hello: RaServerHello = serde_json::from_value(
            resp_json
                .get("server_hello")
                .cloned()
                .ok_or_else(|| "Monarch RA handshake missing server_hello".to_string())?,
        )
        .map_err(|e| format!("invalid Monarch RA server_hello: {e}"))?;

        let keys = id.finish_client_handshake(hs_state, &s_hello, &self.ra_cfg.policy, None)?;
        if keys.session_id_hex() != session_id {
            return Err("Monarch RA handshake session_id mismatch".to_string());
        }

        let cached = CachedEdgeRaSession {
            session_id,
            session_mac_key: keys.session_mac_key,
            expires_at: Instant::now() + EDGE_MONARCH_RA_SESSION_REFRESH_TTL,
        };
        if let Ok(mut guard) = self.ra_sessions.lock() {
            guard.insert(base_url.to_string(), cached.clone());
        }
        Ok(Some(cached))
    }

    pub(crate) fn post_json(
        &self,
        base_url: &str,
        path: &str,
        api_key: &str,
        body: &[u8],
        keep_alive: bool,
    ) -> Result<(u16, JsonValue), String> {
        let needs_ra = path.starts_with("/api/v1/p256/sign/")
            || path.starts_with("/api/v1/p256/presign/")
            || path == "/api/v1/p256/ecdh-share";
        for ra_attempt in 0..2 {
            let ra_session = if needs_ra {
                self.ensure_ra_session(base_url, api_key)?
            } else {
                None
            };
            let ra_auth = ra_session
                .as_ref()
                .map(|s| (s.session_id.as_str(), &*s.session_mac_key));
            let mut conn = self.checkout(base_url)?;
            let res = conn.post_json(path, api_key, body, keep_alive, ra_auth);
            match &res {
                Ok((status, _)) if *status == 200 => {
                    self.mark_healthy(base_url);
                    if keep_alive {
                        self.checkin(base_url, conn);
                    }
                    return res;
                }
                Ok((403, json_body))
                    if ra_attempt == 0
                        && needs_ra
                        && ra_session.is_some()
                        && json_body
                            .get("error")
                            .and_then(|v| v.as_str())
                            == Some("ra_session_expired") =>
                {
                    if keep_alive {
                        self.checkin(base_url, conn);
                    }
                    self.evict_ra_session(base_url);
                    continue;
                }
                Ok((status, _)) if *status >= 500 => {
                    self.mark_unhealthy(base_url);
                    return res;
                }
                Ok(_) => {
                    if keep_alive {
                        self.checkin(base_url, conn);
                    }
                    return res;
                }
                Err(_) => {
                    self.mark_unhealthy(base_url);
                    return res;
                }
            }
        }
        Err("Monarch RA retry exhausted".to_string())
    }

    pub(crate) fn get_json(
        &self,
        base_url: &str,
        path: &str,
        api_key: &str,
        keep_alive: bool,
    ) -> Result<(u16, JsonValue), String> {
        let mut conn = self.checkout(base_url)?;
        let res = conn.request_json("GET", path, api_key, &[], keep_alive, None);
        match &res {
            Ok((status, _)) if *status == 200 => {
                self.mark_healthy(base_url);
                if keep_alive {
                    self.checkin(base_url, conn);
                }
                res
            }
            Ok(_) => {
                if keep_alive {
                    self.checkin(base_url, conn);
                }
                res
            }
            Err(_) => {
                self.mark_unhealthy(base_url);
                res
            }
        }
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
        ra_auth: Option<(&str, &[u8; 32])>,
    ) -> Result<(u16, JsonValue), String> {
        self.request_json("POST", path, api_key, body, keep_alive, ra_auth)
    }

    fn request_json(
        &mut self,
        method: &str,
        path: &str,
        api_key: &str,
        body: &[u8],
        keep_alive: bool,
        ra_auth: Option<(&str, &[u8; 32])>,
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
        let canonical = format!("{method}\n{path}\n{ts}\n{nonce}\n{body_hash}");
        let sig = HEXLOWER.encode(&hmac_sha256_slices(
            api_key.as_bytes(),
            &[canonical.as_bytes()],
        ));
        let key_fp = HEXLOWER.encode(&Sha256::digest(api_key.trim().as_bytes())[..8]);
        let ra_headers = if let Some((sid, ra_key)) = ra_auth {
            let ra_mac = compute_ra_http_mac_hex(ra_key, sid, method, path, &ts, &nonce, body);
            format!(
                "X-Elektrine-RA-Session: {sid}\r\nX-Elektrine-RA-Signature: sha256={ra_mac}\r\n"
            )
        } else {
            String::new()
        };
        let conn_hdr = if keep_alive { "keep-alive" } else { "close" };
        let req_head = if method == "GET" {
            format!(
                "GET {path} HTTP/1.1\r\nHost: {}\r\n\
                 X-Elektrine-Key-Id: sha256={key_fp}\r\nX-Elektrine-Timestamp: {ts}\r\nX-Elektrine-Nonce: {nonce}\r\n\
                 X-Elektrine-Signature: sha256={sig}\r\n{ra_headers}Connection: {conn_hdr}\r\n\r\n",
                self.host_port
            )
        } else {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\n\
                 X-Elektrine-Key-Id: sha256={key_fp}\r\nX-Elektrine-Timestamp: {ts}\r\nX-Elektrine-Nonce: {nonce}\r\n\
                 X-Elektrine-Signature: sha256={sig}\r\n{ra_headers}Content-Length: {}\r\nConnection: {conn_hdr}\r\n\r\n",
                self.host_port,
                body.len()
            )
        };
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
                            break Err("Monarch response exceeded 512 KiB limit".to_string());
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
}

impl std::fmt::Debug for MonarchThresholdP256TlsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MonarchThresholdP256TlsConfig")
            .field("node_id", &self.node_id)
            .field("key_id", &self.key_id)
            .field("platform_domain", &self.platform_domain)
            .field("monarch_urls", &self.monarch_urls)
            .field("allow_edge_csr_signing", &self.allow_edge_csr_signing)
            .field("api_key", &"[REDACTED]")
            .finish()
    }
}

fn attach_requester_auth(
    cfg: &MonarchThresholdP256TlsConfig,
    payload: &mut JsonValue,
    _purpose: &str,
    _context_digest_hex: &str,
) {
    let Some(obj) = payload.as_object_mut() else {
        return;
    };
    obj.insert("requester_node_id".to_string(), json!(cfg.node_id));
}

fn p256_r1_ctx_hex(key_id: &str) -> String {
    HEXLOWER.encode(&Sha256::digest(key_id.as_bytes()))
}

fn p256_r2_ctx_hex(
    key_id: &str,
    peer_r_point_b64: &str,
    message: &[u8],
    tweak: Option<&CustomerTlsTweakSpec>,
) -> String {
    let peer_r = BASE64.decode(peer_r_point_b64.as_bytes()).unwrap_or_default();
    let mut h = Sha256::new();
    h.update(key_id.as_bytes());
    h.update(b"\0");
    h.update(&peer_r);
    h.update(b"\0");
    h.update(message);
    if let Some(tw) = tweak {
        h.update(b"\0tweak\0");
        h.update(tw.domain.as_bytes());
        h.update(b"\0");
        h.update(tw.epoch.to_be_bytes());
    }
    HEXLOWER.encode(&h.finalize())
}

fn p256_r3_ctx_hex(
    key_id: &str,
    session_id_hex: &str,
    message: &[u8],
    tweak: Option<&CustomerTlsTweakSpec>,
) -> String {
    let sid = HEXLOWER_PERMISSIVE
        .decode(session_id_hex.as_bytes())
        .unwrap_or_default();
    let mut h = Sha256::new();
    h.update(key_id.as_bytes());
    h.update(b"\0");
    h.update(&sid);
    h.update(b"\0");
    h.update(message);
    if let Some(tw) = tweak {
        h.update(b"\0tweak\0");
        h.update(tw.domain.as_bytes());
        h.update(b"\0");
        h.update(tw.epoch.to_be_bytes());
    }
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
    fn pop_fresh_healthy(&self, conn_pool: &MonarchConnPool) -> Option<ReadyP256Presig> {
        let mut q = self.ready.lock().ok()?;
        while let Some(item) = q.pop_front() {
            if item.created_at.elapsed() >= PRESIG_MAX_AGE {
                continue;
            }
            if conn_pool.is_unhealthy(&item.url_a) || conn_pool.is_unhealthy(&item.url_b) {
                continue;
            }
            return Some(item);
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomerTlsTweakSpec {
    pub domain: String,
    pub epoch: u64,
    pub tweaked_public_key: [u8; 65],
}

#[derive(Debug)]
pub struct MonarchThresholdP256TlsSigningKey {
    cfg: Arc<MonarchThresholdP256TlsConfig>,
    conn_pool: Arc<MonarchConnPool>,
    presig_pool: Arc<MonarchP256PresigPool>,
    spki_der: Vec<u8>,
    tweak: Option<CustomerTlsTweakSpec>,
    owns_presig_pool: bool,
}

impl Drop for MonarchThresholdP256TlsSigningKey {
    fn drop(&mut self) {
        if self.owns_presig_pool {
            self.presig_pool.shutdown.store(true, Ordering::Relaxed);
        }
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
            tweak: None,
            owns_presig_pool: true,
        })
    }

    /// Creates a customer-domain tweaked `SigningKey` sharing the SAME Monarch
    /// connection pool and warm presignature pool (`Q_domain = Q_group + t * G`).
    /// Returns `(tweaked_signing_key, expected_spki_sha256_hex)`.
    pub fn for_customer_tweak(
        &self,
        tweak_domain: &str,
        tweak_epoch: u64,
    ) -> Result<(Self, String), String> {
        let norm_domain = normalize_and_validate_tweak_domain(tweak_domain)
            .map_err(|_| format!("invalid customer tweak_domain: {tweak_domain}"))?;
        let tweak = derive_customer_tls_tweak(&norm_domain, tweak_epoch);
        let tweaked_public_key =
            tweak_p256_pubkey_uncompressed(&self.cfg.group_public_key, &tweak)
                .map_err(|e| e.to_string())?;
        let spki_der = build_p256_spki_der(&tweaked_public_key)?;
        let spki_sha256_hex = sha256_hex(&spki_der);
        Ok((
            Self {
                cfg: Arc::clone(&self.cfg),
                conn_pool: Arc::clone(&self.conn_pool),
                presig_pool: Arc::clone(&self.presig_pool),
                spki_der,
                tweak: Some(CustomerTlsTweakSpec {
                    domain: norm_domain,
                    epoch: tweak_epoch,
                    tweaked_public_key,
                }),
                owns_presig_pool: false,
            },
            spki_sha256_hex,
        ))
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
        p256_quorum_sign(
            &self.cfg,
            &self.conn_pool,
            cri_der,
            Some("csr"),
            self.tweak.as_ref(),
        )
    }
}

impl SigningKey for MonarchThresholdP256TlsSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        if offered.contains(&SignatureScheme::ECDSA_NISTP256_SHA256) {
            Some(Box::new(MonarchThresholdP256TlsSigner {
                cfg: Arc::clone(&self.cfg),
                conn_pool: Arc::clone(&self.conn_pool),
                presig_pool: Arc::clone(&self.presig_pool),
                tweak: self.tweak.clone(),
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
    tweak: Option<CustomerTlsTweakSpec>,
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
            // Fast path: 1-RTT parallel online signing from shared warm presignature pool.
            // Try up to two fresh healthy presigs before falling back to 5-round signing.
            for _ in 0..2 {
                let Some(presig) = self.presig_pool.pop_fresh_healthy(&self.conn_pool) else {
                    break;
                };
                match p256_presign_finish_online(
                    &self.cfg,
                    &self.conn_pool,
                    &presig,
                    message,
                    Some("tls13_cert_verify"),
                    self.tweak.as_ref(),
                ) {
                    Ok(sig) => return Ok(sig),
                    Err((true, quarantined_err)) => return Err(quarantined_err),
                    Err((false, _err)) => {
                        // Retry another healthy presig or fall through to 5-round signing.
                    }
                }
            }
            p256_quorum_sign(
                &self.cfg,
                &self.conn_pool,
                message,
                Some("tls13_cert_verify"),
                self.tweak.as_ref(),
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
        &p256_r2_ctx_hex(&cfg.key_id, r_point_b, b"presign", None),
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
        &p256_r3_ctx_hex(&cfg.key_id, sess_b1, b"presign", None),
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
    let dkls_proof = r4
        .get("dkls_proof_b64")
        .and_then(|v| v.as_str())
        .ok_or("r4 missing dkls_proof_b64")?;

    let mut r5_json = json!({
        "session_id": sess_b3,
        "dkls_proof_b64": dkls_proof,
    });
    attach_requester_auth(
        cfg,
        &mut r5_json,
        "p256_presign_r5",
        &p256_sess_ctx_hex(sess_b3, dkls_proof),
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
    tweak: Option<&CustomerTlsTweakSpec>,
) -> Result<Vec<u8>, (bool, String)> {
    let msg_b64 = BASE64.encode(message);

    let mut body_a_json = json!({
        "presig_id": presig.presig_id_a,
        "key_id": cfg.key_id,
        "message_b64": msg_b64,
        "purpose": purpose,
    });
    if let Some(tw) = tweak
        && let Some(obj) = body_a_json.as_object_mut()
    {
        obj.insert("tweak_domain".to_string(), json!(tw.domain));
        obj.insert("tweak_epoch".to_string(), json!(tw.epoch));
    }
    attach_requester_auth(
        cfg,
        &mut body_a_json,
        "p256_presign_sign",
        &p256_r3_ctx_hex(&cfg.key_id, &presig.presig_id_a, message, tweak),
    );
    let body_a = serde_json::to_vec(&body_a_json).map_err(|e| (false, e.to_string()))?;
    let mut body_b_json = json!({
        "presig_id": presig.presig_id_b,
        "key_id": cfg.key_id,
        "message_b64": msg_b64,
        "purpose": purpose,
    });
    if let Some(tw) = tweak
        && let Some(obj) = body_b_json.as_object_mut()
    {
        obj.insert("tweak_domain".to_string(), json!(tw.domain));
        obj.insert("tweak_epoch".to_string(), json!(tw.epoch));
    }
    attach_requester_auth(
        cfg,
        &mut body_b_json,
        "p256_presign_sign",
        &p256_r3_ctx_hex(&cfg.key_id, &presig.presig_id_b, message, tweak),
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
        return Err((true, format!("Monarch rejected signing for node {}: {va}", cfg.node_id)));
    }
    if sb == 403 {
        return Err((true, format!("Monarch rejected signing for node {}: {vb}", cfg.node_id)));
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
    let verify_pk = tweak
        .map(|tw| &tw.tweaked_public_key)
        .unwrap_or(&cfg.group_public_key);
    finalize_p256_threshold_signature(
        verify_pk,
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
    tweak: Option<&CustomerTlsTweakSpec>,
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
            tweak,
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
        None,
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
    tweak: Option<&CustomerTlsTweakSpec>,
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
        return Err((true, format!("Monarch rejected signing for node {}: {r1}", cfg.node_id)));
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
    if let Some(tw) = tweak
        && let Some(obj) = r2_json.as_object_mut()
    {
        obj.insert("tweak_domain".to_string(), json!(tw.domain));
        obj.insert("tweak_epoch".to_string(), json!(tw.epoch));
    }
    attach_requester_auth(
        cfg,
        &mut r2_json,
        "p256_r2",
        &p256_r2_ctx_hex(&cfg.key_id, r_point_b, message, tweak),
    );
    let r2_body = serde_json::to_vec(&r2_json).map_err(|e| (false, e.to_string()))?;
    let (s2, r2) = post_pooled(url_a, api_key_a, "/api/v1/p256/sign/r2", &r2_body)?;
    if s2 == 403 {
        return Err((true, format!("Monarch rejected signing for node {}: {r2}", cfg.node_id)));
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
    if let Some(tw) = tweak
        && let Some(obj) = r3_json.as_object_mut()
    {
        obj.insert("tweak_domain".to_string(), json!(tw.domain));
        obj.insert("tweak_epoch".to_string(), json!(tw.epoch));
    }
    attach_requester_auth(
        cfg,
        &mut r3_json,
        "p256_r3",
        &p256_r3_ctx_hex(&cfg.key_id, sess_b1, message, tweak),
    );
    let r3_body = serde_json::to_vec(&r3_json).map_err(|e| (false, e.to_string()))?;
    let (s3, r3) = post_pooled(url_b, api_key_b, "/api/v1/p256/sign/r3", &r3_body)?;
    if s3 == 403 {
        return Err((true, format!("Monarch rejected signing for node {}: {r3}", cfg.node_id)));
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
        return Err((true, format!("Monarch rejected signing for node {}: {r4}", cfg.node_id)));
    }
    if s4 != 200 {
        return Err((false, format!("Monarch {url_a} r4 HTTP {s4}: {r4}")));
    }
    let r_hex_a = r4.get("r_hex").and_then(|v| v.as_str()).ok_or((false, "r4 missing r_hex".into()))?;
    let s1_hex = r4.get("s_share_hex").and_then(|v| v.as_str()).ok_or((false, "r4 missing s_share_hex".into()))?;
    let dkls_proof = r4.get("dkls_proof_b64").and_then(|v| v.as_str()).ok_or((false, "r4 missing dkls_proof_b64".into()))?;

    let mut r5_json = json!({
        "session_id": sess_b3,
        "dkls_proof_b64": dkls_proof,
    });
    attach_requester_auth(
        cfg,
        &mut r5_json,
        "p256_r5",
        &p256_sess_ctx_hex(sess_b3, dkls_proof),
    );
    let r5_body = serde_json::to_vec(&r5_json).map_err(|e| (false, e.to_string()))?;
    let (s5, r5) = post_pooled(url_b, api_key_b, "/api/v1/p256/sign/r5", &r5_body)?;
    if s5 == 403 {
        return Err((true, format!("Monarch rejected signing for node {}: {r5}", cfg.node_id)));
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
    let verify_pk = tweak
        .map(|tw| &tw.tweaked_public_key)
        .unwrap_or(&cfg.group_public_key);
    finalize_p256_threshold_signature(
        verify_pk,
        &msg_hash,
        &r_be,
        P256Scalar::from_be_bytes_mod_n(&s1_be),
        P256Scalar::from_be_bytes_mod_n(&s2_be),
    )
    .map_err(|e| (false, format!("P-256 threshold signature verification failed: {e}")))
}

/// Live hot-swappable `ResolvesServerCert` for `elektrine-edge` backed by the
/// Monarch 2-of-3 Threshold ECDSA P-256 `SigningKey`. Holds ZERO TLS private key.
/// Serves both the primary platform domain and per-domain tweaked customer L7
/// certificates (exact hostnames and single-level `*.domain` wildcards).
#[derive(Debug)]
pub struct DynamicThresholdP256CertResolver {
    signing_key: Arc<MonarchThresholdP256TlsSigningKey>,
    platform_domain: String,
    spki_sha256_hex: String,
    fullchain_path: PathBuf,
    active: RwLock<Option<Arc<CertifiedKey>>>,
    active_not_after: RwLock<Option<u64>>,
    customer_certs: RwLock<HashMap<String, Arc<CertifiedKey>>>,
    persist_lock: Mutex<()>,
}

fn normalize_customer_cert_host(raw: &str, platform_domain: &str) -> Option<String> {
    let host = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    let base = if let Some(rest) = host.strip_prefix("*.") {
        rest
    } else {
        host.as_str()
    };
    normalize_and_validate_tweak_domain(base).ok()?;
    let plat_suffix = format!(".{platform_domain}");
    if base == platform_domain || base.ends_with(&plat_suffix) {
        return None;
    }
    Some(host)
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
            customer_certs: RwLock::new(HashMap::new()),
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

    pub fn customer_cert_count(&self) -> usize {
        self.customer_certs.read().ok().map(|g| g.len()).unwrap_or(0)
    }

    pub fn matches_platform_sni(&self, sni: &str) -> bool {
        let host = sni.trim().trim_end_matches('.').to_ascii_lowercase();
        host == self.platform_domain || host.ends_with(&format!(".{}", self.platform_domain))
    }

    fn lookup_customer_cert(&self, sni: &str) -> Option<Arc<CertifiedKey>> {
        let host = sni.trim().trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() {
            return None;
        }
        let guard = self.customer_certs.read().ok()?;
        if let Some(exact) = guard.get(&host) {
            return Some(Arc::clone(exact));
        }
        if let Some((label, parent)) = host.split_once('.')
            && !label.is_empty()
            && label != "*"
            && parent.contains('.')
        {
            let wildcard = format!("*.{parent}");
            if let Some(ck) = guard.get(&wildcard) {
                return Some(Arc::clone(ck));
            }
        }
        None
    }

    pub fn matches_customer_sni(&self, sni: &str) -> bool {
        self.lookup_customer_cert(sni).is_some()
    }

    pub fn matches_sni(&self, sni: &str) -> bool {
        self.matches_platform_sni(sni) || self.matches_customer_sni(sni)
    }

    pub fn is_ready_for_sni(&self, sni: &str) -> bool {
        if self.matches_platform_sni(sni) {
            self.is_ready()
        } else {
            self.matches_customer_sni(sni)
        }
    }

    /// Cryptographically validates and atomically replaces the customer Threshold-TLS
    /// certificate table from a signed `ConfigBundle`. Every leaf X.509 certificate
    /// MUST embed the exact tweaked P-256 SPKI `Q_group + derive_customer_tls_tweak(tweak_domain, tweak_epoch) * G`
    /// and be non-expired; mismatched or malformed certs are skipped/rejected.
    /// Returns `(installed_count, rejected_count)`.
    pub fn sync_customer_certs(
        &self,
        certs: &[CustomerThresholdTlsCert],
        now_unix: u64,
    ) -> (usize, usize) {
        let mut next_map: HashMap<String, Arc<CertifiedKey>> =
            HashMap::with_capacity(certs.len());
        let mut rejected = 0usize;
        let expected_key_id = self.signing_key.config().key_id.as_str();

        for entry in certs {
            match self.validate_and_build_customer_cert(entry, expected_key_id, now_unix) {
                Ok((host_key, ck)) => {
                    next_map.insert(host_key, ck);
                }
                Err(err) => {
                    rejected += 1;
                    eprintln!(
                        "ERROR: [elektrine-edge] rejected customer Threshold-TLS cert for host={:?}: {err}",
                        entry.host
                    );
                }
            }
        }

        let installed = next_map.len();
        if let Ok(mut guard) = self.customer_certs.write() {
            *guard = next_map;
        }
        (installed, rejected)
    }

    fn validate_and_build_customer_cert(
        &self,
        entry: &CustomerThresholdTlsCert,
        expected_key_id: &str,
        now_unix: u64,
    ) -> Result<(String, Arc<CertifiedKey>), String> {
        let host_key = normalize_customer_cert_host(&entry.host, &self.platform_domain)
            .ok_or_else(|| "invalid or reserved customer host".to_string())?;
        if let Some(ref kid) = entry.key_id {
            let trimmed_kid = kid.trim();
            if !trimmed_kid.is_empty() && trimmed_kid != expected_key_id {
                return Err(format!(
                    "key_id mismatch (expected {expected_key_id}, got {trimmed_kid})"
                ));
            }
        }
        let (cust_signing_key, expected_spki_sha256) = self
            .signing_key
            .for_customer_tweak(&entry.tweak_domain, entry.tweak_epoch)?;
        if let Some(ref declared_spki) = entry.spki_sha256 {
            let trimmed_spki = declared_spki.trim();
            if !trimmed_spki.is_empty()
                && !trimmed_spki.eq_ignore_ascii_case(&expected_spki_sha256)
            {
                return Err(format!(
                    "declared spki_sha256 mismatch (expected {expected_spki_sha256}, got {trimmed_spki})"
                ));
            }
        }
        let trimmed_pem = entry.fullchain_pem.trim();
        if trimmed_pem.is_empty() {
            return Err("empty customer fullchain_pem".to_string());
        }
        let leaf_spki = spki_sha256_from_pem(trimmed_pem)
            .ok_or_else(|| "could not extract leaf SPKI from customer fullchain".to_string())?;
        if !leaf_spki.eq_ignore_ascii_case(&expected_spki_sha256) {
            return Err(format!(
                "customer leaf SPKI does not match tweaked Q_domain (expected {expected_spki_sha256}, got {leaf_spki})"
            ));
        }
        let not_after = parse_leaf_not_after_unix(trimmed_pem)
            .ok_or_else(|| "could not parse customer leaf notAfter".to_string())?;
        if not_after <= now_unix.saturating_add(3600) {
            return Err("customer leaf certificate expired or expiring too soon".to_string());
        }
        let cert_ders: Vec<CertificateDer<'static>> =
            CertificateDer::pem_reader_iter(&mut BufReader::new(trimmed_pem.as_bytes()))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("invalid customer certificate PEM: {e}"))?;
        if cert_ders.is_empty() {
            return Err("no certificates found in customer PEM".to_string());
        }
        let ck = Arc::new(CertifiedKey::new(cert_ders, Arc::new(cust_signing_key)));
        Ok((host_key, ck))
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
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if let Some(sni) = client_hello.server_name() {
            if self.matches_platform_sni(sni) {
                return self
                    .active
                    .read()
                    .ok()
                    .and_then(|g| g.as_ref().map(Arc::clone));
            }
            return self.lookup_customer_cert(sni);
        }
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
    // Disable TLS 1.3 stateless session resumption tickets and server-side
    // session caching so every new TLS connection MUST run CertificateVerify
    // through Monarch so every TLS 1.3 handshake requires live quorum signing.
    // previously issued sessions without Monarch approval.
    cfg.send_tls13_tickets = 0;
    cfg.session_storage = Arc::new(NoServerSessionStorage {});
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
        spawn_mock_p256_monarch_node_with_counters(
            share,
            quarantined,
            offline,
            Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        )
    }

    fn spawn_mock_p256_monarch_node_with_counters(
        share: elektrine_core::P256ShamirKeyShare,
        quarantined: Arc<AtomicBool>,
        offline: Arc<AtomicBool>,
        sign_count: Arc<std::sync::atomic::AtomicUsize>,
        presign_sign_count: Arc<std::sync::atomic::AtomicUsize>,
    ) -> String {
        use elektrine_core::{
            BaseOtSender, DKLS_MTA_GADGET_BITS, DklsMtaSenderProof, IKNP_KAPPA, IknpExtMatrix,
            IknpReceiver, IknpSender, P256Point, P256ThresholdNonce, PartyId,
            base_ot_receiver_respond, derive_customer_tls_tweak, dkls_mta_p256_prepare_choices,
            dkls_mta_p256_receiver, dkls_mta_p256_sender, dkls_p256_presign_check_points,
            dkls_p256_signing_check_points_with_tweak, normalize_and_validate_tweak_domain,
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut r1_b = BTreeMap::new();
            let mut r2_a = BTreeMap::new();
            let mut r3_b = BTreeMap::new();
            let mut pr2_a = BTreeMap::new();
            let mut pr3_b = BTreeMap::new();
            let mut presigs = BTreeMap::new();
            let mut seq: u64 = 1;
            let parse_tweak = |req: &JsonValue| -> Option<P256Scalar> {
                let dom = req.get("tweak_domain").and_then(|v| v.as_str())?;
                let epoch = req.get("tweak_epoch").and_then(|v| v.as_u64())?;
                let norm = normalize_and_validate_tweak_domain(dom).ok()?;
                Some(derive_customer_tls_tweak(&norm, epoch))
            };
            let mock_sign_ctx = |key_id: &str,
                                 na: u16,
                                 nb: u16,
                                 ra: &[u8; 65],
                                 rb: &[u8; 65],
                                 r_be: &[u8; 32],
                                 mh: &[u8; 32],
                                 tw: Option<P256Scalar>|
             -> [u8; 32] {
                let mut h = Sha256::new();
                h.update(b"mock-dkls-sign\0");
                h.update(key_id.as_bytes());
                h.update(na.to_be_bytes());
                h.update(nb.to_be_bytes());
                h.update(ra);
                h.update(rb);
                h.update(r_be);
                h.update(mh);
                if let Some(t) = tw {
                    h.update([1u8]);
                    h.update(t.to_be_bytes());
                } else {
                    h.update([0u8]);
                }
                h.finalize().into()
            };
            let mock_presign_ctx = |key_id: &str,
                                    na: u16,
                                    nb: u16,
                                    ra: &[u8; 65],
                                    rb: &[u8; 65],
                                    r_be: &[u8; 32]|
             -> [u8; 32] {
                let mut h = Sha256::new();
                h.update(b"mock-dkls-presign\0");
                h.update(key_id.as_bytes());
                h.update(na.to_be_bytes());
                h.update(nb.to_be_bytes());
                h.update(ra);
                h.update(rb);
                h.update(r_be);
                h.finalize().into()
            };
            while let Ok((mut stream, _)) = listener.accept() {
                if offline.load(Ordering::Relaxed) {
                    continue;
                }
                let mut raw = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut expected_total: Option<usize> = None;
                while let Ok(n) = stream.read(&mut tmp) {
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
                    sign_count.fetch_add(1, Ordering::Relaxed);
                    let key_id = req["key_id"].as_str().unwrap_or("tls_p256");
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
                    let r1_point = P256Point::from_uncompressed_bytes(&r_pt).unwrap();
                    let msg_hash: [u8; 32] = Sha256::digest(&msg).into();
                    let tweak = parse_tweak(&req);
                    let (r_be, x_in) = nonce
                        .prepare_mta_inputs_with_tweak(&add, &peer_r, &msg_hash, tweak)
                        .unwrap();
                    let ctx = mock_sign_ctx(key_id, share.node_id, peer_id, &r_pt, &peer_r, &r_be, &msg_hash, tweak);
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
                    r2_a.insert(sid.clone(), (r_be, x_in, [r1_point, r1_point], ctx, iknp_s));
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
                    let key_id = req["key_id"].as_str().unwrap_or("tls_p256");
                    let sid_in = req["session_id"].as_str().unwrap();
                    let (nonce, base_ot) = r1_b.remove(sid_in).unwrap();
                    let own_r = nonce.pub_point;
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
                    let tweak = parse_tweak(&req);
                    let (r_be, y_in) = nonce
                        .prepare_mta_inputs_with_tweak(&add, &peer_r, &msg_hash, tweak)
                        .unwrap();
                    let ctx = mock_sign_ctx(key_id, peer_id, share.node_id, &peer_r, &own_r, &r_be, &msg_hash, tweak);
                    let (bases, expected) = dkls_p256_signing_check_points_with_tweak(
                        &peer_r,
                        add.peer_pubkey(),
                        &r_be,
                        &msg_hash,
                        tweak,
                    )
                    .unwrap();
                    let base_s_keys = base_ot.finish(&r_pts).unwrap();
                    let mut iknp_r = IknpReceiver::from_base_sender(base_s_keys);
                    let enc = dkls_mta_p256_prepare_choices(&y_in, &ctx).unwrap();
                    let (mat, r_batch) = iknp_r
                        .extend(&enc.choice_bits, 2 * DKLS_MTA_GADGET_BITS)
                        .unwrap();
                    let mut mat_bytes = Vec::with_capacity(12 + mat.u_columns.len());
                    mat_bytes.extend_from_slice(&mat.batch_id.to_le_bytes());
                    mat_bytes.extend_from_slice(&(mat.num_ots as u32).to_le_bytes());
                    mat_bytes.extend_from_slice(&mat.u_columns);
                    let sid = format!("{:032x}", seq);
                    seq += 1;
                    r3_b.insert(sid.clone(), (r_be, enc, bases, expected, ctx, r_batch));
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
                    let (r_be, x_in, bases, ctx, mut iknp_s) = r2_a.remove(sid_in).unwrap();
                    let mat_raw = BASE64
                        .decode(req["iknp_matrix_b64"].as_str().unwrap().as_bytes())
                        .unwrap();
                    let mat = IknpExtMatrix {
                        batch_id: u64::from_le_bytes(mat_raw[0..8].try_into().unwrap()),
                        num_ots: u32::from_le_bytes(mat_raw[8..12].try_into().unwrap()) as usize,
                        u_columns: mat_raw[12..].to_vec(),
                    };
                    let s_batch = iknp_s.process_matrix(&mat).unwrap();
                    let (alpha, proof) = dkls_mta_p256_sender(&x_in, &bases, &ctx, &s_batch).unwrap();
                    let proof_bytes = proof.to_bytes().unwrap();
                    let s1 = alpha[0].add(alpha[1]);
                    (
                        200u16,
                        json!({
                            "ok": true,
                            "r_hex": HEXLOWER.encode(&r_be),
                            "s_share_hex": HEXLOWER.encode(&s1.to_be_bytes()),
                            "dkls_proof_b64": BASE64.encode(&proof_bytes),
                        }),
                    )
                } else if path == "/api/v1/p256/sign/r5" {
                    let sid_in = req["session_id"].as_str().unwrap();
                    let (r_be, enc, bases, expected, ctx, r_batch) = r3_b.remove(sid_in).unwrap();
                    let proof_raw = BASE64
                        .decode(req["dkls_proof_b64"].as_str().unwrap().as_bytes())
                        .unwrap();
                    let proof = DklsMtaSenderProof::from_bytes(&proof_raw, 2).unwrap();
                    let beta =
                        dkls_mta_p256_receiver(&enc, &expected, &bases, &ctx, &proof, &r_batch)
                            .unwrap();
                    let s2 = beta[0].add(beta[1]);
                    (
                        200u16,
                        json!({
                            "ok": true,
                            "r_hex": HEXLOWER.encode(&r_be),
                            "s_share_hex": HEXLOWER.encode(&s2.to_be_bytes()),
                        }),
                    )
                } else if path == "/api/v1/p256/presign/r2" {
                    let key_id = req["key_id"].as_str().unwrap_or("tls_p256");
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
                    let add = share.to_additive_2of2(PartyId::A, peer_id).unwrap();
                    let nonce = P256ThresholdNonce::generate().unwrap();
                    let r_pt = nonce.pub_point;
                    let r1_point = P256Point::from_uncompressed_bytes(&r_pt).unwrap();
                    let (r_be, x_in) = nonce.prepare_presign_mta_inputs(&add, &peer_r).unwrap();
                    let ctx = mock_presign_ctx(key_id, share.node_id, peer_id, &r_pt, &peer_r, &r_be);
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
                    pr2_a.insert(
                        sid.clone(),
                        (r_be, x_in, [r1_point, r1_point, r1_point], ctx, iknp_s),
                    );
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
                } else if path == "/api/v1/p256/presign/r3" {
                    let key_id = req["key_id"].as_str().unwrap_or("tls_p256");
                    let sid_in = req["session_id"].as_str().unwrap();
                    let (nonce, base_ot) = r1_b.remove(sid_in).unwrap();
                    let own_r = nonce.pub_point;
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
                    let add = share.to_additive_2of2(PartyId::B, peer_id).unwrap();
                    let (r_be, y_in) = nonce.prepare_presign_mta_inputs(&add, &peer_r).unwrap();
                    let ctx = mock_presign_ctx(key_id, peer_id, share.node_id, &peer_r, &own_r, &r_be);
                    let (bases, expected) =
                        dkls_p256_presign_check_points(&peer_r, add.peer_pubkey()).unwrap();
                    let base_s_keys = base_ot.finish(&r_pts).unwrap();
                    let mut iknp_r = IknpReceiver::from_base_sender(base_s_keys);
                    let enc = dkls_mta_p256_prepare_choices(&y_in, &ctx).unwrap();
                    let (mat, r_batch) = iknp_r
                        .extend(&enc.choice_bits, 3 * DKLS_MTA_GADGET_BITS)
                        .unwrap();
                    let mut mat_bytes = Vec::with_capacity(12 + mat.u_columns.len());
                    mat_bytes.extend_from_slice(&mat.batch_id.to_le_bytes());
                    mat_bytes.extend_from_slice(&(mat.num_ots as u32).to_le_bytes());
                    mat_bytes.extend_from_slice(&mat.u_columns);
                    let sid = format!("{:032x}", seq);
                    seq += 1;
                    pr3_b.insert(sid.clone(), (r_be, enc, bases, expected, ctx, r_batch));
                    (
                        200u16,
                        json!({
                            "ok": true,
                            "session_id": sid,
                            "iknp_matrix_b64": BASE64.encode(&mat_bytes),
                        }),
                    )
                } else if path == "/api/v1/p256/presign/r4" {
                    let sid_in = req["session_id"].as_str().unwrap();
                    let (r_be, x_in, bases, ctx, mut iknp_s) = pr2_a.remove(sid_in).unwrap();
                    let mat_raw = BASE64
                        .decode(req["iknp_matrix_b64"].as_str().unwrap().as_bytes())
                        .unwrap();
                    let mat = IknpExtMatrix {
                        batch_id: u64::from_le_bytes(mat_raw[0..8].try_into().unwrap()),
                        num_ots: u32::from_le_bytes(mat_raw[8..12].try_into().unwrap()) as usize,
                        u_columns: mat_raw[12..].to_vec(),
                    };
                    let s_batch = iknp_s.process_matrix(&mat).unwrap();
                    let (a_shares, proof) =
                        dkls_mta_p256_sender(&x_in, &bases, &ctx, &s_batch).unwrap();
                    let proof_bytes = proof.to_bytes().unwrap();
                    let alpha_a = a_shares[0];
                    let beta_a = a_shares[1].add(a_shares[2]);
                    let pid = format!("{:032x}", seq);
                    seq += 1;
                    presigs.insert(pid.clone(), (r_be, alpha_a, beta_a));
                    (
                        200u16,
                        json!({
                            "ok": true,
                            "presig_id": pid,
                            "r_hex": HEXLOWER.encode(&r_be),
                            "dkls_proof_b64": BASE64.encode(&proof_bytes),
                        }),
                    )
                } else if path == "/api/v1/p256/presign/r5" {
                    let sid_in = req["session_id"].as_str().unwrap();
                    let (r_be, enc, bases, expected, ctx, r_batch) = pr3_b.remove(sid_in).unwrap();
                    let proof_raw = BASE64
                        .decode(req["dkls_proof_b64"].as_str().unwrap().as_bytes())
                        .unwrap();
                    let proof = DklsMtaSenderProof::from_bytes(&proof_raw, 3).unwrap();
                    let b_shares =
                        dkls_mta_p256_receiver(&enc, &expected, &bases, &ctx, &proof, &r_batch)
                            .unwrap();
                    let alpha_b = b_shares[0];
                    let beta_b = b_shares[1].add(b_shares[2]);
                    let pid = format!("{:032x}", seq);
                    seq += 1;
                    presigs.insert(pid.clone(), (r_be, alpha_b, beta_b));
                    (
                        200u16,
                        json!({
                            "ok": true,
                            "presig_id": pid,
                            "r_hex": HEXLOWER.encode(&r_be),
                        }),
                    )
                } else if path == "/api/v1/p256/presign/sign" {
                    sign_count.fetch_add(1, Ordering::Relaxed);
                    presign_sign_count.fetch_add(1, Ordering::Relaxed);
                    let pid = req["presig_id"].as_str().unwrap();
                    let (r_be, alpha, beta) = presigs.remove(pid).unwrap();
                    let msg = BASE64
                        .decode(req["message_b64"].as_str().unwrap().as_bytes())
                        .unwrap();
                    let msg_hash: [u8; 32] = Sha256::digest(&msg).into();
                    let z = P256Scalar::from_be_bytes_mod_n(&msg_hash);
                    let r = P256Scalar::from_be_bytes_mod_n(&r_be);
                    let z_eff = match parse_tweak(&req) {
                        Some(t) => z.add(r.mul(t)),
                        None => z,
                    };
                    let s_share = alpha.mul(z_eff).add(r.mul(beta));
                    (
                        200u16,
                        json!({
                            "ok": true,
                            "r_hex": HEXLOWER.encode(&r_be),
                            "s_share_hex": HEXLOWER.encode(&s_share.to_be_bytes()),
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
        drop(gated_resolver);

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

        // 4. HTTP 403 from Monarch fails closed immediately without failing over!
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

    fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 0x80 {
            out.push(body.len() as u8);
        } else if body.len() <= 0xFF {
            out.push(0x81);
            out.push(body.len() as u8);
        } else {
            out.push(0x82);
            out.push((body.len() >> 8) as u8);
            out.push((body.len() & 0xFF) as u8);
        }
        out.extend_from_slice(body);
        out
    }

    fn der_name_cn(cn: &str) -> Vec<u8> {
        let oid_cn = [0x06, 0x03, 0x55, 0x04, 0x03];
        let val = der_tlv(0x13, cn.as_bytes());
        let attr = der_tlv(0x30, &[&oid_cn[..], &val].concat());
        let rdn = der_tlv(0x31, &attr);
        der_tlv(0x30, &rdn)
    }

    fn der_sign_x509_cert(
        ca_kp: &ring::signature::EcdsaKeyPair,
        serial: u8,
        issuer_cn: &str,
        subject_cn: &str,
        spki_der: &[u8],
        is_ca: bool,
        san_dns: Option<&str>,
    ) -> (Vec<u8>, String) {
        let rng = ring::rand::SystemRandom::new();
        let version = der_tlv(0xA0, &[0x02, 0x01, 0x02]);
        let serial_der = vec![0x02, 0x01, serial];
        // ecdsa-with-SHA256 OID 1.2.840.10045.4.3.2
        let sig_alg = vec![
            0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02,
        ];
        let issuer = der_name_cn(issuer_cn);
        // Validity: 2020-01-01T00:00:00Z .. 2040-01-01T00:00:00Z (UTCTime)
        let nb = der_tlv(0x17, b"200101000000Z");
        let na = der_tlv(0x17, b"400101000000Z");
        let validity = der_tlv(0x30, &[nb, na].concat());
        let subject = der_name_cn(subject_cn);

        let mut ext_items = Vec::new();
        if is_ca {
            // BasicConstraints (2.5.29.19), critical=TRUE, cA=TRUE
            let bc_val = der_tlv(0x30, &[0x01, 0x01, 0xFF]);
            let bc_ext = der_tlv(
                0x30,
                &[
                    vec![0x06, 0x03, 0x55, 0x1D, 0x13],
                    vec![0x01, 0x01, 0xFF],
                    der_tlv(0x04, &bc_val),
                ]
                .concat(),
            );
            ext_items.extend_from_slice(&bc_ext);
            // KeyUsage (2.5.29.15): keyCertSign (bit 5 -> 0x04, unused bits 2)
            let ku_val = vec![0x03, 0x02, 0x02, 0x04];
            let ku_ext = der_tlv(
                0x30,
                &[
                    vec![0x06, 0x03, 0x55, 0x1D, 0x0F],
                    vec![0x01, 0x01, 0xFF],
                    der_tlv(0x04, &ku_val),
                ]
                .concat(),
            );
            ext_items.extend_from_slice(&ku_ext);
        }
        if let Some(dns) = san_dns {
            let dns_entry = der_tlv(0x82, dns.as_bytes());
            let san_seq = der_tlv(0x30, &dns_entry);
            let san_ext = der_tlv(
                0x30,
                &[
                    vec![0x06, 0x03, 0x55, 0x1D, 0x11],
                    der_tlv(0x04, &san_seq),
                ]
                .concat(),
            );
            ext_items.extend_from_slice(&san_ext);
        }
        let exts = der_tlv(0xA3, &der_tlv(0x30, &ext_items));

        let tbs = der_tlv(
            0x30,
            &[
                version,
                serial_der,
                sig_alg.clone(),
                issuer,
                validity,
                subject,
                spki_der.to_vec(),
                exts,
            ]
            .concat(),
        );
        let sig = ca_kp.sign(&rng, &tbs).unwrap();
        let mut sig_bits = Vec::with_capacity(1 + sig.as_ref().len());
        sig_bits.push(0x00);
        sig_bits.extend_from_slice(sig.as_ref());
        let cert_der = der_tlv(
            0x30,
            &[tbs, sig_alg, der_tlv(0x03, &sig_bits)].concat(),
        );
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            BASE64.encode(&cert_der)
        );
        (cert_der, pem)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn customer_threshold_tls_end_to_end_spki_check_wildcards_sni_alt_svc_no_resumption_and_quarantine() {
        use crate::attest::EdgeRuntimeIdentity;
        use crate::atomine::AtomineEdgeGate;
        use crate::config_sync::{EdgeMetrics, OriginEntry, OriginTable};
        use crate::proxy::EdgeProxyState;
        use crate::sni_router::{SniRouterState, ThresholdTlsRouter, serve_sni_router};
        use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
        use rustls::pki_types::ServerName;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener as TokioTcpListener, TcpStream as TokioTcpStream};

        let mut shares = elektrine_core::p256_shamir_keygen_dealer(2, 3)
            .unwrap()
            .into_iter();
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
        let sign_cnt1 = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let presign_cnt1 = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sign_cnt2 = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let presign_cnt2 = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sign_cnt3 = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let presign_cnt3 = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let u1 = spawn_mock_p256_monarch_node_with_counters(
            sh1,
            Arc::clone(&q1),
            Arc::clone(&off1),
            Arc::clone(&sign_cnt1),
            Arc::clone(&presign_cnt1),
        );
        let u2 = spawn_mock_p256_monarch_node_with_counters(
            sh2,
            Arc::clone(&q2),
            Arc::clone(&off2),
            Arc::clone(&sign_cnt2),
            Arc::clone(&presign_cnt2),
        );
        let u3 = spawn_mock_p256_monarch_node_with_counters(
            sh3,
            Arc::clone(&q3),
            Arc::clone(&off3),
            Arc::clone(&sign_cnt3),
            Arc::clone(&presign_cnt3),
        );
        let total_signs = || {
            sign_cnt1.load(Ordering::Relaxed)
                + sign_cnt2.load(Ordering::Relaxed)
                + sign_cnt3.load(Ordering::Relaxed)
        };
        let total_presign_signs = || {
            presign_cnt1.load(Ordering::Relaxed)
                + presign_cnt2.load(Ordering::Relaxed)
                + presign_cnt3.load(Ordering::Relaxed)
        };

        let cfg = MonarchThresholdP256TlsConfig {
            node_id: "nl-edge-cust-test".to_string(),
            key_id: "tls_p256".to_string(),
            platform_domain: "elektrine.com".to_string(),
            monarch_urls: vec![u1, u2, u3],
            api_key: Zeroizing::new("test-oracle-key".to_string()),
            group_public_key: group_pk,
            allow_edge_csr_signing: false,
        };
        let tmp_dir = std::env::temp_dir().join(format!(
            "elektrine-cust-ttls-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp_dir);
        let resolver = Arc::new(
            DynamicThresholdP256CertResolver::new(cfg, &tmp_dir, 1_750_000_000).unwrap(),
        );

        // Give background presign refill worker a moment to stock warm presignatures
        // (breaks immediately once populated; allows up to 60s on saturated debug CI).
        for _ in 0..600 {
            if resolver.signing_key.presig_pool.fresh_len() >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            resolver.signing_key.presig_pool.fresh_len() >= 1,
            "expected warm presignature pool to populate"
        );

        // Generate a test CA and mint valid X.509 v3 leaf certs embedding the tweaked P-256 SPKIs.
        let rng = ring::rand::SystemRandom::new();
        let ca_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let ca_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, ca_pkcs8.as_ref(), &rng)
                .unwrap();
        let ca_spki = build_p256_spki_der(ca_kp.public_key().as_ref()).unwrap();
        let (ca_der, _ca_pem) =
            der_sign_x509_cert(&ca_kp, 1, "Elektrine Test CA", "Elektrine Test CA", &ca_spki, true, None);

        let shop_tweak = derive_customer_tls_tweak("shop.example.com", 1);
        let shop_pk = tweak_p256_pubkey_uncompressed(&group_pk, &shop_tweak).unwrap();
        let shop_spki = build_p256_spki_der(&shop_pk).unwrap();
        let shop_spki_sha = sha256_hex(&shop_spki);
        let (_shop_der, shop_pem) = der_sign_x509_cert(
            &ca_kp,
            2,
            "Elektrine Test CA",
            "shop.example.com",
            &shop_spki,
            false,
            Some("shop.example.com"),
        );

        let wild_tweak = derive_customer_tls_tweak("wild.example.org", 2);
        let wild_pk = tweak_p256_pubkey_uncompressed(&group_pk, &wild_tweak).unwrap();
        let wild_spki = build_p256_spki_der(&wild_pk).unwrap();
        let wild_spki_sha = sha256_hex(&wild_spki);
        let (_wild_der, wild_pem) = der_sign_x509_cert(
            &ca_kp,
            3,
            "Elektrine Test CA",
            "*.wild.example.org",
            &wild_spki,
            false,
            Some("*.wild.example.org"),
        );
        assert_ne!(shop_spki_sha, wild_spki_sha);
        assert_ne!(shop_spki_sha, resolver.spki_sha256_hex());

        // Mint a mismatched cert carrying the untweaked group SPKI (must be rejected!).
        let group_spki = build_p256_spki_der(&group_pk).unwrap();
        let (_bad_der, bad_group_pem) = der_sign_x509_cert(
            &ca_kp,
            4,
            "Elektrine Test CA",
            "spoof.example.net",
            &group_spki,
            false,
            Some("spoof.example.net"),
        );

        let now_unix = 1_750_000_000u64;
        let (installed, rejected) = resolver.sync_customer_certs(
            &[
                CustomerThresholdTlsCert {
                    host: "shop.example.com".to_string(),
                    fullchain_pem: shop_pem.clone(),
                    tweak_domain: "shop.example.com".to_string(),
                    tweak_epoch: 1,
                    spki_sha256: Some(shop_spki_sha.clone()),
                    key_id: Some("tls_p256".to_string()),
                },
                CustomerThresholdTlsCert {
                    host: "*.wild.example.org".to_string(),
                    fullchain_pem: wild_pem.clone(),
                    tweak_domain: "wild.example.org".to_string(),
                    tweak_epoch: 2,
                    spki_sha256: Some(wild_spki_sha.clone()),
                    key_id: None,
                },
                // Mismatched SPKI (leaf carries group SPKI instead of tweaked SPKI) -> rejected!
                CustomerThresholdTlsCert {
                    host: "spoof.example.net".to_string(),
                    fullchain_pem: bad_group_pem,
                    tweak_domain: "spoof.example.net".to_string(),
                    tweak_epoch: 1,
                    spki_sha256: None,
                    key_id: None,
                },
                // Wrong key_id -> rejected!
                CustomerThresholdTlsCert {
                    host: "wrongkid.example.com".to_string(),
                    fullchain_pem: shop_pem.clone(),
                    tweak_domain: "shop.example.com".to_string(),
                    tweak_epoch: 1,
                    spki_sha256: None,
                    key_id: Some("other_key".to_string()),
                },
                // Attempt to shadow platform domain -> rejected!
                CustomerThresholdTlsCert {
                    host: "elektrine.com".to_string(),
                    fullchain_pem: shop_pem.clone(),
                    tweak_domain: "shop.example.com".to_string(),
                    tweak_epoch: 1,
                    spki_sha256: None,
                    key_id: None,
                },
            ],
            now_unix,
        );
        assert_eq!(installed, 2);
        assert_eq!(rejected, 3);
        assert_eq!(resolver.customer_cert_count(), 2);
        assert!(resolver.matches_sni("shop.example.com"));
        assert!(resolver.is_ready_for_sni("shop.example.com"));
        assert!(resolver.matches_sni("app.wild.example.org"));
        assert!(resolver.is_ready_for_sni("app.wild.example.org"));
        assert!(!resolver.matches_sni("spoof.example.net"));
        assert!(!resolver.matches_sni("wrongkid.example.com"));

        // Start a fake customer HTTP origin advertising Alt-Svc: h3=":443" (must be stripped!).
        let origin_listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = origin_listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let body = b"CUSTOMER_THRESHOLD_OK";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nAlt-Svc: h3=\":443\"; ma=86400\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.write_all(body).await;
                let _ = s.shutdown().await;
            }
        });

        let mut table = OriginTable::default();
        for host in ["shop.example.com", "*.wild.example.org"] {
            table.insert_for_test(OriginEntry {
                host: host.to_string(),
                origin_type: "public".to_string(),
                origin_scheme: Some("http".to_string()),
                origin_host: Some("127.0.0.1".to_string()),
                origin_port: Some(origin_addr.port()),
                origin_host_header: Some(host.to_string()),
                atomine_gate: false,
                mode: "confidential_l7".to_string(),
                ..OriginEntry::default()
            });
        }
        let origins = Arc::new(RwLock::new(table));
        let metrics = Arc::new(EdgeMetrics::default());
        // Intentionally enable h3_enabled=true on proxy_state to prove Threshold TLS suppresses h3!
        let proxy_state = EdgeProxyState::new(
            Arc::new(EdgeRuntimeIdentity::generate("nl-edge-cust-test", 1, None)),
            Arc::clone(&origins),
            Arc::clone(&metrics),
            None,
        )
        .with_allow_private_origins_for_test(true)
        .with_atomine_gate(false, Arc::new(AtomineEdgeGate::generate(4)))
        .with_h3_enabled(true)
        .with_threshold_tls_resolver(Some(Arc::clone(&resolver)));

        assert!(!proxy_state.is_h3_allowed_for_host("shop.example.com"));
        assert!(!proxy_state.is_h3_allowed_for_host("app.wild.example.org"));
        assert!(proxy_state.is_h3_allowed_for_host("plain-caddy.example.com"));

        let acceptor = build_threshold_p256_tls_acceptor(Arc::clone(&resolver)).unwrap();
        let sni_listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
        let sni_addr = sni_listener.local_addr().unwrap();
        let sni_state = SniRouterState::new(origins, metrics, "127.0.0.1:1".to_string())
            .with_threshold_tls(ThresholdTlsRouter {
                resolver: Arc::clone(&resolver),
                acceptor,
                proxy_state,
            });
        tokio::spawn(async move {
            let _ = serve_sni_router(sni_listener, sni_state).await;
        });

        // Build a real rustls ClientConfig trusting our test CA (with default session resumption enabled).
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(ca_der)).unwrap();
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
        );
        let connector = tokio_rustls::TlsConnector::from(Arc::clone(&client_cfg));

        async fn read_http_response<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> Vec<u8> {
            let mut out = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                match stream.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(n) => out.extend_from_slice(&chunk[..n]),
                    // On Linux loopback, the server closing a Connection: close
                    // TLS stream right after close_notify can deliver TCP RST
                    // before the client sends its own close_notify.
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::UnexpectedEof
                        ) && !out.is_empty() =>
                    {
                        break;
                    }
                    Err(e) => panic!("failed reading HTTP response over Threshold-TLS: {e:?}"),
                }
            }
            out
        }

        // 1. Handshake #1: shop.example.com (uses shared warm presignature pool + tweaked Q_shop!)
        let tcp1 = TokioTcpStream::connect(sni_addr).await.unwrap();
        let mut tls1 = connector
            .connect(ServerName::try_from("shop.example.com").unwrap(), tcp1)
            .await
            .expect("TLS 1.3 handshake for exact customer domain must succeed");
        tls1.write_all(b"GET /hello HTTP/1.1\r\nHost: shop.example.com\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        tls1.flush().await.unwrap();
        let resp1 = read_http_response(&mut tls1).await;
        let resp1_str = String::from_utf8_lossy(&resp1);
        assert!(resp1_str.contains("CUSTOMER_THRESHOLD_OK"), "{resp1_str}");
        assert!(resp1_str.contains("Alt-Svc: clear\r\n"), "{resp1_str}");
        assert!(!resp1_str.contains("h3=\":443\""), "{resp1_str}");
        let count_after_1 = total_signs();
        assert!(count_after_1 >= 2, "first handshake must hit 2-of-3 Monarch quorum");
        assert!(
            total_presign_signs() >= 2,
            "customer handshake should reuse warm presignature pool"
        );

        // 2. Handshake #2: reconnect to shop.example.com with same ClientConfig -> resumption MUST be disabled!
        let tcp2 = TokioTcpStream::connect(sni_addr).await.unwrap();
        let mut tls2 = connector
            .connect(ServerName::try_from("shop.example.com").unwrap(), tcp2)
            .await
            .expect("second TLS 1.3 handshake must succeed");
        tls2.write_all(b"GET /two HTTP/1.1\r\nHost: shop.example.com\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        tls2.flush().await.unwrap();
        let resp2 = read_http_response(&mut tls2).await;
        assert!(String::from_utf8_lossy(&resp2).contains("CUSTOMER_THRESHOLD_OK"));
        let count_after_2 = total_signs();
        assert!(
            count_after_2 >= count_after_1 + 2,
            "TLS 1.3 resumption must be disabled so second handshake hits Monarch (before={count_after_1}, after={count_after_2})"
        );

        // Wait for the background refill worker to stock at least 1 warm presignature
        // before handshake #3 so debug CI never falls back to a slow inline 2-round
        // DKLS signing inside sni_router's 10s TLS accept timeout.
        for _ in 0..600 {
            if resolver.signing_key.presig_pool.fresh_len() >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        // 3. Handshake #3: wildcard customer domain app.wild.example.org!
        let tcp3 = TokioTcpStream::connect(sni_addr).await.unwrap();
        let mut tls3 = connector
            .connect(ServerName::try_from("app.wild.example.org").unwrap(), tcp3)
            .await
            .expect("TLS 1.3 handshake for wildcard customer domain must succeed");
        tls3.write_all(
            b"GET /wild HTTP/1.1\r\nHost: app.wild.example.org\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        tls3.flush().await.unwrap();
        let resp3 = read_http_response(&mut tls3).await;
        let resp3_str = String::from_utf8_lossy(&resp3);
        assert!(resp3_str.contains("CUSTOMER_THRESHOLD_OK"), "{resp3_str}");
        assert!(resp3_str.contains("Alt-Svc: clear\r\n"), "{resp3_str}");

        // 4. HTTP 403 from Monarch kills customer TLS 1.3 handshakes immediately.
        // and because resumption tickets are disabled, the client CANNOT resume its prior session!
        q2.store(true, Ordering::Relaxed);
        let tcp4 = TokioTcpStream::connect(sni_addr).await.unwrap();
        let res4 = connector
            .connect(ServerName::try_from("shop.example.com").unwrap(), tcp4)
            .await;
        assert!(
            res4.is_err(),
            "Monarch HTTP 403 must kill customer TLS 1.3 handshake immediately"
        );

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn edge_monarch_mutual_sev_snp_ra_enforces_attested_p256_signing() {
        use elektrine_ra_peer::handshake::test_fixtures::SyntheticAmdCa;
        use monarch::http::{HmacReplayVerifier, MonarchServer};
        use monarch::oracle::MonarchBlindOracleConfig;

        let ca = SyntheticAmdCa::generate();
        let meas_edge = [0x61u8; 48];
        let meas_monarch = [0x62u8; 48];
        let edge_id = Arc::new(ca.issue_peer("edge", meas_edge, [0xE1u8; 64], false, 29));
        let monarch_id = Arc::new(ca.issue_peer("monarch", meas_monarch, [0xF2u8; 64], false, 29));

        let oracle_key = "oracle-ra-test-key-0123456789abcdef";
        let admin_key = "admin-ra-test-key-fedcba9876543210";
        let cfg = MonarchBlindOracleConfig::default();
        let srv = MonarchServer::new_with_options(
            Zeroizing::new(oracle_key.to_string()),
            cfg,
            HmacReplayVerifier::new(Zeroizing::new(oracle_key.as_bytes().to_vec()), true),
            Some(Zeroizing::new(admin_key.to_string())),
            true,
        );
        srv.configure_ra_peer(
            RaPeerMode::Required,
            Some(Arc::clone(&monarch_id)),
            ca.verify_policy(&["edge"], vec![meas_edge]),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_url = format!("http://{addr}");
        let srv_handle = tokio::spawn(async move {
            let _ = srv.serve_http(listener).await;
        });

        // 1. Unattested caller (e.g. compromised Origin with valid oracle_key + HMAC) MUST get 403!
        let unattested_pool = MonarchConnPool::with_ra_config(EdgeMonarchRaConfig::disabled());
        let (st_unatt, body_unatt) = unattested_pool
            .post_json(&srv_url, "/api/v1/p256/sign/r1", oracle_key, b"{}", true)
            .expect("HTTP round-trip must succeed");
        assert_eq!(st_unatt, 403, "unattested caller must be blocked: {body_unatt}");
        assert_eq!(
            body_unatt.get("error").and_then(|v| v.as_str()),
            Some("sev_snp_peer_attestation_required")
        );

        // 2. Attested Edge with pinned Monarch measurement completes /api/v1/ra/handshake and
        //    passes RA gate (reaches p256 handler -> 400 missing key_id, NOT 403!).
        let edge_pool = MonarchConnPool::with_ra_config(EdgeMonarchRaConfig::with_identity(
            RaPeerMode::Required,
            Some(Arc::clone(&edge_id)),
            ca.verify_policy(&["monarch"], vec![meas_monarch]),
        ));
        let (st_att, body_att) = edge_pool
            .post_json(&srv_url, "/api/v1/p256/sign/r1", oracle_key, b"{}", true)
            .expect("attested Edge request must succeed");
        assert_ne!(
            st_att, 403,
            "attested Edge must pass RA gate (got {st_att}: {body_att})"
        );
        assert_eq!(st_att, 400);

        // 3. Edge with wrong expected Monarch measurement MUST fail closed locally.
        let wrong_pin_pool = MonarchConnPool::with_ra_config(EdgeMonarchRaConfig::with_identity(
            RaPeerMode::Required,
            Some(Arc::clone(&edge_id)),
            ca.verify_policy(&["monarch"], vec![[0x99u8; 48]]),
        ));
        assert!(
            wrong_pin_pool
                .post_json(&srv_url, "/api/v1/p256/sign/r1", oracle_key, b"{}", true)
                .is_err(),
            "Edge must reject Monarch whose SEV-SNP measurement is not pinned"
        );

        // 4. Unpinned Edge enclave MUST be rejected by Monarch during /api/v1/ra/handshake.
        let rogue_edge_id = Arc::new(ca.issue_peer("edge", [0x88u8; 48], [0xE9u8; 64], false, 29));
        let rogue_pool = MonarchConnPool::with_ra_config(EdgeMonarchRaConfig::with_identity(
            RaPeerMode::Required,
            Some(rogue_edge_id),
            ca.verify_policy(&["monarch"], vec![meas_monarch]),
        ));
        assert!(
            rogue_pool
                .post_json(&srv_url, "/api/v1/p256/sign/r1", oracle_key, b"{}", true)
                .is_err(),
            "Monarch must reject Edge with unpinned SEV-SNP measurement"
        );

        srv_handle.abort();
    }
}
