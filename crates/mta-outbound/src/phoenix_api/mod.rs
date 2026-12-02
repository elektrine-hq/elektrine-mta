use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering, compiler_fence};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chacha20poly1305::{KeyInit, XChaCha20Poly1305, aead::Aead};
use data_encoding::{BASE64, BASE64_MIME, HEXUPPER};
use elektrine_core::{
    OUTBOUND_XWING_SEAL_KEY_ALG, OutboundEphemeralSealKey, OutboundSealedRecipientBytes,
    OutboundXWingSealedRecipientBytes, XWING_CIPHERTEXT_LEN, zeroize_with_fence,
};
use hickory_resolver::TokioResolver;
use hickory_resolver::config::{NameServerConfig, ResolverConfig, ResolverOpts};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::dnssec::Proof;
use hickory_resolver::proto::rr::rdata::TLSA;
use hickory_resolver::proto::rr::{RData, Record, RecordType};
use mail_auth::crypto::{RsaKey, Sha256 as MailSha256};
use mail_auth::dkim::DkimSigner;
use mail_auth::headers::HeaderWriter;
use rsa::PrivateKey as RsaPrivateKey;
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::{DecodePrivateKey, EncodePublicKey};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::{
    ClientConfig as RustlsClientConfig, DigitallySignedStruct, Error as RustlsError,
    SignatureScheme,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject};
use serde::{Deserialize, Serialize};
use serde_json::{Map as JsonMap, Value as JsonValue, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UnixStream};
use tokio::sync::{Mutex, RwLock, Semaphore};
use tokio_rustls::TlsConnector;
use zeroize::{Zeroize, Zeroizing};

pub use crate::tls_dane::is_public_routable_smtp_ip;
use crate::tls_dane::{
    DispatcherError, MAX_RAM_DEFERRAL_RETRIES, MAX_RAM_RING_CAPACITY, RsaSigningKeyRef,
    build_dot_stuffed_smtp_data, format_rfc5322_utc_at_secs, format_rfc5322_utc_now,
    is_dns_record_absent, strip_jpeg_exif_in_ram, verify_dane_tlsa_server_cert,
};

pub const MAX_HTTP_API_BODY_BYTES: usize = 35 * 1_048_576;

#[derive(Default)]
pub struct HttpApiMetrics {
    pub requests_total: AtomicU64,
    pub auth_failures_total: AtomicU64,
    pub rate_limited_total: AtomicU64,
    pub sent_ok_total: AtomicU64,
    pub sent_error_total: AtomicU64,
    pub deferred_in_ram_total: AtomicU64,
    pub deferral_dropped_total: AtomicU64,
    pub dkim_sync_ok_total: AtomicU64,
    pub dkim_sync_error_total: AtomicU64,
    pub dkim_delete_ok_total: AtomicU64,
    pub dkim_delete_error_total: AtomicU64,
}

pub struct LoadedDomainDkim {
    pub domain: String,
    pub selector: String,
    pub rsa_key: RsaKey<MailSha256>,
    pub public_key_pem: String,
    pub dns_txt_value: String,
}

pub(crate) struct EncryptedHttpDeferredItem {
    pub(crate) due_at: Instant,
    pub(crate) attempt: u8,
    pub(crate) mail_from: String,
    pub(crate) rcpt_to: String,
    pub(crate) nonce: [u8; 24],
    pub(crate) ciphertext: Vec<u8>,
}

impl Zeroize for EncryptedHttpDeferredItem {
    fn zeroize(&mut self) {
        zeroize_with_fence(&mut self.mail_from);
        zeroize_with_fence(&mut self.rcpt_to);
        zeroize_with_fence(&mut self.nonce);
        zeroize_with_fence(&mut self.ciphertext);
    }
}

impl Drop for EncryptedHttpDeferredItem {
    fn drop(&mut self) {
        self.zeroize();
        compiler_fence(Ordering::SeqCst);
    }
}

pub(crate) struct HttpRamDeferralRing {
    pub(crate) ring_key: Zeroizing<[u8; 32]>,
    pub(crate) items: VecDeque<EncryptedHttpDeferredItem>,
}

impl HttpRamDeferralRing {
    pub(crate) fn new() -> Result<Self, io::Error> {
        let mut key = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *key)
            .map_err(|_| io::Error::other("OS CSPRNG unavailable for RAM deferral ring"))?;
        Ok(Self {
            ring_key: key,
            items: VecDeque::new(),
        })
    }

    pub(crate) fn delay_for_attempt(attempt: u8) -> Duration {
        let mult = 3u64.saturating_pow(u32::from(attempt.saturating_sub(1)));
        let base_secs = 60u64.saturating_mul(mult);
        let max_jitter = base_secs / 2;
        let jitter_secs = if max_jitter == 0 {
            0
        } else {
            let mut rnd = [0u8; 8];
            if getrandom::fill(&mut rnd).is_ok() {
                u64::from_le_bytes(rnd) % (max_jitter + 1)
            } else {
                0
            }
        };
        Duration::from_secs(base_secs.saturating_add(jitter_secs))
    }

    pub(crate) fn push(
        &mut self,
        mail_from: String,
        rcpt_to: String,
        signed_mime: &[u8],
        attempt: u8,
    ) -> Result<(), io::Error> {
        let delay = Self::delay_for_attempt(attempt);
        self.push_with_delay(mail_from, rcpt_to, signed_mime, attempt, delay)
    }

    pub(crate) fn push_with_delay(
        &mut self,
        mail_from: String,
        rcpt_to: String,
        signed_mime: &[u8],
        attempt: u8,
        delay: Duration,
    ) -> Result<(), io::Error> {
        if self.items.len() >= MAX_RAM_RING_CAPACITY {
            return Err(io::Error::other("RAM deferral ring at capacity"));
        }
        let mut nonce = [0u8; 24];
        getrandom::fill(&mut nonce).map_err(|_| io::Error::other("CSPRNG failure"))?;
        let cipher = XChaCha20Poly1305::new((&*self.ring_key).into());
        let ciphertext = cipher
            .encrypt((&nonce).into(), signed_mime)
            .map_err(|_| io::Error::other("RAM ring AEAD seal failed"))?;
        self.items.push_back(EncryptedHttpDeferredItem {
            due_at: Instant::now() + delay,
            attempt,
            mail_from,
            rcpt_to,
            nonce,
            ciphertext,
        });
        Ok(())
    }

    pub(crate) fn pop_due(&mut self) -> Option<(String, String, Zeroizing<Vec<u8>>, u8)> {
        let now = Instant::now();
        let idx = self.items.iter().position(|item| item.due_at <= now)?;
        let mut entry = self.items.remove(idx)?;
        let cipher = XChaCha20Poly1305::new((&*self.ring_key).into());
        let plain = cipher
            .decrypt((&entry.nonce).into(), entry.ciphertext.as_slice())
            .ok()?;
        let mail_from = std::mem::take(&mut entry.mail_from);
        let rcpt_to = std::mem::take(&mut entry.rcpt_to);
        let attempt = entry.attempt;
        entry.zeroize();
        Some((mail_from, rcpt_to, Zeroizing::new(plain), attempt))
    }
}

mod http_server;
mod mime_builder;
mod mta_sts;

pub(crate) use http_server::*;
pub(crate) use mime_builder::*;
pub use monarch::{
    DEFAULT_BLIND_ORACLE_BURST, DEFAULT_BLIND_ORACLE_RPS, MAX_BLIND_EVAL_BATCH_SIZE,
    MAX_BLIND_R255_EVAL_BATCH_SIZE, MonarchBlindOracleConfig, MonarchCeremonyOutput,
    MonarchOracleState, MonarchR255CeremonyOutput, MonarchReshareOutput, ParsedMonarchKeys,
    compute_monarch_r255_rekey_delta, generate_monarch_ceremony, generate_monarch_r255_ceremony,
    parse_monarch_share_token, reshare_monarch_tokens,
};
pub(crate) use mta_sts::*;
pub use mta_sts::{MtaStsMode, MtaStsPolicy, parse_mta_sts_policy_body, parse_mta_sts_txt_record};

pub struct PhoenixOutboundServer {
    pub mx_hostname: String,
    pub primary_domain: String,
    api_key_sha256: [u8; 32],
    started_at_iso: String,
    started_instant: Instant,
    pub metrics: HttpApiMetrics,
    dkim_dir: Option<PathBuf>,
    dkim_keys: RwLock<HashMap<String, Arc<LoadedDomainDkim>>>,
    rspamd_socket_path: Option<PathBuf>,
    resolver: TokioResolver,
    dane_resolver: Option<TokioResolver>,
    trust_dnssec_ad: bool,
    bind_ipv4: Option<IpAddr>,
    bind_ipv6: Option<IpAddr>,
    #[cfg_attr(not(any(test, debug_assertions)), allow(dead_code))]
    smtp_port_override: Option<u16>,
    deferral_ring: Mutex<HttpRamDeferralRing>,
    mta_sts_cache: Mutex<MtaStsPolicyCache>,
    http_semaphore: Arc<Semaphore>,
    seal_key: Arc<OutboundEphemeralSealKey>,
    pub monarch: MonarchOracleState,
    pub oracle_only: bool,
}

pub const MAX_HTTP_API_CONCURRENT_CONNECTIONS: usize = 128;

pub const MAX_HTTP_REJECT_WRITERS: usize = 32;

pub fn parse_dnssec_validate_env(val: Option<&str>) -> bool {
    let Some(raw) = val else {
        return true;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    !matches!(
        trimmed.to_ascii_lowercase().as_str(),
        "0" | "false" | "no" | "off"
    )
}

pub(crate) fn extract_mx_hosts_and_dnssec_auth(
    answers: &[Record],
    ad_bit: bool,
    local_dnssec_validated: bool,
    trust_upstream_ad: bool,
) -> (Vec<(u16, String)>, bool) {
    let mut hosts = Vec::new();
    let mut all_mx_secure = true;
    for r in answers {
        if let RData::MX(mx) = &r.data {
            let exch = mx.exchange.to_utf8().trim_end_matches('.').to_string();
            if !exch.is_empty() {
                if r.proof != Proof::Secure {
                    all_mx_secure = false;
                }
                hosts.push((mx.preference, exch));
            }
        }
    }
    let authenticated = if local_dnssec_validated {
        !hosts.is_empty() && all_mx_secure
    } else {
        trust_upstream_ad && ad_bit && !hosts.is_empty()
    };
    (hosts, authenticated)
}

pub(crate) fn extract_authenticated_tlsa_records(
    answers: &[Record],
    ad_bit: bool,
    local_dnssec_validated: bool,
    trust_upstream_ad: bool,
) -> Vec<TLSA> {
    if !local_dnssec_validated && !(trust_upstream_ad && ad_bit) {
        return Vec::new();
    }
    answers
        .iter()
        .filter_map(|r| match &r.data {
            RData::TLSA(t) if !local_dnssec_validated || r.proof == Proof::Secure => {
                Some(t.clone())
            }
            _ => None,
        })
        .collect()
}

pub const MAX_OUTBOUND_MIN_DELAY_MS: u64 = 300_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendDispatchOutcome {
    Delivered { message_id: String },
    DeferredInRam { message_id: String },
}

#[derive(Debug)]
pub enum SendHttpError {
    KeyRotated410,
    Status(u16, String),
}

#[derive(Clone)]
pub struct PhoenixOutboundConfig {
    pub mx_hostname: String,
    pub primary_domain: String,
    pub api_key: Zeroizing<String>,
    pub dkim_dir: Option<PathBuf>,
    pub legacy_dkim_dirs: Vec<PathBuf>,
    pub default_dkim_selector: String,
    pub rspamd_socket_path: Option<PathBuf>,
    pub dns_servers: Vec<SocketAddr>,
    pub dnssec_validate: bool,
    pub bind_ipv4: Option<IpAddr>,
    pub bind_ipv6: Option<IpAddr>,
    pub smtp_port_override: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DkimDomainError {
    Forbidden(String),
    Invalid(String),
}

impl std::fmt::Display for DkimDomainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Forbidden(msg) | Self::Invalid(msg) => f.write_str(msg),
        }
    }
}

impl PhoenixOutboundServer {
    pub fn new(cfg: PhoenixOutboundConfig) -> Result<Arc<Self>, DispatcherError> {
        let monarch = MonarchBlindOracleConfig::from_env()?;
        Self::new_with_monarch(cfg, monarch)
    }

    pub fn new_oracle_only(
        api_key: Zeroizing<String>,
        primary_domain: String,
        mut monarch: MonarchBlindOracleConfig,
    ) -> Result<Arc<Self>, DispatcherError> {
        monarch.oracle_only = true;
        Self::new_with_monarch(
            PhoenixOutboundConfig {
                mx_hostname: "monarch-oracle.local".into(),
                primary_domain,
                api_key,
                dkim_dir: None,
                legacy_dkim_dirs: Vec::new(),
                default_dkim_selector: "default".into(),
                rspamd_socket_path: None,
                dns_servers: Vec::new(),
                dnssec_validate: false,
                bind_ipv4: None,
                bind_ipv6: None,
                smtp_port_override: None,
            },
            monarch,
        )
    }

    pub fn new_with_monarch(
        cfg: PhoenixOutboundConfig,
        monarch: MonarchBlindOracleConfig,
    ) -> Result<Arc<Self>, DispatcherError> {
        let api_key_sha256: [u8; 32] = Sha256::digest(cfg.api_key.trim().as_bytes()).into();

        let server_addrs: Vec<SocketAddr> = if cfg.dns_servers.is_empty() {
            vec![
                SocketAddr::from(([1, 1, 1, 1], 53)),
                SocketAddr::from(([9, 9, 9, 9], 53)),
            ]
        } else {
            cfg.dns_servers.clone()
        };
        let trust_dnssec_ad =
            cfg.dnssec_validate || server_addrs.iter().all(|addr| addr.ip().is_loopback());
        let mut name_servers = Vec::with_capacity(server_addrs.len());
        for addr in server_addrs {
            let mut ns = NameServerConfig::udp_and_tcp(addr.ip());
            for conn in &mut ns.connections {
                conn.port = addr.port();
            }
            name_servers.push(ns);
        }
        let resolver_cfg = ResolverConfig::from_parts(None, Vec::new(), name_servers);

        let mut resolver_opts = ResolverOpts::default();
        resolver_opts.edns0 = true;
        resolver_opts.validate = false;
        let resolver = TokioResolver::builder_with_config(
            resolver_cfg.clone(),
            TokioRuntimeProvider::default(),
        )
        .with_options(resolver_opts)
        .build()
        .map_err(|e| DispatcherError::DnsResolution(e.to_string()))?;

        let dane_resolver = if cfg.dnssec_validate {
            let mut dane_opts = ResolverOpts::default();
            dane_opts.edns0 = true;
            dane_opts.validate = true;
            Some(
                TokioResolver::builder_with_config(resolver_cfg, TokioRuntimeProvider::default())
                    .with_options(dane_opts)
                    .build()
                    .map_err(|e| DispatcherError::DnsResolution(e.to_string()))?,
            )
        } else {
            None
        };

        let mut initial_keys = HashMap::new();
        if !monarch.oracle_only {
            for legacy_dir in &cfg.legacy_dkim_dirs {
                load_dkim_directory(
                    legacy_dir,
                    &cfg.primary_domain,
                    &cfg.default_dkim_selector,
                    &mut initial_keys,
                );
            }
            if let Some(ref writable_dir) = cfg.dkim_dir {
                load_dkim_directory(
                    writable_dir,
                    &cfg.primary_domain,
                    &cfg.default_dkim_selector,
                    &mut initial_keys,
                );
            }
        }

        let seal_key = if let Ok(seed_hex) = std::env::var("MTA_IDENTITY_ED25519_SEED_HEX")
            && let Ok(seed_vec) =
                data_encoding::HEXLOWER_PERMISSIVE.decode(seed_hex.trim().as_bytes())
            && let Ok(seed_arr) = <[u8; 32]>::try_from(seed_vec.as_slice())
        {
            OutboundEphemeralSealKey::generate_with_identity_seed(Zeroizing::new(seed_arr))
                .map_err(DispatcherError::Crypto)?
        } else {
            OutboundEphemeralSealKey::generate().map_err(DispatcherError::Crypto)?
        };

        let effective_dkim_dir = if monarch.oracle_only {
            None
        } else {
            cfg.dkim_dir
        };
        let effective_rspamd_socket = if monarch.oracle_only {
            None
        } else {
            cfg.rspamd_socket_path
        };

        let srv = Arc::new(Self {
            mx_hostname: cfg.mx_hostname,
            primary_domain: cfg.primary_domain.to_ascii_lowercase(),
            api_key_sha256,
            started_at_iso: format_iso8601_utc_now(),
            started_instant: Instant::now(),
            metrics: HttpApiMetrics::default(),
            dkim_dir: effective_dkim_dir,
            dkim_keys: RwLock::new(initial_keys),
            rspamd_socket_path: effective_rspamd_socket,
            resolver,
            dane_resolver,
            trust_dnssec_ad,
            bind_ipv4: cfg.bind_ipv4,
            bind_ipv6: cfg.bind_ipv6,
            smtp_port_override: cfg.smtp_port_override,
            deferral_ring: Mutex::new(HttpRamDeferralRing::new()?),
            mta_sts_cache: Mutex::new(MtaStsPolicyCache::new()),
            http_semaphore: Arc::new(Semaphore::new(MAX_HTTP_API_CONCURRENT_CONNECTIONS)),
            seal_key: Arc::new(seal_key),
            monarch: MonarchOracleState::new(&monarch),
            oracle_only: monarch.oracle_only,
        });

        Ok(srv)
    }

    pub fn is_monarch_configured(&self) -> bool {
        self.monarch.is_configured()
    }

    pub fn is_monarch_r255_configured(&self) -> bool {
        self.monarch.is_r255_configured()
    }

    pub fn is_monarch_previous_r255_configured(&self) -> bool {
        self.monarch.is_previous_r255_configured()
    }

    pub fn monarch_node_id(&self) -> Option<u16> {
        self.monarch.node_id()
    }

    pub fn is_monarch_previous_configured(&self) -> bool {
        self.monarch.is_previous_configured()
    }

    pub fn monarch_previous_node_id(&self) -> Option<u16> {
        self.monarch.previous_node_id()
    }

    pub fn monarch_canary_hex(&self) -> Option<String> {
        self.monarch.canary_hex()
    }

    pub fn monarch_r255_canary_hex(&self) -> Option<String> {
        self.monarch.r255_canary_hex()
    }

    pub fn monarch_r255_pubkey_hex(&self) -> Option<String> {
        self.monarch.r255_pubkey_hex()
    }

    pub fn monarch_previous_canary_hex(&self) -> Option<String> {
        self.monarch.previous_canary_hex()
    }

    pub fn monarch_previous_r255_canary_hex(&self) -> Option<String> {
        self.monarch.previous_r255_canary_hex()
    }

    pub fn seal_key_id(&self) -> &str {
        self.seal_key.key_id()
    }

    pub fn seal_public_key_bytes(&self) -> &[u8; 32] {
        self.seal_key.public_key_bytes()
    }

    pub fn seal_key_descriptor_json(&self) -> JsonValue {
        json!({
            "key_id": self.seal_key.key_id(),
            "algorithm": "X25519-XChaCha20-Poly1305",
            "public_key": BASE64.encode(self.seal_key.public_key_bytes()),
            "ed25519_pub": BASE64.encode(self.seal_key.ed25519_public_key_bytes()),
            "signature": BASE64.encode(self.seal_key.signature_bytes()),
            "xwing_algorithm": OUTBOUND_XWING_SEAL_KEY_ALG,
            "xwing_public_key": BASE64.encode(self.seal_key.xwing_public_key_bytes()),
            "xwing_signature": BASE64.encode(self.seal_key.xwing_signature_bytes()),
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

    pub async fn upsert_dkim_domain(
        &self,
        domain: &str,
        selector: &str,
        private_key_pem: &str,
    ) -> Result<Arc<LoadedDomainDkim>, DkimDomainError> {
        let clean_domain = sanitize_domain_name(domain).map_err(DkimDomainError::Invalid)?;
        let clean_selector = sanitize_selector_name(selector).map_err(DkimDomainError::Invalid)?;
        let loaded = Arc::new(
            parse_loaded_dkim_key(&clean_domain, &clean_selector, private_key_pem.as_bytes())
                .map_err(DkimDomainError::Invalid)?,
        );

        let mut guard = self.dkim_keys.write().await;
        if clean_domain.eq_ignore_ascii_case(&self.primary_domain)
            && let Some(existing) = guard.get(&clean_domain)
        {
            if existing.selector == loaded.selector
                && existing.dns_txt_value == loaded.dns_txt_value
            {
                return Ok(Arc::clone(existing));
            }
            return Err(DkimDomainError::Forbidden(
                "cannot overwrite primary domain DKIM key".to_string(),
            ));
        }

        if let Some(ref base_dir) = self.dkim_dir {
            persist_dkim_key_on_disk(base_dir, &clean_domain, &clean_selector, private_key_pem)
                .map_err(|e| {
                    DkimDomainError::Invalid(format!("failed to persist DKIM key: {e}"))
                })?;
        }

        guard.insert(clean_domain, Arc::clone(&loaded));
        Ok(loaded)
    }

    pub async fn get_dkim_domain(&self, domain: &str) -> Option<Arc<LoadedDomainDkim>> {
        let clean_domain = sanitize_domain_name(domain).ok()?;
        let guard = self.dkim_keys.read().await;
        guard.get(&clean_domain).cloned()
    }

    pub async fn delete_dkim_domain(&self, domain: &str) -> Result<bool, DkimDomainError> {
        let clean_domain = sanitize_domain_name(domain).map_err(DkimDomainError::Invalid)?;
        if clean_domain.eq_ignore_ascii_case(&self.primary_domain) {
            return Err(DkimDomainError::Forbidden(
                "cannot delete primary domain DKIM key".to_string(),
            ));
        }
        let mut guard = self.dkim_keys.write().await;
        if let Some(ref base_dir) = self.dkim_dir {
            let domain_dir = base_dir.join(&clean_domain);
            if domain_dir.exists() {
                fs::remove_dir_all(&domain_dir).map_err(|e| {
                    DkimDomainError::Invalid(format!("failed to delete DKIM key: {e}"))
                })?;
            }
        }
        Ok(guard.remove(&clean_domain).is_some())
    }

    pub async fn serve_http(self: Arc<Self>, listener: TcpListener) -> io::Result<()> {
        if !self.oracle_only {
            let bg_self = Arc::clone(&self);
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_millis(250));
                loop {
                    ticker.tick().await;
                    bg_self.drain_due_deferrals().await;
                }
            });
        }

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

    pub async fn drain_due_deferrals(&self) {
        loop {
            let popped = {
                let mut ring = self.deferral_ring.lock().await;
                ring.pop_due()
            };
            let Some((mail_from, rcpt_to, mut signed_mime, attempt)) = popped else {
                break;
            };
            let rcpt_domain = extract_email_domain(&rcpt_to).unwrap_or_default();
            if !rcpt_domain.is_empty() {
                match self
                    .deliver_single_recipient(&mail_from, &rcpt_to, &rcpt_domain, &signed_mime)
                    .await
                {
                    Ok(()) => {}
                    Err(DispatcherError::RemoteTempDeferral4xx(reason))
                        if attempt < MAX_RAM_DEFERRAL_RETRIES =>
                    {
                        let mut ring = self.deferral_ring.lock().await;
                        if ring
                            .push(mail_from, rcpt_to, &signed_mime, attempt + 1)
                            .is_ok()
                        {
                            self.metrics
                                .deferred_in_ram_total
                                .fetch_add(1, Ordering::Relaxed);
                            let _ = reason;
                            eprintln!(
                                "mta-outbound warning: {}",
                                format_sanitized_delivery_warning(
                                    &format!("deferral retry {attempt} re-queued"),
                                    &DispatcherError::RemoteTempDeferral4xx(String::new())
                                )
                            );
                        } else {
                            self.metrics
                                .deferral_dropped_total
                                .fetch_add(1, Ordering::Relaxed);
                            let _ = reason;
                            eprintln!(
                                "mta-outbound warning: {}",
                                format_sanitized_delivery_warning(
                                    "dropping deferred message (RAM ring full)",
                                    &DispatcherError::RemoteTempDeferral4xx(String::new())
                                )
                            );
                        }
                    }
                    Err(err) => {
                        self.metrics
                            .deferral_dropped_total
                            .fetch_add(1, Ordering::Relaxed);
                        eprintln!(
                            "mta-outbound warning: {}",
                            format_sanitized_delivery_warning(
                                &format!("dropping deferred message after attempt {attempt}"),
                                &err
                            )
                        );
                    }
                }
            }
            zeroize_with_fence(&mut *signed_mime);
        }
    }

    pub async fn handle_send_or_sealed_request(
        &self,
        mut body_bytes: Zeroizing<Vec<u8>>,
    ) -> Result<SendDispatchOutcome, SendHttpError> {
        let parsed_val: JsonValue = serde_json::from_slice(&body_bytes)
            .map_err(|e| SendHttpError::Status(400, format!("invalid send JSON payload: {e}")))?;

        if let Some(env_val) = parsed_val.get("sealed_envelope").filter(|v| !v.is_null()) {
            zeroize_with_fence(&mut *body_bytes);
            let env_owned = env_val.clone();
            drop(parsed_val);
            let seal_key = Arc::clone(&self.seal_key);
            let inner_plain = tokio::task::spawn_blocking(move || {
                unseal_sealed_envelope_json_with_key(&seal_key, &env_owned)
            })
            .await
            .map_err(|e| {
                SendHttpError::Status(500, format!("sealed_envelope join error: {e}"))
            })??;
            return self
                .handle_send_payload_outcome(inner_plain)
                .await
                .map_err(|(code, msg)| SendHttpError::Status(code, msg));
        }

        drop(parsed_val);
        self.handle_send_payload_outcome(body_bytes)
            .await
            .map_err(|(code, msg)| SendHttpError::Status(code, msg))
    }
}

pub(crate) fn unseal_sealed_envelope_json_with_key(
    seal_key: &OutboundEphemeralSealKey,
    env_val: &JsonValue,
) -> Result<Zeroizing<Vec<u8>>, SendHttpError> {
    let obj = env_val.as_object().ok_or_else(|| {
        SendHttpError::Status(400, "sealed_envelope must be a JSON object".into())
    })?;
    let version = obj.get("version").and_then(JsonValue::as_u64).unwrap_or(0);
    let algorithm = obj
        .get("algorithm")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let is_xwing_v2 = version == 2 && algorithm == OUTBOUND_XWING_SEAL_KEY_ALG;
    let is_x25519_v1 = version == 1 && algorithm == "X25519-XChaCha20-Poly1305";
    if !is_xwing_v2 && !is_x25519_v1 {
        return Err(SendHttpError::Status(
            400,
            "unsupported sealed_envelope version or algorithm".into(),
        ));
    }

    let recipients = obj
        .get("recipients")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            SendHttpError::Status(400, "sealed_envelope missing recipients array".into())
        })?;

    let matching = recipients.iter().find(|r| {
        r.get("key_id")
            .and_then(JsonValue::as_str)
            .is_some_and(|kid| kid == seal_key.key_id())
    });
    let Some(rcpt_entry) = matching else {
        return Err(SendHttpError::KeyRotated410);
    };

    let wrap_nonce = decode_fixed_b64::<24>(rcpt_entry, "nonce")?;
    let wrap_ct = decode_fixed_b64::<32>(rcpt_entry, "ciphertext")?;
    let wrap_tag = decode_fixed_b64::<16>(rcpt_entry, "tag")?;

    let payload_nonce = decode_fixed_b64::<24>(env_val, "payload_nonce")?;
    let payload_ct_str = obj
        .get("ciphertext")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| SendHttpError::Status(400, "sealed_envelope missing ciphertext".into()))?;
    let payload_ct = BASE64
        .decode(payload_ct_str.trim().as_bytes())
        .map_err(|_| {
            SendHttpError::Status(400, "invalid base64 sealed_envelope ciphertext".into())
        })?;
    let payload_tag = decode_fixed_b64::<16>(env_val, "tag")?;

    if is_xwing_v2 {
        let ct_xwing = decode_fixed_b64::<XWING_CIPHERTEXT_LEN>(rcpt_entry, "ct_xwing")?;
        let rcpt_bytes = OutboundXWingSealedRecipientBytes {
            key_id: seal_key.key_id().to_string(),
            ct_xwing,
            nonce: wrap_nonce,
            ciphertext: wrap_ct,
            tag: wrap_tag,
        };
        seal_key
            .unseal_xwing_payload(&rcpt_bytes, &payload_nonce, &payload_ct, &payload_tag)
            .map_err(|e| {
                SendHttpError::Status(400, format!("sealed_envelope decryption failed: {e}"))
            })
    } else {
        let epk = decode_fixed_b64::<32>(rcpt_entry, "epk_x25519")?;
        let rcpt_bytes = OutboundSealedRecipientBytes {
            key_id: seal_key.key_id().to_string(),
            epk_x25519: epk,
            nonce: wrap_nonce,
            ciphertext: wrap_ct,
            tag: wrap_tag,
        };

        seal_key
            .unseal_payload(&rcpt_bytes, &payload_nonce, &payload_ct, &payload_tag)
            .map_err(|e| {
                SendHttpError::Status(400, format!("sealed_envelope decryption failed: {e}"))
            })
    }
}

impl PhoenixOutboundServer {
    pub async fn handle_send_payload_outcome(
        &self,
        mut body_bytes: Zeroizing<Vec<u8>>,
    ) -> Result<SendDispatchOutcome, (u16, String)> {
        let mut req: SendApiRequest = serde_json::from_slice(&body_bytes)
            .map_err(|e| (400, format!("invalid send JSON payload: {e}")))?;
        zeroize_with_fence(&mut *body_bytes);

        let min_delay_ms = req.min_delay_ms.unwrap_or(0).min(MAX_OUTBOUND_MIN_DELAY_MS);

        let envelope_from = extract_angle_or_bare_email(
            req.sender
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .or(req.from.as_deref())
                .unwrap_or(""),
        );

        let all_recipients = collect_unique_recipients(&req);
        if all_recipients.is_empty() {
            return Err((400, "at least one recipient is required".into()));
        }

        let sign_domain = extract_email_domain(&envelope_from)
            .or_else(|| {
                req.from
                    .as_deref()
                    .and_then(|f| extract_email_domain(&extract_angle_or_bare_email(f)))
            })
            .unwrap_or_else(|| self.primary_domain.clone());

        let (mut mime_bytes, message_id) = if let Some(ref raw_b64) = req.raw_base64 {
            let trimmed: String = raw_b64
                .chars()
                .filter(|c| !c.is_ascii_whitespace())
                .collect();
            let decoded = Zeroizing::new(
                BASE64
                    .decode(trimmed.as_bytes())
                    .map_err(|_| (400, "invalid raw_base64 payload".into()))?,
            );
            let mut normalized = normalize_crlf_in_ram(&decoded);
            let mut sanitized = strip_privacy_leaking_client_headers_in_ram(&normalized);
            zeroize_with_fence(&mut *normalized);
            if min_delay_ms > 0 && !has_existing_dkim_for_domain(&sanitized, &sign_domain) {
                let post_hold_date = format_post_hold_quantized_utc_date(min_delay_ms);
                let rewritten = replace_or_insert_date_header_in_ram(&sanitized, &post_hold_date);
                zeroize_with_fence(&mut *sanitized);
                sanitized = rewritten;
            }
            let msg_id = extract_header_value(&sanitized, "message-id")
                .unwrap_or_else(|| generate_msg_id(&sign_domain));
            (sanitized, msg_id)
        } else {
            build_structured_mime(&mut req, &sign_domain).map_err(|e| (400, e))?
        };

        let signed_mime = self
            .maybe_sign_dkim_in_ram(&sign_domain, &mime_bytes)
            .await
            .map_err(|e| (500, e))?;
        zeroize_with_fence(&mut *mime_bytes);

        if let Some(ref sock_path) = self.rspamd_socket_path
            && let Some(first_rcpt) = all_recipients.first()
            && outbound_rspamd_rejects(sock_path, &envelope_from, first_rcpt, &signed_mime).await
        {
            let mut drop_buf = signed_mime;
            zeroize_with_fence(&mut *drop_buf);
            return Err((422, "outbound message rejected by spam filter".into()));
        }

        if min_delay_ms > 0 {
            let hold_delay = Duration::from_millis(min_delay_ms);
            let mut queued = 0usize;
            let mut last_err: Option<String> = None;
            {
                let mut ring = self.deferral_ring.lock().await;
                for rcpt in &all_recipients {
                    if extract_email_domain(rcpt).is_none() {
                        last_err = Some(format!("invalid recipient address: {rcpt}"));
                        continue;
                    }
                    match ring.push_with_delay(
                        envelope_from.clone(),
                        rcpt.clone(),
                        &signed_mime,
                        0,
                        hold_delay,
                    ) {
                        Ok(()) => queued += 1,
                        Err(e) => last_err = Some(e.to_string()),
                    }
                }
            }
            let mut cleanup_mime = signed_mime;
            zeroize_with_fence(&mut *cleanup_mime);
            compiler_fence(Ordering::SeqCst);

            if queued == 0 {
                return Err((
                    503,
                    last_err.unwrap_or_else(|| "RAM deferral ring unavailable".into()),
                ));
            }
            return Ok(SendDispatchOutcome::DeferredInRam { message_id });
        }

        let mut last_hard_err: Option<String> = None;
        let mut delivered_now = 0usize;
        let mut deferred_now = 0usize;

        let mut domain_groups: Vec<(String, Vec<String>)> = Vec::new();
        let mut domain_group_idx: HashMap<String, usize> = HashMap::new();
        for rcpt in &all_recipients {
            let Some(rcpt_domain) = extract_email_domain(rcpt) else {
                last_hard_err = Some(format!("invalid recipient address: {rcpt}"));
                continue;
            };
            let norm_dom = rcpt_domain
                .trim()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if let Some(&idx) = domain_group_idx.get(&norm_dom) {
                domain_groups[idx].1.push(rcpt.clone());
            } else {
                domain_group_idx.insert(norm_dom.clone(), domain_groups.len());
                domain_groups.push((norm_dom, vec![rcpt.clone()]));
            }
        }

        for (rcpt_domain, rcpts) in domain_groups {
            let per_rcpt = self
                .deliver_domain_recipients(&envelope_from, &rcpts, &rcpt_domain, &signed_mime)
                .await;
            for (rcpt, res) in per_rcpt {
                match res {
                    Ok(()) => {
                        delivered_now += 1;
                    }
                    Err(DispatcherError::RemoteTempDeferral4xx(reason)) => {
                        let mut ring = self.deferral_ring.lock().await;
                        match ring.push(envelope_from.clone(), rcpt, &signed_mime, 1) {
                            Ok(()) => {
                                deferred_now += 1;
                                self.metrics
                                    .deferred_in_ram_total
                                    .fetch_add(1, Ordering::Relaxed);
                                let _ = reason;
                                eprintln!(
                                    "mta-outbound warning: {}",
                                    format_sanitized_delivery_warning(
                                        "deferred delivery in RAM ring",
                                        &DispatcherError::RemoteTempDeferral4xx(String::new())
                                    )
                                );
                            }
                            Err(_) => {
                                eprintln!(
                                    "mta-outbound warning: {}",
                                    format_sanitized_delivery_warning(
                                        "delivery deferred and RAM ring unavailable",
                                        &DispatcherError::RemoteTempDeferral4xx(String::new())
                                    )
                                );
                                last_hard_err = Some(format!("temporary deferral ({reason})"));
                            }
                        }
                    }
                    Err(err) => {
                        eprintln!(
                            "mta-outbound warning: {}",
                            format_sanitized_delivery_warning("delivery failed", &err)
                        );
                        last_hard_err = Some(err.to_string());
                    }
                }
            }
        }

        let mut cleanup_mime = signed_mime;
        zeroize_with_fence(&mut *cleanup_mime);
        compiler_fence(Ordering::SeqCst);

        if delivered_now == 0 && deferred_now == 0 {
            return Err((
                502,
                last_hard_err.unwrap_or_else(|| "SMTP delivery failed".into()),
            ));
        }

        if delivered_now == 0 {
            return Ok(SendDispatchOutcome::DeferredInRam { message_id });
        }

        Ok(SendDispatchOutcome::Delivered { message_id })
    }

    pub(crate) async fn maybe_sign_dkim_in_ram(
        &self,
        sender_domain: &str,
        unsigned_mime: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        if has_existing_dkim_for_domain(unsigned_mime, sender_domain) {
            return Ok(Zeroizing::new(unsigned_mime.to_vec()));
        }

        let dkim_key = {
            let guard = self.dkim_keys.read().await;
            guard.get(&sender_domain.to_ascii_lowercase()).cloned()
        };

        let Some(dkim) = dkim_key else {
            return Ok(Zeroizing::new(unsigned_mime.to_vec()));
        };

        let owned_mime = Zeroizing::new(unsigned_mime.to_vec());
        tokio::task::spawn_blocking(move || {
            let signed_headers = [
                "From",
                "To",
                "Cc",
                "Reply-To",
                "Subject",
                "Date",
                "Message-ID",
                "In-Reply-To",
                "References",
                "MIME-Version",
                "Content-Type",
            ];

            let sig_header = DkimSigner::from_key(RsaSigningKeyRef(&dkim.rsa_key))
                .domain(&dkim.domain)
                .selector(&dkim.selector)
                .headers(signed_headers)
                .sign(&owned_mime)
                .map_err(|e| format!("DKIM signing failed: {e}"))?
                .to_header();

            let mut out = Zeroizing::new(Vec::with_capacity(sig_header.len() + owned_mime.len()));
            out.extend_from_slice(sig_header.as_bytes());
            out.extend_from_slice(&owned_mime);
            let mut drop_mime = owned_mime;
            zeroize_with_fence(&mut *drop_mime);
            Ok(out)
        })
        .await
        .map_err(|e| format!("DKIM sign join error: {e}"))?
    }

    pub(crate) async fn deliver_single_recipient(
        &self,
        mail_from: &str,
        rcpt_to: &str,
        rcpt_domain: &str,
        signed_mime: &[u8],
    ) -> Result<(), DispatcherError> {
        let one = [rcpt_to.to_string()];
        let mut res = self
            .deliver_domain_recipients(mail_from, &one, rcpt_domain, signed_mime)
            .await;
        res.pop().map(|(_, r)| r).unwrap_or_else(|| {
            Err(DispatcherError::RemoteTempDeferral4xx(
                "missing recipient result".into(),
            ))
        })
    }

    pub(crate) async fn deliver_domain_recipients(
        &self,
        mail_from: &str,
        rcpts: &[String],
        rcpt_domain: &str,
        signed_mime: &[u8],
    ) -> Vec<(String, Result<(), DispatcherError>)> {
        let mut outcomes: Vec<Option<Result<(), DispatcherError>>> =
            (0..rcpts.len()).map(|_| None).collect();
        let mut per_idx_err: Vec<Option<DispatcherError>> =
            (0..rcpts.len()).map(|_| None).collect();

        #[cfg(any(test, debug_assertions))]
        if let Some(test_port) = self.smtp_port_override
            && test_port != 25
        {
            let addr = SocketAddr::from(([127, 0, 0, 1], test_port));
            let pending: Vec<usize> = (0..rcpts.len()).collect();
            let err_opt = self
                .deliver_to_mx_host_multi(
                    "localhost",
                    &[addr],
                    Vec::new(),
                    false,
                    mail_from,
                    rcpts,
                    &pending,
                    signed_mime,
                    &mut outcomes,
                    &mut per_idx_err,
                )
                .await
                .err();
            return finalize_domain_rcpt_outcomes(rcpts, outcomes, per_idx_err, err_opt);
        }

        let (mx_resolver, mx_local_dnssec) = match self.dane_resolver.as_ref() {
            Some(dane) => (dane, true),
            None => (&self.resolver, false),
        };
        let (mut mx_hosts, mx_dnssec_ad): (Vec<(u16, String)>, bool) =
            match mx_resolver.mx_lookup(rcpt_domain).await {
                Ok(lookup) => extract_mx_hosts_and_dnssec_auth(
                    lookup.answers(),
                    lookup.message().metadata.authentic_data,
                    mx_local_dnssec,
                    self.trust_dnssec_ad,
                ),
                Err(e) if is_dns_record_absent(&e) => (Vec::new(), false),
                Err(e) => {
                    let err = DispatcherError::RemoteTempDeferral4xx(format!(
                        "MX lookup for {rcpt_domain} failed (fail-closed): {e}"
                    ));
                    return finalize_domain_rcpt_outcomes(rcpts, outcomes, per_idx_err, Some(err));
                }
            };

        if mx_hosts.is_empty() {
            mx_hosts.push((0, rcpt_domain.to_string()));
        } else {
            mx_hosts.sort_by_key(|(pref, _)| *pref);
        }

        let mut resolved_mta_sts: Option<Option<MtaStsPolicy>> = None;
        let mut last_err: Option<DispatcherError> = None;

        for (_, mx_host) in mx_hosts {
            let pending: Vec<usize> = outcomes
                .iter()
                .enumerate()
                .filter_map(|(i, o)| if o.is_none() { Some(i) } else { None })
                .collect();
            if pending.is_empty() {
                break;
            }

            let tlsa_records: Vec<TLSA> = if mx_dnssec_ad {
                let tlsa_name = format!("_25._tcp.{mx_host}.");
                match mx_resolver.lookup(tlsa_name, RecordType::TLSA).await {
                    Ok(lookup) => extract_authenticated_tlsa_records(
                        lookup.answers(),
                        lookup.message().metadata.authentic_data,
                        mx_local_dnssec,
                        self.trust_dnssec_ad,
                    ),
                    Err(e) if is_dns_record_absent(&e) => Vec::new(),
                    Err(e) => {
                        last_err = Some(DispatcherError::RemoteTempDeferral4xx(format!(
                            "TLSA lookup for MX {mx_host} failed (fail-closed): {e}"
                        )));
                        continue;
                    }
                }
            } else {
                Vec::new()
            };

            let enforce_mta_sts = if tlsa_records.is_empty() {
                let sts_opt = match &resolved_mta_sts {
                    Some(cached) => cached.clone(),
                    None => {
                        let fetched = resolve_mta_sts_policy_for_domain(
                            &self.resolver,
                            &self.mta_sts_cache,
                            self.bind_ipv4,
                            self.bind_ipv6,
                            rcpt_domain,
                        )
                        .await
                        .filter(|p| p.mode == MtaStsMode::Enforce);
                        resolved_mta_sts = Some(fetched.clone());
                        fetched
                    }
                };
                if let Some(ref sts_policy) = sts_opt {
                    if !sts_policy.matches_mx(&mx_host) {
                        last_err = Some(DispatcherError::DaneTls(format!(
                            "MX {mx_host} is not permitted by MTA-STS enforce policy for {rcpt_domain}"
                        )));
                        continue;
                    }
                    true
                } else {
                    false
                }
            } else {
                false
            };

            let ips = match self.resolver.lookup_ip(mx_host.as_str()).await {
                Ok(found) => found,
                Err(e) => {
                    last_err = Some(DispatcherError::RemoteTempDeferral4xx(format!(
                        "DNS lookup for MX {mx_host} failed: {e}"
                    )));
                    continue;
                }
            };

            let mut saw_any_ip = false;
            let mut addrs: Vec<SocketAddr> = ips
                .iter()
                .inspect(|_| saw_any_ip = true)
                .filter(|ip| is_public_routable_smtp_ip(*ip))
                .map(|ip| SocketAddr::new(ip, 25))
                .collect();
            addrs.sort_by_key(|addr| addr.is_ipv6());
            if addrs.is_empty() {
                if saw_any_ip {
                    last_err = Some(DispatcherError::RemoteHardBounce5xx(format!(
                        "MX {mx_host} resolved only to non-public IP addresses"
                    )));
                } else {
                    last_err = Some(DispatcherError::RemoteTempDeferral4xx(format!(
                        "MX {mx_host} has no A/AAAA records"
                    )));
                }
                continue;
            }

            match self
                .deliver_to_mx_host_multi(
                    &mx_host,
                    &addrs,
                    tlsa_records,
                    enforce_mta_sts,
                    mail_from,
                    rcpts,
                    &pending,
                    signed_mime,
                    &mut outcomes,
                    &mut per_idx_err,
                )
                .await
            {
                Ok(()) => {}
                Err(e) => {
                    last_err = Some(e);
                }
            }
        }

        finalize_domain_rcpt_outcomes(rcpts, outcomes, per_idx_err, last_err)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn deliver_to_mx_host_multi(
        &self,
        mx_host: &str,
        addrs: &[SocketAddr],
        tlsa_records: Vec<TLSA>,
        enforce_mta_sts: bool,
        mail_from: &str,
        rcpts: &[String],
        pending_indices: &[usize],
        signed_mime: &[u8],
        outcomes: &mut [Option<Result<(), DispatcherError>>],
        per_idx_err: &mut [Option<DispatcherError>],
    ) -> Result<(), DispatcherError> {
        let mut connected_tcp: Option<TcpStream> = None;
        let mut conn_err: Option<String> = None;
        let mut saw_public_candidate = false;

        for &remote_sock in addrs {
            let allow_test_loopback = {
                #[cfg(any(test, debug_assertions))]
                {
                    self.smtp_port_override
                        .is_some_and(|p| p != 25 && remote_sock.port() == p)
                        && remote_sock.ip().is_loopback()
                }
                #[cfg(not(any(test, debug_assertions)))]
                {
                    false
                }
            };

            if !allow_test_loopback && !is_public_routable_smtp_ip(remote_sock.ip()) {
                conn_err = Some(format!(
                    "refusing outbound SMTP connection to non-public IP {}",
                    remote_sock.ip()
                ));
                continue;
            }
            saw_public_candidate = true;

            let sock_res = match remote_sock.ip() {
                IpAddr::V4(_) => TcpSocket::new_v4().and_then(|s| {
                    if let Some(IpAddr::V4(b4)) = self.bind_ipv4 {
                        s.bind(SocketAddr::new(IpAddr::V4(b4), 0))?;
                    }
                    Ok(s)
                }),
                IpAddr::V6(_) => TcpSocket::new_v6().and_then(|s| {
                    if let Some(IpAddr::V6(b6)) = self.bind_ipv6 {
                        s.bind(SocketAddr::new(IpAddr::V6(b6), 0))?;
                    }
                    Ok(s)
                }),
            };

            let Ok(socket) = sock_res else {
                continue;
            };

            match tokio::time::timeout(Duration::from_secs(15), socket.connect(remote_sock)).await {
                Ok(Ok(stream)) => {
                    connected_tcp = Some(stream);
                    break;
                }
                Ok(Err(e)) => conn_err = Some(e.to_string()),
                Err(_) => conn_err = Some("TCP connect timeout".into()),
            }
        }

        let tcp = match connected_tcp {
            Some(stream) => stream,
            None if !saw_public_candidate => {
                return Err(DispatcherError::RemoteHardBounce5xx(
                    conn_err.unwrap_or_else(|| "refusing outbound SMTP to non-public MX".into()),
                ));
            }
            None => {
                return Err(DispatcherError::RemoteTempDeferral4xx(
                    conn_err.unwrap_or_else(|| "unable to connect to MX".into()),
                ));
            }
        };

        let mut tcp_reader = BufReader::new(tcp);
        let (_, _) = read_smtp_reply(&mut tcp_reader, b"220").await?;
        let ehlo_cmd = format!("EHLO {}\r\n", sanitize_crlf(&self.mx_hostname));
        smtp_write_and_flush_with_timeout(
            tcp_reader.get_mut(),
            ehlo_cmd.as_bytes(),
            SMTP_REPLY_TIMEOUT,
        )
        .await?;
        let (_, ehlo_lines) = read_smtp_reply(&mut tcp_reader, b"250").await?;

        let advertises_starttls = ehlo_advertises_starttls(&ehlo_lines);
        let has_dane_tlsa = !tlsa_records.is_empty();

        if has_dane_tlsa && !advertises_starttls {
            return Err(DispatcherError::DaneTls(format!(
                "MX {mx_host} has DANE TLSA records but omitted STARTTLS (downgrade blocked)"
            )));
        }
        if enforce_mta_sts && !advertises_starttls {
            return Err(DispatcherError::DaneTls(format!(
                "MX {mx_host} has active MTA-STS enforce policy but omitted STARTTLS (downgrade blocked)"
            )));
        }
        if enforce_mta_sts && mx_host.parse::<IpAddr>().is_ok() {
            return Err(DispatcherError::DaneTls(
                "MTA-STS enforce forbids IP-literal MX host".into(),
            ));
        }

        if advertises_starttls {
            smtp_write_and_flush_with_timeout(
                tcp_reader.get_mut(),
                b"STARTTLS\r\n",
                SMTP_REPLY_TIMEOUT,
            )
            .await?;
            let (_, _) = read_smtp_reply(&mut tcp_reader, b"220").await?;

            let tls_connector =
                build_outbound_smtp_tls_connector(tlsa_records, has_dane_tlsa, enforce_mta_sts)?;
            let sni_host = if mx_host.parse::<IpAddr>().is_ok() {
                "localhost".to_string()
            } else {
                mx_host.to_string()
            };
            let server_name = ServerName::try_from(sni_host)
                .map_err(|e| DispatcherError::DaneTls(e.to_string()))?;

            let tls = tokio::time::timeout(
                Duration::from_secs(15),
                tls_connector.connect(server_name, tcp_reader.into_inner()),
            )
            .await
            .map_err(|_| {
                DispatcherError::RemoteTempDeferral4xx("STARTTLS handshake timeout".into())
            })?
            .map_err(|e| DispatcherError::DaneTls(e.to_string()))?;

            let mut tls_reader = BufReader::new(tls);
            smtp_write_and_flush_with_timeout(
                tls_reader.get_mut(),
                ehlo_cmd.as_bytes(),
                SMTP_REPLY_TIMEOUT,
            )
            .await?;
            let (_, _) = read_smtp_reply(&mut tls_reader, b"250").await?;
            send_envelope_and_data_multi(
                &mut tls_reader,
                mail_from,
                rcpts,
                pending_indices,
                signed_mime,
                outcomes,
                per_idx_err,
            )
            .await
        } else {
            send_envelope_and_data_multi(
                &mut tcp_reader,
                mail_from,
                rcpts,
                pending_indices,
                signed_mime,
                outcomes,
                per_idx_err,
            )
            .await
        }
    }
}

pub(crate) fn clone_smtp_err(err: &DispatcherError) -> DispatcherError {
    match err {
        DispatcherError::RemoteTempDeferral4xx(s) => {
            DispatcherError::RemoteTempDeferral4xx(s.clone())
        }
        DispatcherError::RemoteHardBounce5xx(s) => DispatcherError::RemoteHardBounce5xx(s.clone()),
        DispatcherError::DaneTls(s) => DispatcherError::DaneTls(s.clone()),
        DispatcherError::Io(e) => DispatcherError::Io(io::Error::new(e.kind(), e.to_string())),
        other => DispatcherError::RemoteTempDeferral4xx(other.to_string()),
    }
}

pub(crate) fn finalize_domain_rcpt_outcomes(
    rcpts: &[String],
    outcomes: Vec<Option<Result<(), DispatcherError>>>,
    mut per_idx_err: Vec<Option<DispatcherError>>,
    last_err: Option<DispatcherError>,
) -> Vec<(String, Result<(), DispatcherError>)> {
    let mut results = Vec::with_capacity(rcpts.len());
    for (i, slot) in outcomes.into_iter().enumerate() {
        let res = match slot {
            Some(r) => r,
            None => Err(per_idx_err[i]
                .take()
                .or_else(|| last_err.as_ref().map(clone_smtp_err))
                .unwrap_or_else(|| {
                    DispatcherError::RemoteTempDeferral4xx("all MX hosts unreachable".into())
                })),
        };
        results.push((rcpts[i].clone(), res));
    }
    results
}

pub(crate) fn ehlo_advertises_starttls(ehlo_lines: &[String]) -> bool {
    ehlo_lines.iter().skip(1).any(|line| {
        let rest = line
            .strip_prefix("250-")
            .or_else(|| line.strip_prefix("250 "))
            .unwrap_or("");
        rest.trim().eq_ignore_ascii_case("STARTTLS")
    })
}

pub(crate) fn format_sanitized_delivery_warning(context: &str, err: &DispatcherError) -> String {
    format!("{context}: {}", err.sanitized_log_code())
}

pub(crate) fn validate_smtp_envelope_addr(
    addr: &str,
    allow_empty: bool,
) -> Result<String, DispatcherError> {
    let clean = sanitize_crlf(addr.trim());
    if clean.is_empty() {
        if allow_empty {
            return Ok(String::new());
        }
        return Err(DispatcherError::RemoteHardBounce5xx(
            "Empty SMTP envelope address".into(),
        ));
    }
    if clean.len() > 320
        || clean
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'<' | b'>' | b'"' | b'\\' | b';'))
    {
        return Err(DispatcherError::RemoteHardBounce5xx(
            "Invalid characters in SMTP envelope address".into(),
        ));
    }
    let mut parts = clean.split('@');
    let local = parts.next().unwrap_or("");
    let domain = parts.next().unwrap_or("");
    if local.is_empty() || domain.is_empty() || parts.next().is_some() {
        return Err(DispatcherError::RemoteHardBounce5xx(
            "Malformed SMTP envelope address".into(),
        ));
    }
    Ok(clean)
}

pub(crate) async fn smtp_write_and_flush_with_timeout<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    bytes: &[u8],
    timeout: Duration,
) -> Result<(), DispatcherError> {
    tokio::time::timeout(timeout, async {
        writer.write_all(bytes).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| DispatcherError::RemoteTempDeferral4xx("SMTP write timeout".into()))?
    .map_err(|e| DispatcherError::RemoteTempDeferral4xx(e.to_string()))
}

pub(crate) async fn send_envelope_and_data_multi<S>(
    reader: &mut BufReader<S>,
    mail_from: &str,
    rcpts: &[String],
    pending_indices: &[usize],
    signed_mime: &[u8],
    outcomes: &mut [Option<Result<(), DispatcherError>>],
    per_idx_err: &mut [Option<DispatcherError>],
) -> Result<(), DispatcherError>
where
    S: AsyncRead + AsyncWriteExt + Unpin,
{
    let mf = validate_smtp_envelope_addr(mail_from, true)?;
    smtp_write_and_flush_with_timeout(
        reader.get_mut(),
        format!("MAIL FROM:<{mf}>\r\n").as_bytes(),
        SMTP_REPLY_TIMEOUT,
    )
    .await?;
    let (_, _) = read_smtp_reply(reader, b"250").await?;

    let mut accepted_indices: Vec<usize> = Vec::with_capacity(pending_indices.len());
    for &idx in pending_indices {
        let rt = match validate_smtp_envelope_addr(&rcpts[idx], false) {
            Ok(v) => v,
            Err(err) => {
                outcomes[idx] = Some(Err(err));
                continue;
            }
        };
        smtp_write_and_flush_with_timeout(
            reader.get_mut(),
            format!("RCPT TO:<{rt}>\r\n").as_bytes(),
            SMTP_REPLY_TIMEOUT,
        )
        .await?;
        match read_smtp_reply(reader, b"250").await {
            Ok(_) => accepted_indices.push(idx),
            Err(err @ DispatcherError::RemoteHardBounce5xx(_)) => {
                outcomes[idx] = Some(Err(err));
            }
            Err(err) => {
                per_idx_err[idx] = Some(err);
            }
        }
    }

    if accepted_indices.is_empty() {
        let _ = smtp_write_and_flush_with_timeout(
            reader.get_mut(),
            b"QUIT\r\n",
            Duration::from_secs(5),
        )
        .await;
        return Ok(());
    }

    smtp_write_and_flush_with_timeout(reader.get_mut(), b"DATA\r\n", SMTP_REPLY_TIMEOUT).await?;
    if let Err(err) = read_smtp_reply(reader, b"354").await {
        for &idx in &accepted_indices {
            if matches!(err, DispatcherError::RemoteHardBounce5xx(_)) {
                outcomes[idx] = Some(Err(clone_smtp_err(&err)));
            } else {
                per_idx_err[idx] = Some(clone_smtp_err(&err));
            }
        }
        return Err(err);
    }

    let mut data_wire = build_dot_stuffed_smtp_data(signed_mime);
    let write_res =
        smtp_write_and_flush_with_timeout(reader.get_mut(), &data_wire, SMTP_REPLY_TIMEOUT).await;
    zeroize_with_fence(&mut *data_wire);
    if let Err(err) = write_res {
        for &idx in &accepted_indices {
            per_idx_err[idx] = Some(clone_smtp_err(&err));
        }
        return Err(err);
    }
    if let Err(err) = read_smtp_reply(reader, b"250").await {
        for &idx in &accepted_indices {
            if matches!(err, DispatcherError::RemoteHardBounce5xx(_)) {
                outcomes[idx] = Some(Err(clone_smtp_err(&err)));
            } else {
                per_idx_err[idx] = Some(clone_smtp_err(&err));
            }
        }
        return Err(err);
    }

    for idx in accepted_indices {
        outcomes[idx] = Some(Ok(()));
    }

    let _ =
        smtp_write_and_flush_with_timeout(reader.get_mut(), b"QUIT\r\n", Duration::from_secs(5))
            .await;
    Ok(())
}

pub(crate) const MAX_SMTP_REPLY_LINE_BYTES: usize = 4096;
pub(crate) const MAX_SMTP_REPLY_LINES: usize = 64;
pub(crate) const SMTP_REPLY_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) async fn read_smtp_reply<R>(
    reader: &mut R,
    expected_prefix: &[u8; 3],
) -> Result<(u16, Vec<String>), DispatcherError>
where
    R: AsyncBufRead + Unpin,
{
    read_smtp_reply_with_timeout(reader, expected_prefix, SMTP_REPLY_TIMEOUT).await
}

pub(crate) async fn read_smtp_reply_with_timeout<R>(
    reader: &mut R,
    expected_prefix: &[u8; 3],
    timeout: Duration,
) -> Result<(u16, Vec<String>), DispatcherError>
where
    R: AsyncBufRead + Unpin,
{
    let deadline = tokio::time::Instant::now() + timeout;
    let mut lines = Vec::new();
    let mut line_buf = Vec::with_capacity(256);

    loop {
        line_buf.clear();
        let n = tokio::time::timeout_at(
            deadline,
            reader
                .take((MAX_SMTP_REPLY_LINE_BYTES + 1) as u64)
                .read_until(b'\n', &mut line_buf),
        )
        .await
        .map_err(|_| DispatcherError::RemoteTempDeferral4xx("SMTP read timeout".into()))??;
        if n == 0 {
            return Err(DispatcherError::RemoteTempDeferral4xx(
                "remote MX closed connection unexpectedly".into(),
            ));
        }
        if line_buf.len() > MAX_SMTP_REPLY_LINE_BYTES {
            return Err(DispatcherError::RemoteTempDeferral4xx(
                "SMTP reply line exceeds maximum length".into(),
            ));
        }
        let line = String::from_utf8_lossy(&line_buf);
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]).to_string();
        let cont = trimmed.len() >= 4 && trimmed.as_bytes()[3] == b'-';
        lines.push(trimmed);
        if !cont {
            break;
        }
        if lines.len() >= MAX_SMTP_REPLY_LINES {
            return Err(DispatcherError::RemoteTempDeferral4xx(
                "SMTP reply exceeded maximum continuation lines".into(),
            ));
        }
    }

    let last = lines.last().cloned().unwrap_or_default();
    let code = last
        .get(0..3)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(500);

    if last.as_bytes().starts_with(expected_prefix) {
        Ok((code, lines))
    } else if (400..500).contains(&code) {
        Err(DispatcherError::RemoteTempDeferral4xx(last))
    } else {
        Err(DispatcherError::RemoteHardBounce5xx(last))
    }
}

#[cfg(test)]
mod tests;
