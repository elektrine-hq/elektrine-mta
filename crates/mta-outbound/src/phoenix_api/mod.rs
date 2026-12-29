use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chacha20poly1305::{KeyInit, aead::Aead};
#[cfg(test)]
use data_encoding::HEXLOWER;
use data_encoding::{BASE64, BASE64_MIME, HEXUPPER};
use elektrine_core::{OUTBOUND_XWING_SEAL_KEY_ALG, OutboundEphemeralSealKey, zeroize_with_fence};
use hickory_resolver::TokioResolver;
use hickory_resolver::config::{NameServerConfig, ResolverConfig, ResolverOpts};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
#[cfg(test)]
use hickory_resolver::proto::dnssec::Proof;
#[cfg(test)]
use hickory_resolver::proto::rr::Record;
use hickory_resolver::proto::rr::rdata::TLSA;
use hickory_resolver::proto::rr::{RData, RecordType};
use mail_auth::crypto::{RsaKey, Sha256 as MailSha256};
#[cfg(test)]
use monarch::http::hmac_sha256_bytes;
use monarch::http::{
    ControlPeerKind, HmacReplayVerifier, is_monarch_control_path,
    load_monarch_admin_allow_mesh_from_env, load_monarch_admin_api_key_from_env,
    peer_is_netbird_cgnat,
};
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
#[cfg(test)]
use tokio::io::AsyncBufReadExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{Mutex, RwLock, Semaphore};
use tokio_rustls::TlsConnector;
use zeroize::{Zeroize, Zeroizing};

#[cfg(test)]
use crate::tls_dane::build_dot_stuffed_smtp_data;
pub use crate::tls_dane::is_public_routable_smtp_ip;
use crate::tls_dane::{
    DispatcherError, format_rfc5322_utc_at_secs, format_rfc5322_utc_now, strip_jpeg_exif_in_ram,
    verify_dane_tlsa_server_cert,
};

pub const MAX_HTTP_API_BODY_BYTES: usize = 35 * 1_048_576;
pub const MAX_INFLIGHT_HTTP_BODY_BYTES: usize = 128 * 1_048_576;
pub const MAX_RECIPIENTS_PER_REQUEST: usize = 100;
pub(crate) const MAX_MX_HOSTS: usize = 5;
pub(crate) const MAX_IPS_PER_MX: usize = 4;
pub(crate) const DOMAIN_DELIVERY_DEADLINE: Duration = Duration::from_secs(60);
pub const DEFAULT_HTTP_SEND_DELIVERY_DEADLINE_SECS: u64 = 25;
pub(crate) const MAX_DEFERRAL_CONCURRENCY: usize = 16;
pub(crate) const MAX_DEFERRAL_PER_DOMAIN_CONCURRENCY: usize = 2;
pub const MAX_HTTP_API_CONCURRENT_CONNECTIONS: usize = 128;
pub const MAX_HTTP_REJECT_WRITERS: usize = 32;

mod dkim;
mod http_server;
mod mime_builder;
mod mta_sts;
mod ram_ring;
mod send;
mod smtp_delivery;
mod webhook;

pub use dkim::{DkimDomainError, LoadedDomainDkim, ThresholdRsaDkimConfig, ThresholdRsaSigningKey};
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
pub(crate) use ram_ring::*;
pub use send::{MAX_OUTBOUND_MIN_DELAY_MS, SendDispatchOutcome, SendHttpError};
pub use smtp_delivery::parse_dnssec_validate_env;
pub(crate) use smtp_delivery::*;
pub(crate) use webhook::*;

#[derive(Default)]
pub struct HttpApiMetrics {
    pub requests_total: AtomicU64,
    pub auth_failures_total: AtomicU64,
    pub rate_limited_total: AtomicU64,
    pub sent_ok_total: AtomicU64,
    pub sent_error_total: AtomicU64,
    pub deferred_in_ram_total: AtomicU64,
    pub stealth_deferred_total: AtomicU64,
    pub stealth_cover_sent_total: AtomicU64,
    pub deferral_dropped_total: AtomicU64,
    pub dkim_sync_ok_total: AtomicU64,
    pub dkim_sync_error_total: AtomicU64,
    pub dkim_delete_ok_total: AtomicU64,
    pub dkim_delete_error_total: AtomicU64,
    pub dns_errors_total: AtomicU64,
    pub consecutive_dns_errors: AtomicU64,
}

#[derive(Clone)]
pub struct PhoenixOutboundConfig {
    pub mx_hostname: String,
    pub primary_domain: String,
    pub api_key: Zeroizing<String>,
    pub dkim_dir: Option<PathBuf>,
    pub legacy_dkim_dirs: Vec<PathBuf>,
    pub default_dkim_selector: String,
    pub dns_servers: Vec<SocketAddr>,
    pub dnssec_validate: bool,
    pub bind_ipv4: Option<IpAddr>,
    pub bind_ipv6: Option<IpAddr>,
    pub smtp_port_override: Option<u16>,
}

pub const DEFAULT_OUTBOUND_SEAL_KEY_ROTATE_SECS: u64 = 3600;

struct OutboundSealKeyRing {
    current: Arc<OutboundEphemeralSealKey>,
    previous: Option<Arc<OutboundEphemeralSealKey>>,
    identity_seed: Option<Zeroizing<[u8; 32]>>,
    rotated_at: Instant,
}

pub struct PhoenixOutboundServer {
    pub mx_hostname: String,
    pub primary_domain: String,
    dedicated_mode: bool,
    api_key_sha256: [u8; 32],
    hmac_verifier: HmacReplayVerifier,
    admin_api_key_sha256: Option<[u8; 32]>,
    admin_hmac_verifier: Option<HmacReplayVerifier>,
    admin_mesh_hmac_verifier: Option<HmacReplayVerifier>,
    admin_key_distinct_from_oracle: bool,
    allow_wg_mesh_admin: bool,
    started_at_iso: String,
    started_instant: Instant,
    pub metrics: HttpApiMetrics,
    dkim_dir: Option<PathBuf>,
    dkim_seal_key: Option<Zeroizing<[u8; 32]>>,
    allow_plaintext_dkim_dev: bool,
    default_dkim_selector: String,
    dkim_keys: RwLock<HashMap<String, Arc<LoadedDomainDkim>>>,
    frost_dkim: RwLock<Option<Arc<dkim::FrostEd25519DkimConfig>>>,
    threshold_rsa_dkim: RwLock<Option<Arc<dkim::ThresholdRsaDkimConfig>>>,
    dkim_write_mutex: Mutex<()>,
    builtin_filter_enabled: bool,
    builtin_filter_reject_score: f64,
    resolver: TokioResolver,
    dane_resolver: Option<TokioResolver>,
    dns_servers: Vec<SocketAddr>,
    trust_dnssec_ad: bool,
    bind_ipv4: Option<IpAddr>,
    bind_ipv6: Option<IpAddr>,
    #[cfg_attr(not(any(test, debug_assertions)), allow(dead_code))]
    smtp_port_override: Option<u16>,
    http_send_delivery_deadline: Duration,
    deferral_ring: Mutex<HttpRamDeferralRing>,
    drainer_started: AtomicBool,
    deferral_semaphore: Arc<Semaphore>,
    deferral_domain_inflight: Arc<std::sync::Mutex<HashMap<[u8; 16], usize>>>,
    mta_sts_cache: Mutex<MtaStsPolicyCache>,
    http_semaphore: Arc<Semaphore>,
    http_body_budget_semaphore: Arc<Semaphore>,
    seal_key_ring: std::sync::RwLock<OutboundSealKeyRing>,
    pub attestation_identity: Arc<crate::attestation::OutboundAttestationIdentity>,
    pub monarch: MonarchOracleState,
    pub oracle_only: bool,
    stealth_cover: StealthCoverConfig,
    stealth_cover_last_enqueued: Mutex<Option<Instant>>,
    sealed_envelope_replay_cache: std::sync::Mutex<(
        std::collections::HashSet<String>,
        std::collections::VecDeque<String>,
    )>,
    phoenix_webhook: std::sync::RwLock<Option<PhoenixWebhookConfig>>,
}

pub(crate) fn parse_identity_seed_env(
    raw_seed_hex: Option<&str>,
) -> Result<Option<Zeroizing<[u8; 32]>>, DispatcherError> {
    let Some(raw) = raw_seed_hex else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let mut seed_vec = Zeroizing::new(
        data_encoding::HEXLOWER_PERMISSIVE
            .decode(trimmed.as_bytes())
            .map_err(|_| {
                DispatcherError::Io(io::Error::other(
                    "MTA_IDENTITY_ED25519_SEED_HEX is not valid hex",
                ))
            })?,
    );
    let seed_arr: [u8; 32] = seed_vec.as_slice().try_into().map_err(|_| {
        zeroize_with_fence(&mut *seed_vec);
        DispatcherError::Io(io::Error::other(
            "MTA_IDENTITY_ED25519_SEED_HEX must decode to exactly 32 bytes (64 hex chars)",
        ))
    })?;
    zeroize_with_fence(&mut *seed_vec);
    Ok(Some(Zeroizing::new(seed_arr)))
}

#[cfg(test)]
pub(crate) fn resolve_seal_key_from_seed_env(
    raw_seed_hex: Option<&str>,
) -> Result<OutboundEphemeralSealKey, DispatcherError> {
    match parse_identity_seed_env(raw_seed_hex)? {
        Some(seed) => OutboundEphemeralSealKey::generate_with_identity_seed(seed)
            .map_err(DispatcherError::Crypto),
        None => OutboundEphemeralSealKey::generate().map_err(DispatcherError::Crypto),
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
        let hmac_verifier = HmacReplayVerifier::from_api_key_and_env(&cfg.api_key);
        Self::new_with_monarch_and_hmac(cfg, monarch, hmac_verifier)
    }

    pub fn new_with_monarch_and_hmac(
        cfg: PhoenixOutboundConfig,
        monarch: MonarchBlindOracleConfig,
        hmac_verifier: HmacReplayVerifier,
    ) -> Result<Arc<Self>, DispatcherError> {
        let api_key_sha256: [u8; 32] = Sha256::digest(cfg.api_key.trim().as_bytes()).into();

        let server_addrs: Vec<SocketAddr> = if cfg.dns_servers.is_empty() {
            vec![SocketAddr::from(([127, 0, 0, 1], 53))]
        } else {
            cfg.dns_servers.clone()
        };
        let trust_dnssec_ad =
            cfg.dnssec_validate || server_addrs.iter().all(|addr| addr.ip().is_loopback());
        let mut name_servers = Vec::with_capacity(server_addrs.len());
        for &addr in &server_addrs {
            name_servers.push(build_name_server_config(addr));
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

        let dkim_seal_key = resolve_dkim_seal_key_from_env();
        let allow_plaintext_dkim_dev = dkim::allow_plaintext_dkim_disk_for_dev();
        let mut initial_keys = HashMap::new();
        if !monarch.oracle_only {
            for legacy_dir in &cfg.legacy_dkim_dirs {
                load_dkim_directory_with_policy(
                    legacy_dir,
                    &cfg.primary_domain,
                    &cfg.default_dkim_selector,
                    dkim_seal_key.as_deref(),
                    allow_plaintext_dkim_dev,
                    &mut initial_keys,
                );
            }
            if let Some(ref writable_dir) = cfg.dkim_dir {
                load_dkim_directory_with_policy(
                    writable_dir,
                    &cfg.primary_domain,
                    &cfg.default_dkim_selector,
                    dkim_seal_key.as_deref(),
                    allow_plaintext_dkim_dev,
                    &mut initial_keys,
                );
            }
        }

        let seed_env = std::env::var("MTA_IDENTITY_ED25519_SEED_HEX").ok();
        let identity_seed = parse_identity_seed_env(seed_env.as_deref())?;
        let seal_key = match identity_seed.as_ref() {
            Some(seed) => OutboundEphemeralSealKey::generate_with_identity_seed(seed.clone())
                .map_err(DispatcherError::Crypto)?,
            None => OutboundEphemeralSealKey::generate().map_err(DispatcherError::Crypto)?,
        };
        let seal_key_sha256 = crate::attestation::seal_key_bundle_sha256_hex(
            seal_key.key_id(),
            &BASE64.encode(seal_key.public_key_bytes()),
            &BASE64.encode(seal_key.xwing_public_key_bytes()),
            &BASE64.encode(seal_key.ed25519_public_key_bytes()),
        );
        let mx_role = std::env::var("ELEKTRINE_MX_ROLE").ok();
        let dedicated_mode = mx_role
            .as_deref()
            .is_some_and(|role| role.trim().eq_ignore_ascii_case("dedicated"));
        let attestation_identity =
            crate::attestation::OutboundAttestationIdentity::capture_with_seal_key(
                cfg.mx_hostname.clone(),
                mx_role,
                Some(seal_key_sha256),
            )?;

        let effective_dkim_dir = if monarch.oracle_only {
            None
        } else {
            cfg.dkim_dir
        };
        let filter_mode = std::env::var("ELEKTRINE_FILTER_MODE")
            .map(|v| mta_filter::FilterMode::parse(&v))
            .unwrap_or(mta_filter::FilterMode::Builtin);
        let builtin_filter_enabled =
            !monarch.oracle_only && filter_mode != mta_filter::FilterMode::Off;
        let builtin_filter_reject_score = std::env::var("ELEKTRINE_FILTER_REJECT_SCORE")
            .ok()
            .and_then(|v| v.trim().parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v > 0.0)
            .unwrap_or(mta_filter::DEFAULT_REJECT_SCORE);
        let http_send_delivery_deadline = Duration::from_secs(
            std::env::var("ELEKTRINE_HTTP_SEND_DEADLINE_SECS")
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
                .filter(|&s| s > 0)
                .unwrap_or(DEFAULT_HTTP_SEND_DELIVERY_DEADLINE_SECS),
        );
        let require_hmac = hmac_verifier.is_hmac_required();
        let allow_wg_mesh_admin = load_monarch_admin_allow_mesh_from_env();
        let (
            admin_api_key_sha256,
            admin_hmac_verifier,
            admin_mesh_hmac_verifier,
            admin_key_distinct_from_oracle,
        ) = match load_monarch_admin_api_key_from_env() {
            Some(ak) if !ak.trim().is_empty() => {
                let hash: [u8; 32] = Sha256::digest(ak.trim().as_bytes()).into();
                let distinct = !bool::from(hash.ct_eq(&api_key_sha256));
                let verifier = HmacReplayVerifier::new(
                    Zeroizing::new(ak.trim().as_bytes().to_vec()),
                    require_hmac,
                );
                let mesh_verifier =
                    HmacReplayVerifier::new(Zeroizing::new(ak.trim().as_bytes().to_vec()), true);
                (Some(hash), Some(verifier), Some(mesh_verifier), distinct)
            }
            _ => (None, None, None, false),
        };

        let primary_domain = cfg.primary_domain.to_ascii_lowercase();
        let frost_dkim_cfg = dkim::FrostEd25519DkimConfig::from_env(&primary_domain).map(Arc::new);
        let threshold_rsa_dkim_cfg =
            dkim::ThresholdRsaDkimConfig::from_env(&primary_domain).map(Arc::new);

        let srv = Arc::new(Self {
            mx_hostname: cfg.mx_hostname,
            primary_domain,
            dedicated_mode,
            api_key_sha256,
            hmac_verifier,
            admin_api_key_sha256,
            admin_hmac_verifier,
            admin_mesh_hmac_verifier,
            admin_key_distinct_from_oracle,
            allow_wg_mesh_admin,
            started_at_iso: format_iso8601_utc_now(),
            started_instant: Instant::now(),
            metrics: HttpApiMetrics::default(),
            dkim_dir: effective_dkim_dir,
            dkim_seal_key,
            allow_plaintext_dkim_dev,
            default_dkim_selector: cfg.default_dkim_selector,
            dkim_keys: RwLock::new(initial_keys),
            frost_dkim: RwLock::new(frost_dkim_cfg),
            threshold_rsa_dkim: RwLock::new(threshold_rsa_dkim_cfg),
            dkim_write_mutex: Mutex::new(()),
            builtin_filter_enabled,
            builtin_filter_reject_score,
            resolver,
            dane_resolver,
            dns_servers: server_addrs,
            trust_dnssec_ad,
            bind_ipv4: cfg.bind_ipv4,
            bind_ipv6: cfg.bind_ipv6,
            smtp_port_override: cfg.smtp_port_override,
            http_send_delivery_deadline,
            deferral_ring: Mutex::new(HttpRamDeferralRing::new()?),
            drainer_started: AtomicBool::new(false),
            deferral_semaphore: Arc::new(Semaphore::new(MAX_DEFERRAL_CONCURRENCY)),
            deferral_domain_inflight: Arc::new(std::sync::Mutex::new(HashMap::new())),
            mta_sts_cache: Mutex::new(MtaStsPolicyCache::new()),
            http_semaphore: Arc::new(Semaphore::new(MAX_HTTP_API_CONCURRENT_CONNECTIONS)),
            http_body_budget_semaphore: Arc::new(Semaphore::new(MAX_INFLIGHT_HTTP_BODY_BYTES)),
            seal_key_ring: std::sync::RwLock::new(OutboundSealKeyRing {
                current: Arc::new(seal_key),
                previous: None,
                identity_seed,
                rotated_at: Instant::now(),
            }),
            attestation_identity: Arc::new(attestation_identity),
            monarch: MonarchOracleState::new(&monarch),
            oracle_only: monarch.oracle_only,
            stealth_cover: StealthCoverConfig::from_env(&cfg.primary_domain.to_ascii_lowercase()),
            stealth_cover_last_enqueued: Mutex::new(None),
            sealed_envelope_replay_cache: std::sync::Mutex::new((
                std::collections::HashSet::new(),
                std::collections::VecDeque::new(),
            )),
            phoenix_webhook: std::sync::RwLock::new(resolve_phoenix_webhook_from_env()),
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

    pub fn current_seal_key(&self) -> Arc<OutboundEphemeralSealKey> {
        let guard = self.seal_key_ring.read().unwrap_or_else(|e| e.into_inner());
        Arc::clone(&guard.current)
    }

    pub fn seal_key_candidates(&self) -> Vec<Arc<OutboundEphemeralSealKey>> {
        let guard = self.seal_key_ring.read().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::with_capacity(2);
        out.push(Arc::clone(&guard.current));
        if let Some(ref prev) = guard.previous {
            out.push(Arc::clone(prev));
        }
        out
    }

    /// Rotates the outbound X25519 + X-Wing ephemeral seal key in locked RAM,
    /// demoting the active key to `previous` for one grace window and dropping
    /// (zeroizing) any older key to bound RAM exposure on `tee.fail`.
    pub fn rotate_seal_key_now(&self) -> Result<String, DispatcherError> {
        let seed_opt = {
            let guard = self.seal_key_ring.read().unwrap_or_else(|e| e.into_inner());
            guard.identity_seed.clone()
        };
        let fresh = match seed_opt {
            Some(seed) => OutboundEphemeralSealKey::generate_with_identity_seed(seed)
                .map_err(DispatcherError::Crypto)?,
            None => OutboundEphemeralSealKey::generate().map_err(DispatcherError::Crypto)?,
        };
        let new_key_id = fresh.key_id().to_string();
        let new_digest = crate::attestation::seal_key_bundle_sha256_hex(
            fresh.key_id(),
            &BASE64.encode(fresh.public_key_bytes()),
            &BASE64.encode(fresh.xwing_public_key_bytes()),
            &BASE64.encode(fresh.ed25519_public_key_bytes()),
        );
        let new_arc = Arc::new(fresh);
        let retired = {
            let mut guard = self
                .seal_key_ring
                .write()
                .unwrap_or_else(|e| e.into_inner());
            let prev_cur = Arc::clone(&guard.current);
            let old_prev = guard.previous.replace(prev_cur);
            guard.current = new_arc;
            guard.rotated_at = Instant::now();
            old_prev
        };
        drop(retired);
        self.attestation_identity.update_seal_key_sha256(new_digest);
        Ok(new_key_id)
    }

    pub fn spawn_seal_key_rotator(self: &Arc<Self>) {
        let interval_secs = std::env::var("OUTBOUND_SEAL_KEY_ROTATE_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_OUTBOUND_SEAL_KEY_ROTATE_SECS);
        if interval_secs == 0 {
            return;
        }
        let srv = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs.max(60)));
            ticker.tick().await;
            loop {
                ticker.tick().await;
                if let Err(err) = srv.rotate_seal_key_now() {
                    eprintln!("WARN: mta-outbound hourly seal key rotation failed: {err}");
                }
            }
        });
    }

    pub fn seal_key_id(&self) -> String {
        self.current_seal_key().key_id().to_string()
    }

    pub fn seal_public_key_bytes(&self) -> [u8; 32] {
        *self.current_seal_key().public_key_bytes()
    }

    pub fn seal_key_descriptor_json(&self) -> JsonValue {
        let key = self.current_seal_key();
        json!({
            "key_id": key.key_id(),
            "algorithm": "X25519-XChaCha20-Poly1305",
            "public_key": BASE64.encode(key.public_key_bytes()),
            "ed25519_pub": BASE64.encode(key.ed25519_public_key_bytes()),
            "signature": BASE64.encode(key.signature_bytes()),
            "xwing_algorithm": OUTBOUND_XWING_SEAL_KEY_ALG,
            "xwing_public_key": BASE64.encode(key.xwing_public_key_bytes()),
            "xwing_signature": BASE64.encode(key.xwing_signature_bytes()),
            "bundle_signature": BASE64.encode(key.bundle_signature_bytes()),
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

    pub(crate) fn resolve_hmac_verifier_for_request<'a>(
        &'a self,
        path: &str,
        peer_kind: ControlPeerKind,
        candidate_api_key: Option<&str>,
    ) -> Option<(&'a HmacReplayVerifier, bool)> {
        if is_monarch_control_path(path) {
            if peer_kind == ControlPeerKind::NetbirdMesh {
                if self.allow_wg_mesh_admin
                    && self.admin_key_distinct_from_oracle
                    && let Some(ref mesh_verifier) = self.admin_mesh_hmac_verifier
                    && self.verify_admin_api_key(candidate_api_key)
                {
                    return Some((mesh_verifier, true));
                }
                return None;
            }
            let allow_control = peer_kind == ControlPeerKind::LoopbackOrUnix;
            if let Some(ref admin_verifier) = self.admin_hmac_verifier {
                if self.verify_admin_api_key(candidate_api_key) {
                    return Some((admin_verifier, allow_control));
                }
                return None;
            }
            if self.verify_api_key(candidate_api_key) {
                return Some((&self.hmac_verifier, allow_control));
            }
            return None;
        }
        if self.verify_api_key(candidate_api_key) {
            return Some((&self.hmac_verifier, false));
        }
        if path == "/status"
            && let Some(ref admin_verifier) = self.admin_hmac_verifier
            && self.verify_admin_api_key(candidate_api_key)
        {
            return Some((admin_verifier, false));
        }
        None
    }

    #[cfg(test)]
    pub(crate) fn with_monarch_admin_options_for_test(
        self: Arc<Self>,
        admin_key: Option<&str>,
        allow_wg_mesh_admin: bool,
    ) -> Arc<Self> {
        let mut inner = Arc::try_unwrap(self)
            .unwrap_or_else(|_| panic!("with_monarch_admin_options_for_test requires unique Arc"));
        let require_hmac = inner.hmac_verifier.is_hmac_required();
        let (hash, verifier, mesh_verifier, distinct) = match admin_key.map(str::trim) {
            Some(ak) if !ak.is_empty() => {
                let h: [u8; 32] = Sha256::digest(ak.as_bytes()).into();
                let d = !bool::from(h.ct_eq(&inner.api_key_sha256));
                let v =
                    HmacReplayVerifier::new(Zeroizing::new(ak.as_bytes().to_vec()), require_hmac);
                let mv = HmacReplayVerifier::new(Zeroizing::new(ak.as_bytes().to_vec()), true);
                (Some(h), Some(v), Some(mv), d)
            }
            _ => (None, None, None, false),
        };
        inner.admin_api_key_sha256 = hash;
        inner.admin_hmac_verifier = verifier;
        inner.admin_mesh_hmac_verifier = mesh_verifier;
        inner.admin_key_distinct_from_oracle = distinct;
        inner.allow_wg_mesh_admin = allow_wg_mesh_admin;
        Arc::new(inner)
    }

    pub fn with_dedicated_mode(self: Arc<Self>, dedicated: bool) -> Arc<Self> {
        let mut inner = Arc::try_unwrap(self)
            .unwrap_or_else(|_| panic!("with_dedicated_mode requires unique Arc"));
        inner.dedicated_mode = dedicated;
        Arc::new(inner)
    }

    pub async fn serve_http(self: Arc<Self>, listener: TcpListener) -> io::Result<()> {
        // HIGH-4: Start the background deferral drainer ONCE per PhoenixOutboundServer
        // even when serving multiple listener addresses.
        if !self.oracle_only && !self.drainer_started.swap(true, Ordering::AcqRel) {
            let bg_self = Arc::clone(&self);
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_millis(250));
                loop {
                    ticker.tick().await;
                    bg_self.maybe_enqueue_stealth_cover().await;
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
}

/// Builds a `NameServerConfig` for `addr`.
///
/// Loopback resolvers on standard port 53 (in particular `systemd-resolved`'s
/// `127.0.0.53:53` / `127.0.0.54:53` stub listeners) use TCP-only so large
/// DNSSEC responses (e.g. >1232-byte multi-key root `DNSKEY` RRsets) cannot
/// trigger `systemd-resolved`'s malformed UDP truncation bug (`TC=1` with
/// unadjusted `ANCOUNT`), which causes `hickory-proto` to abort with
/// `IncorrectRDataLengthRead` before TCP fallback. Ephemeral loopback ports
/// (e.g. test UDP mocks) and remote resolvers keep UDP+TCP.
pub(crate) fn build_name_server_config(addr: SocketAddr) -> NameServerConfig {
    let mut ns = if addr.ip().is_loopback() && addr.port() == 53 {
        NameServerConfig::tcp(addr.ip())
    } else {
        NameServerConfig::udp_and_tcp(addr.ip())
    };
    for conn in &mut ns.connections {
        conn.port = addr.port();
    }
    ns
}

/// Returns true when the Linux kernel clock is synchronized (`STA_UNSYNC` clear).
#[cfg(target_os = "linux")]
pub(crate) fn is_kernel_clock_synced() -> bool {
    // SAFETY: `timex` is a POD C struct and `adjtimex` with `modes = 0` is a
    // read-only query of kernel clock state.
    let mut tx: libc::timex = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::adjtimex(&mut tx) };
    rc >= 0 && (tx.status & libc::STA_UNSYNC) == 0
}

/// Non-Linux fallback for local development and tests.
#[cfg(not(target_os = "linux"))]
pub(crate) fn is_kernel_clock_synced() -> bool {
    true
}

#[cfg(test)]
mod tests;
