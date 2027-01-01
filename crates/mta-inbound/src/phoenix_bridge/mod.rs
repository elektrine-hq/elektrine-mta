use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::IpAddr;
use std::sync::atomic::{Ordering, compiler_fence};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use data_encoding::{BASE64, HEXLOWER};
use elektrine_core::{
    BODY_BLOB_LEN, HEADER_BLOB_LEN, KT_VRF_PROOF_LEN, KeyEpoch, KtFreshnessWindow, KtVerifyingKey,
    MLKEM768_EK_LEN, X25519_KEY_LEN, compute_franking_stamp, compute_sender_origin_hash,
    hmac_sha256_slices, normalize_canonical_email, padme_length, parse_kt_verifying_key_hex,
    parse_rsa_public_key_pem, seal_mailbox_hybrid_v4_blob, seal_mailbox_rsa_v2, sha256_bytes,
    verify_kt_inclusion_proof_checked, verify_kt_vrf_inclusion_proof, zeroize_with_fence,
};
use rustls::{ClientConfig as RustlsClientConfig, ServerConfig as RustlsServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde::{Deserialize, Serialize};
use serde_json::{Map as JsonMap, Value as JsonValue, json};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex as AsyncMutex, RwLock};
use tokio_rustls::client::TlsStream as ClientTlsStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use zeroize::{Zeroize, Zeroizing};

use crate::auth_headers::{
    is_forged_inbound_auth_results, strip_forged_auth_results_from_raw_mime,
};
use crate::error::{AirlockError, ZeroizingKey32, parse_or_generate_franking_key_32};
use crate::secret_ram::SecretRamBuffer;
use crate::smtp_guard::{
    MAX_FLOOD_REJECT_WRITERS, MAX_SMTP_CMD_LINE_BYTES, MAX_SMTP_DATA_LINE_BYTES,
    SMTP_CMD_IDLE_TIMEOUT, SMTP_DATA_LINE_TIMEOUT, SMTP_TLS_HANDSHAKE_TIMEOUT, SmtpFloodGuard,
    SmtpLineOutcome, accept_resilient, has_bare_cr_in_cmd_line, read_bounded_smtp_line,
};

pub const MAX_PHOENIX_DATA_BYTES: usize = 25 * 1_048_576;

pub const MAX_SMTP_HEADER_BLOCK_BYTES: usize = 256 * 1024;

pub const MAX_SMTP_RECIPIENTS: usize = 100;

pub const MAX_SMTP_FAILED_RCPTS: u32 = 20;

pub const MAX_SMTP_COMMANDS_PER_SESSION: u32 = 500;

pub const MAX_SMTP_AUTH_FAILURES: u32 = 5;

#[derive(Debug, Clone)]
pub struct SmtpAuthResult {
    pub authenticated: bool,
    pub allowed_senders: Option<HashSet<String>>,
}

pub type CachedDomains = Arc<RwLock<Option<(Instant, HashSet<String>)>>>;

pub const DEFAULT_KT_MAX_STH_AGE_MS: u64 = 24 * 60 * 60 * 1_000;
pub const DEFAULT_KT_MAX_FUTURE_SKEW_MS: u64 = 5 * 60 * 1_000;
const MAX_KT_RECIPIENT_PINS: usize = 16_384;

/// Hardcoded Monarch email domains that MUST NEVER fall back to plaintext webhook
/// delivery under any circumstance, even if `core-us-01` is compromised and omits
/// `edge_seal` from `/api/mta/verify-recipient`.
pub const DEFAULT_MONARCH_EMAIL_DOMAINS: &[&str] = &["monarch.elektrine.com", "murderkube.com"];

pub fn parse_monarch_email_domains_env(raw: Option<&str>) -> HashSet<String> {
    let mut domains: HashSet<String> = DEFAULT_MONARCH_EMAIL_DOMAINS
        .iter()
        .map(|d| d.to_string())
        .collect();
    if let Some(val) = raw {
        for entry in val.split(',') {
            let clean = entry.trim().trim_end_matches('.').to_ascii_lowercase();
            if !clean.is_empty() {
                domains.insert(clean);
            }
        }
    }
    domains
}

#[derive(Debug, Default)]
pub struct KtMonotonicState {
    pub max_tree_size: u64,
    pub max_head_timestamp_ms: u64,
    pub last_head_root: Option<[u8; 32]>,
    recipient_pins: HashMap<String, (u8, bool)>,
    recipient_pin_order: VecDeque<String>,
}

impl KtMonotonicState {
    pub(crate) fn is_recipient_pinned(&self, kt_target_addr: &str) -> bool {
        self.recipient_pins.contains_key(kt_target_addr)
    }

    pub(crate) fn is_recipient_pq_pinned(&self, kt_target_addr: &str) -> bool {
        self.recipient_pins
            .get(kt_target_addr)
            .is_some_and(|&(_, is_pq)| is_pq)
    }

    pub(crate) fn check_and_record(
        &mut self,
        kt_target_addr: &str,
        tree_size: u64,
        head_timestamp_ms: u64,
        head_root: [u8; 32],
        edge_seal: &EdgeSealConfig,
        authenticated_leaf_epoch: Option<u8>,
    ) -> Result<(), AirlockError> {
        if tree_size < self.max_tree_size {
            return Err(AirlockError::Io(io::Error::other(
                "KT STH tree_size rolled back below highest seen tree_size",
            )));
        }
        if head_timestamp_ms < self.max_head_timestamp_ms {
            return Err(AirlockError::Io(io::Error::other(
                "KT STH head_timestamp rolled back below highest seen timestamp",
            )));
        }
        if tree_size == self.max_tree_size
            && self
                .last_head_root
                .is_some_and(|prev_root| prev_root != head_root)
        {
            return Err(AirlockError::Io(io::Error::other(
                "KT STH root equivocation detected at identical tree_size",
            )));
        }

        let prev_pin = self.recipient_pins.get(kt_target_addr).copied();
        let next_pin = match edge_seal {
            EdgeSealConfig::HybridPqV4 { epoch, .. } => {
                // Only advance epoch pinning from an authenticated KT leaf epoch:
                // legacy v1 leaves (`None`) authenticate only epoch 1; v2 leaves
                // authenticate `Some(ep)`. Never trust an unauthenticated `edge_seal.epoch`.
                let auth_ep = authenticated_leaf_epoch.unwrap_or(1);
                if epoch.as_u8() != auth_ep {
                    return Err(AirlockError::Io(io::Error::other(
                        "KT HybridPqV4 edge_seal epoch does not match authenticated leaf epoch",
                    )));
                }
                if let Some((prev_ep, _)) = prev_pin
                    && auth_ep < prev_ep
                {
                    return Err(AirlockError::Io(io::Error::other(
                        "KT HybridPqV4 key epoch downgraded below highest seen epoch",
                    )));
                }
                (auth_ep.max(prev_pin.map(|p| p.0).unwrap_or(0)), true)
            }
            EdgeSealConfig::RsaOaepV2 { .. } => {
                if let Some((_, true)) = prev_pin {
                    return Err(AirlockError::Io(io::Error::other(
                        "KT edge_seal downgraded from HybridPqV4 to RsaOaepV2",
                    )));
                }
                (prev_pin.map(|p| p.0).unwrap_or(0), false)
            }
        };

        self.max_tree_size = tree_size;
        self.max_head_timestamp_ms = head_timestamp_ms;
        self.last_head_root = Some(head_root);

        if !self.recipient_pins.contains_key(kt_target_addr) {
            if self.recipient_pins.len() >= MAX_KT_RECIPIENT_PINS
                && let Some(oldest) = self.recipient_pin_order.pop_front()
            {
                self.recipient_pins.remove(&oldest);
            }
            self.recipient_pin_order
                .push_back(kt_target_addr.to_string());
        }
        self.recipient_pins
            .insert(kt_target_addr.to_string(), next_pin);
        Ok(())
    }
}

pub type SplitMxCertSource = Arc<dyn Fn() -> Arc<rustls::sign::CertifiedKey> + Send + Sync>;

#[derive(Clone)]
pub struct PhoenixBridgeConfig {
    pub mx_hostname: String,
    pub phoenix_base_url: String,
    pub phoenix_api_key: Arc<Zeroizing<String>>,
    pub outbound_http_url: Option<String>,
    pub outbound_api_key: Option<Arc<Zeroizing<String>>>,
    pub builtin_filter: Option<Arc<mta_filter::MailFilter>>,
    pub require_starttls_port25: bool,
    pub primary_domains: HashSet<String>,
    pub cached_domains: CachedDomains,
    pub https_connector: TlsConnector,
    pub franking_key: Arc<ZeroizingKey32>,
    pub franking_key_configured: bool,
    pub kt_verify_pubkey: Option<KtVerifyingKey>,
    pub kt_witness_pubkeys: Vec<(String, KtVerifyingKey)>,
    pub kt_witness_quorum: usize,
    pub kt_checkpoint_origin: String,
    pub kt_max_sth_age_ms: u64,
    pub kt_max_future_skew_ms: u64,
    pub kt_monotonic_state: Arc<StdMutex<KtMonotonicState>>,
    pub burner_master_key: Option<Arc<Zeroizing<[u8; 64]>>>,
    pub require_edge_seal: bool,
    pub monarch_email_domains: HashSet<String>,
    pub flood_guard: Arc<SmtpFloodGuard>,
    pub attestation_identity: Option<Arc<crate::attestation::AttestationIdentity>>,
    pub split_mx_config: Option<crate::split_mx::SplitMxConfig>,
    pub split_mx_cert_source: Option<SplitMxCertSource>,
}

pub(crate) fn parse_hex_64(hex_str: &str) -> Result<[u8; 64], ()> {
    if hex_str.len() != 128 {
        return Err(());
    }
    let mut out = [0u8; 64];
    for i in 0..64 {
        out[i] = u8::from_str_radix(&hex_str[i * 2..i * 2 + 2], 16).map_err(|_| ())?;
    }
    Ok(out)
}

impl PhoenixBridgeConfig {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        mx_hostname: String,
        phoenix_base_url: String,
        phoenix_api_key: String,
        outbound_http_url: Option<String>,
        outbound_api_key: Option<String>,
        require_starttls_port25: bool,
        primary_domains: HashSet<String>,
    ) -> Result<Self, AirlockError> {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let provider = Arc::new(crate::pq_tls::default_pq_provider());
        let client_cfg = RustlsClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|e| AirlockError::TlsConfig(e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();

        let mut franking_env = std::env::var("ELEKTRINE_FRANKING_KEY").ok();
        let franking_key_configured = franking_env
            .as_deref()
            .is_some_and(|v| !v.trim().is_empty());
        let franking_key_res = parse_or_generate_franking_key_32(franking_env.as_deref());
        if let Some(ref mut fk) = franking_env {
            zeroize_with_fence(fk);
        }
        let franking_key = Arc::new(franking_key_res?);

        let kt_verify_pubkey = match std::env::var("ELEKTRINE_KT_VERIFY_PUBKEY_HEX").ok() {
            Some(raw_hex) if !raw_hex.trim().is_empty() => {
                Some(parse_kt_verifying_key_hex(&raw_hex).map_err(|_| {
                    AirlockError::TlsConfig(
                        "invalid ELEKTRINE_KT_VERIFY_PUBKEY_HEX: expected 64 hex chars".into(),
                    )
                })?)
            }
            _ => None,
        };

        let mut burner_env = std::env::var("ELEKTRINE_BURNER_MASTER_KEY_HEX")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| {
                std::env::var("ELEKTRINE_ALIAS_SIV_KEY")
                    .ok()
                    .filter(|v| !v.trim().is_empty())
            });
        let burner_master_key = match burner_env.as_deref() {
            Some(raw_hex) if !raw_hex.trim().is_empty() => {
                let mut key_bytes = parse_hex_64(raw_hex.trim()).map_err(|_| {
                    AirlockError::TlsConfig(
                        "invalid ELEKTRINE_BURNER_MASTER_KEY_HEX: expected 128 hex chars".into(),
                    )
                })?;
                let zk = Zeroizing::new(key_bytes);
                zeroize_with_fence(&mut key_bytes);
                Some(Arc::new(zk))
            }
            _ => None,
        };
        if let Some(ref mut bm) = burner_env {
            zeroize_with_fence(bm);
        }

        // Strict edge-seal enforcement (rejecting forwarding and non-private-storage
        // mailboxes) is opt-in via ELEKTRINE_REQUIRE_EDGE_SEAL=1. When
        // kt_verify_pubkey is configured, every returned edge_seal is still
        // strictly verified against KT proofs, witnesses, and monotonic pins.
        let require_edge_seal = match std::env::var("ELEKTRINE_REQUIRE_EDGE_SEAL").ok() {
            Some(v) if !v.trim().is_empty() => {
                matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
            }
            _ => false,
        };

        let monarch_email_domains = parse_monarch_email_domains_env(
            std::env::var("ELEKTRINE_MONARCH_EMAIL_DOMAINS")
                .ok()
                .as_deref(),
        );

        let kt_witness_pubkeys = parse_kt_witness_pubkeys_env(
            std::env::var("ELEKTRINE_KT_WITNESS_PUBKEYS")
                .ok()
                .as_deref(),
        )?;
        let kt_witness_quorum = match std::env::var("ELEKTRINE_KT_WITNESS_QUORUM").ok() {
            Some(v) if !v.trim().is_empty() => v.trim().parse::<usize>().map_err(|_| {
                AirlockError::TlsConfig(
                    "invalid ELEKTRINE_KT_WITNESS_QUORUM: expected non-negative integer".into(),
                )
            })?,
            _ => {
                if kt_witness_pubkeys.is_empty() {
                    0
                } else {
                    1
                }
            }
        };

        let kt_checkpoint_origin = std::env::var("ELEKTRINE_KT_CHECKPOINT_ORIGIN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_KT_CHECKPOINT_ORIGIN.to_string());

        let kt_max_sth_age_ms = std::env::var("ELEKTRINE_KT_MAX_STH_AGE_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(|secs| secs.saturating_mul(1_000))
            .unwrap_or(DEFAULT_KT_MAX_STH_AGE_MS);

        let kt_max_future_skew_ms = std::env::var("ELEKTRINE_KT_MAX_FUTURE_SKEW_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(|secs| secs.saturating_mul(1_000))
            .unwrap_or(DEFAULT_KT_MAX_FUTURE_SKEW_MS);

        Ok(Self {
            mx_hostname,
            phoenix_base_url: phoenix_base_url.trim_end_matches('/').to_string(),
            phoenix_api_key: Arc::new(Zeroizing::new(phoenix_api_key)),
            outbound_http_url: outbound_http_url.map(|u| u.trim_end_matches('/').to_string()),
            outbound_api_key: outbound_api_key.map(|k| Arc::new(Zeroizing::new(k))),
            builtin_filter: None,
            require_starttls_port25,
            primary_domains,
            cached_domains: Arc::new(RwLock::new(None)),
            https_connector: TlsConnector::from(Arc::new(client_cfg)),
            franking_key,
            franking_key_configured,
            kt_verify_pubkey,
            kt_witness_pubkeys,
            kt_witness_quorum,
            kt_checkpoint_origin,
            kt_max_sth_age_ms,
            kt_max_future_skew_ms,
            kt_monotonic_state: Arc::new(StdMutex::new(KtMonotonicState::default())),
            burner_master_key,
            require_edge_seal,
            monarch_email_domains,
            flood_guard: Arc::new(SmtpFloodGuard::from_env()),
            attestation_identity: None,
            split_mx_config: None,
            split_mx_cert_source: None,
        })
    }

    pub fn with_split_mx(
        mut self,
        cfg: crate::split_mx::SplitMxConfig,
        cert_source: SplitMxCertSource,
    ) -> Self {
        self.split_mx_config = Some(cfg);
        self.split_mx_cert_source = Some(cert_source);
        self
    }

    pub fn with_attestation_identity(
        mut self,
        identity: Arc<crate::attestation::AttestationIdentity>,
    ) -> Self {
        self.attestation_identity = Some(identity);
        self
    }

    pub fn with_builtin_filter(mut self, filter: Arc<mta_filter::MailFilter>) -> Self {
        self.builtin_filter = Some(filter);
        self
    }

    pub fn with_kt_verify_pubkey(mut self, key: KtVerifyingKey) -> Self {
        self.kt_verify_pubkey = Some(key);
        self
    }

    pub fn with_require_edge_seal(mut self, require: bool) -> Self {
        self.require_edge_seal = require;
        self
    }

    pub fn with_monarch_email_domains<I, S>(mut self, domains: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut set: HashSet<String> = DEFAULT_MONARCH_EMAIL_DOMAINS
            .iter()
            .map(|d| d.to_string())
            .collect();
        for d in domains {
            let clean = d.as_ref().trim().trim_end_matches('.').to_ascii_lowercase();
            if !clean.is_empty() {
                set.insert(clean);
            }
        }
        self.monarch_email_domains = set;
        self
    }

    /// Returns `true` when `email`'s domain matches a hardcoded or UKI-configured
    /// Monarch email domain (`ELEKTRINE_MONARCH_EMAIL_DOMAINS`).
    pub fn is_monarch_email_domain(&self, email: &str) -> bool {
        let Some((_, raw_dom)) = email.trim().rsplit_once('@') else {
            return false;
        };
        let dom = raw_dom.trim().trim_end_matches('.').to_ascii_lowercase();
        if dom.is_empty() {
            return false;
        }
        self.monarch_email_domains.iter().any(|entry| {
            dom == *entry
                || (dom.len() > entry.len()
                    && dom.ends_with(entry.as_str())
                    && dom.as_bytes()[dom.len() - entry.len() - 1] == b'.')
        })
    }

    /// Returns `true` when `kt_monotonic_state` holds a verified KT key pin
    /// (hybrid PQ or RSA) for `email` (including canonicalized `+tag` / burner
    /// target addresses). Fails closed (`true`) if the state lock is poisoned.
    pub fn is_recipient_kt_pinned(&self, email: &str) -> bool {
        let normalized = email.trim().to_ascii_lowercase();
        let kt_target =
            compute_kt_target_addr(email, self.burner_master_key.as_deref().map(|k| &**k));
        match self.kt_monotonic_state.lock() {
            Ok(st) => st.is_recipient_pinned(&kt_target) || st.is_recipient_pinned(&normalized),
            Err(_) => true,
        }
    }

    /// Returns `true` when `kt_monotonic_state` holds a verified Hybrid PQ-KEM
    /// (`kind == 3`) KT pin for `email`. Fails closed (`true`) if the lock is poisoned.
    pub fn is_recipient_pq_pinned(&self, email: &str) -> bool {
        let normalized = email.trim().to_ascii_lowercase();
        let kt_target =
            compute_kt_target_addr(email, self.burner_master_key.as_deref().map(|k| &**k));
        match self.kt_monotonic_state.lock() {
            Ok(st) => {
                st.is_recipient_pq_pinned(&kt_target) || st.is_recipient_pq_pinned(&normalized)
            }
            Err(_) => true,
        }
    }

    /// Hardcoded fail-closed guard: returns `true` when forwarding unsealed plaintext
    /// for `email` MUST be refused with SMTP `451` (never falling back to plaintext).
    pub fn must_refuse_plaintext(
        &self,
        email: &str,
        verification: Option<&RecipientVerification>,
    ) -> bool {
        if self.require_edge_seal {
            return true;
        }
        if self.is_monarch_email_domain(email) {
            return true;
        }
        if let Some(ver) = verification
            && ver.requires_edge_seal_from_preflight()
        {
            return true;
        }
        if self.is_recipient_kt_pinned(email) {
            return true;
        }
        false
    }

    pub fn with_franking_key(mut self, mut key: [u8; 32]) -> Self {
        let zk = ZeroizingKey32(key);
        zeroize_with_fence(&mut key);
        self.franking_key = Arc::new(zk);
        self.franking_key_configured = true;
        self
    }

    pub fn without_franking_key(mut self) -> Self {
        self.franking_key_configured = false;
        self
    }
}

pub fn build_mx_tls_acceptor(
    cert_chain: Vec<CertificateDer<'static>>,
    private_key: PrivateKeyDer<'static>,
) -> Result<TlsAcceptor, AirlockError> {
    let provider = Arc::new(crate::pq_tls::default_pq_provider());
    let mut server_cfg = RustlsServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| AirlockError::TlsConfig(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(cert_chain, private_key)
        .map_err(|e| AirlockError::TlsConfig(e.to_string()))?;

    server_cfg.alpn_protocols = Vec::new();
    server_cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    Ok(TlsAcceptor::from(Arc::new(server_cfg)))
}

pub fn build_mx_tls_acceptor_with_resolver(
    resolver: Arc<dyn rustls::server::ResolvesServerCert>,
) -> Result<TlsAcceptor, AirlockError> {
    let provider = Arc::new(crate::pq_tls::default_pq_provider());
    let mut server_cfg = RustlsServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| AirlockError::TlsConfig(e.to_string()))?
        .with_no_client_auth()
        .with_cert_resolver(resolver);

    server_cfg.alpn_protocols = Vec::new();
    server_cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    Ok(TlsAcceptor::from(Arc::new(server_cfg)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListenerMode {
    InboundMx25,
    SubmissionStartTls587,
    ImplicitTls465,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebhookDeliveryOutcome {
    Accepted250,
    TempDefer451,
    PermReject550,
}

mod http_client;
mod mime;
mod sealing;
mod smtp;

pub use http_client::post_bearer_json;
pub(crate) use http_client::*;
pub(crate) use mime::*;
pub use mime::{
    ExtractedMimeAttachment, ParsedInboundMime, build_preview_snippet, parse_rfc5322_for_phoenix,
    parse_rfc5322_for_phoenix_with_policy, truncate_references_utf8,
};
pub(crate) use sealing::*;
pub use smtp::serve_phoenix_smtp_listener;
pub(crate) use smtp::*;

#[derive(Debug, Clone)]
pub enum EdgeSealConfig {
    HybridPqV4 {
        epoch: KeyEpoch,
        x25519_pub: [u8; X25519_KEY_LEN],
        mlkem768_ek: Box<[u8; MLKEM768_EK_LEN]>,
        kt_proof: Option<JsonValue>,
    },
    RsaOaepV2 {
        rsa_spki_pem: String,
        kt_proof: Option<JsonValue>,
    },
}

#[derive(Debug, Clone)]
pub struct RecipientVerification {
    pub exists: bool,
    pub edge_seal: Option<EdgeSealConfig>,
    pub delivery_token: Option<String>,
    pub timestamp_bucket_secs: u64,
    pub monarch: bool,
    pub private_storage: bool,
    pub edge_seal_required: bool,
    pub top_level_kt_proof: Option<JsonValue>,
    pub kt_non_membership_proof: Option<JsonValue>,
    pub omr_clue_public_key: Option<Vec<u8>>,
}

impl RecipientVerification {
    pub fn requires_edge_seal_from_preflight(&self) -> bool {
        self.monarch || self.private_storage || self.edge_seal_required
    }
}

pub fn parse_edge_seal_config(val: &JsonValue) -> Result<Option<EdgeSealConfig>, AirlockError> {
    let Some(raw_es) = val.get("edge_seal") else {
        return Ok(None);
    };
    if raw_es.is_null() {
        return Ok(None);
    }
    let Some(obj) = raw_es.as_object() else {
        return Err(AirlockError::Io(io::Error::other(
            "verify-recipient edge_seal must be an object or null",
        )));
    };

    let suite = obj.get("suite").and_then(|v| v.as_str()).unwrap_or("");
    let version = obj.get("version").and_then(|v| v.as_u64());
    let kt_proof = obj.get("kt_proof").filter(|v| !v.is_null()).cloned();

    match (suite, version) {
        ("hybrid_x25519_mlkem768_xchacha20", Some(4) | None) => {
            let epoch_raw = match obj.get("epoch") {
                Some(v) => v.as_u64().ok_or_else(|| {
                    AirlockError::Io(io::Error::other("invalid epoch in edge_seal descriptor"))
                })?,
                None => 1,
            };
            let epoch_u8 = u8::try_from(epoch_raw).map_err(|_| {
                AirlockError::Io(io::Error::other("invalid epoch in edge_seal descriptor"))
            })?;
            let epoch = KeyEpoch::new(epoch_u8).map_err(|_| {
                AirlockError::Io(io::Error::other("zero epoch in edge_seal descriptor"))
            })?;

            let x_b64 = obj
                .get("x25519_pub")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    AirlockError::Io(io::Error::other("missing x25519_pub in edge_seal"))
                })?;
            let x_vec = BASE64.decode(x_b64.trim().as_bytes()).map_err(|_| {
                AirlockError::Io(io::Error::other("invalid base64 x25519_pub in edge_seal"))
            })?;
            if x_vec.len() != X25519_KEY_LEN {
                return Err(AirlockError::Io(io::Error::other(
                    "invalid x25519_pub length in edge_seal",
                )));
            }
            let mut x25519_pub = [0u8; X25519_KEY_LEN];
            x25519_pub.copy_from_slice(&x_vec);

            let ek_b64 = obj
                .get("mlkem768_ek")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    AirlockError::Io(io::Error::other("missing mlkem768_ek in edge_seal"))
                })?;
            let ek_vec = BASE64.decode(ek_b64.trim().as_bytes()).map_err(|_| {
                AirlockError::Io(io::Error::other("invalid base64 mlkem768_ek in edge_seal"))
            })?;
            if ek_vec.len() != MLKEM768_EK_LEN {
                return Err(AirlockError::Io(io::Error::other(
                    "invalid mlkem768_ek length in edge_seal",
                )));
            }
            let mlkem768_ek: Box<[u8; MLKEM768_EK_LEN]> = ek_vec
                .into_boxed_slice()
                .try_into()
                .map_err(|_| AirlockError::Io(io::Error::other("mlkem768_ek box length error")))?;

            Ok(Some(EdgeSealConfig::HybridPqV4 {
                epoch,
                x25519_pub,
                mlkem768_ek,
                kt_proof,
            }))
        }
        ("rsa_oaep_sha256_aes256gcm", Some(2) | None) => {
            let pem = obj
                .get("rsa_spki_pem")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    AirlockError::Io(io::Error::other("missing rsa_spki_pem in edge_seal"))
                })?
                .trim();
            parse_rsa_public_key_pem(pem).map_err(|_| {
                AirlockError::Io(io::Error::other("invalid rsa_spki_pem in edge_seal"))
            })?;
            Ok(Some(EdgeSealConfig::RsaOaepV2 {
                rsa_spki_pem: pem.to_string(),
                kt_proof,
            }))
        }
        _ => Err(AirlockError::Io(io::Error::other(format!(
            "unsupported edge_seal suite {suite:?} version {version:?}"
        )))),
    }
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}

fn canonicalize_kt_non_burner_email(email: &str) -> String {
    normalize_canonical_email(email)
        .map(|c| c.routing_address)
        .unwrap_or_else(|_| email.trim().to_ascii_lowercase())
}

pub(crate) fn compute_kt_target_addr(email: &str, burner_master_key: Option<&[u8; 64]>) -> String {
    if let Some(mk) = burner_master_key
        && let Ok(decoded) = elektrine_core::decode_stateless_burner_alias(mk, email, None)
    {
        let mut commit_input = Vec::with_capacity(23 + 16);
        commit_input.extend_from_slice(b"elektrine-burner-kt-v1:");
        commit_input.extend_from_slice(&decoded.account_uuid);
        let digest_hex = HEXLOWER.encode(&sha256_bytes(&commit_input));
        return format!("_burner-acct-{digest_hex}@elektrine.internal");
    }
    canonicalize_kt_non_burner_email(email)
}

/// Verifies STH freshness, strict Ed25519 signature over `elektrine-kt-head-v1`,
/// and the RFC 6962 Merkle inclusion proof for `leaf` against `head_root`.
#[allow(clippy::too_many_arguments)]
fn verify_kt_head_and_rfc6962_path(
    kt_key: &KtVerifyingKey,
    freshness: KtFreshnessWindow,
    tree_size: u64,
    head_root: &[u8; 32],
    head_timestamp: u64,
    head_sig: &[u8; 64],
    leaf: &[u8],
    position: u64,
    audit_path: &[[u8; 32]],
    leaf_timestamp_ms: u64,
) -> Result<(), AirlockError> {
    if tree_size == 0 || position >= tree_size {
        return Err(AirlockError::Io(io::Error::other(
            "invalid KT tree_size or leaf position",
        )));
    }
    if head_timestamp == 0
        || freshness.now_ms.saturating_sub(head_timestamp) > freshness.max_past_age_ms
        || head_timestamp.saturating_sub(freshness.now_ms) > freshness.max_future_skew_ms
        || leaf_timestamp_ms > head_timestamp.saturating_add(freshness.max_future_skew_ms)
    {
        return Err(AirlockError::Io(io::Error::other(
            "KT head or leaf timestamp failed freshness check",
        )));
    }

    let mut msg = Vec::with_capacity(20 + 8 + 32 + 8);
    msg.extend_from_slice(b"elektrine-kt-head-v1");
    msg.extend_from_slice(&tree_size.to_be_bytes());
    msg.extend_from_slice(head_root);
    msg.extend_from_slice(&head_timestamp.to_be_bytes());

    let sig = ed25519_dalek::Signature::from_bytes(head_sig);
    kt_key
        .verify_strict(&msg, &sig)
        .map_err(|_| AirlockError::Io(io::Error::other("KT STH Ed25519 signature invalid")))?;

    let mut leaf_in = Vec::with_capacity(1 + leaf.len());
    leaf_in.push(0x00u8);
    leaf_in.extend_from_slice(leaf);
    let mut hash = sha256_bytes(&leaf_in);

    let mut fn_val = position;
    let mut sn_val = tree_size - 1;
    let mut node_in = [0u8; 1 + 32 + 32];
    node_in[0] = 0x01u8;
    for sibling in audit_path {
        if sn_val == 0 {
            return Err(AirlockError::Io(io::Error::other(
                "KT Merkle audit path has excess siblings",
            )));
        }
        if (fn_val & 1) == 1 || fn_val == sn_val {
            node_in[1..33].copy_from_slice(sibling);
            node_in[33..65].copy_from_slice(&hash);
            while (fn_val & 1) == 0 && fn_val != 0 {
                fn_val >>= 1;
                sn_val >>= 1;
            }
        } else {
            node_in[1..33].copy_from_slice(&hash);
            node_in[33..65].copy_from_slice(sibling);
        }
        hash = sha256_bytes(&node_in);
        fn_val >>= 1;
        sn_val >>= 1;
    }

    if sn_val != 0 || &hash != head_root {
        return Err(AirlockError::Io(io::Error::other(
            "KT Merkle inclusion path did not match signed head_root",
        )));
    }
    Ok(())
}

/// Checks whether a standalone `kt_proof` JSON object returned without `edge_seal`
/// verifies against `kt_key` as a logged Hybrid PQ-KEM (`kind == 3`) leaf for `email`.
/// Returns `Ok(true)` if a valid logged PQ mailbox key is proven, `Ok(false)` if no
/// PQ leaf is present, or `Err` if the proof is malformed/forged (fail closed).
pub(crate) fn verify_standalone_kt_proof_shows_pq_key(
    email: &str,
    kt_val: &JsonValue,
    kt_key: &KtVerifyingKey,
    burner_master_key: Option<&[u8; 64]>,
    freshness: KtFreshnessWindow,
) -> Result<bool, AirlockError> {
    let proof = kt_val
        .get("proof")
        .and_then(|v| v.as_object())
        .ok_or_else(|| AirlockError::Io(io::Error::other("missing proof in kt_proof")))?;
    let leaf_b64 = proof
        .get("leaf")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AirlockError::Io(io::Error::other("missing proof.leaf in kt_proof")))?;
    let leaf = BASE64
        .decode(leaf_b64.trim().as_bytes())
        .map_err(|_| AirlockError::Io(io::Error::other("invalid base64 proof.leaf in kt_proof")))?;
    if leaf.len() < 1 + 32 + 1 + 1 {
        return Err(AirlockError::Io(io::Error::other(
            "truncated leaf in standalone kt_proof",
        )));
    }

    let version = leaf[0];
    let kind = leaf[33];
    if kind != 3 {
        return Ok(false);
    }

    let head = kt_val
        .get("head")
        .and_then(|v| v.as_object())
        .ok_or_else(|| AirlockError::Io(io::Error::other("missing head in kt_proof")))?;
    let tree_size = head
        .get("size")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| AirlockError::Io(io::Error::other("invalid kt_proof head.size")))?;
    let head_timestamp = head
        .get("timestamp")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| AirlockError::Io(io::Error::other("invalid kt_proof head.timestamp")))?;
    let root_b64 = head
        .get("root")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AirlockError::Io(io::Error::other("invalid kt_proof head.root")))?;
    let sig_b64 = head
        .get("signature")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AirlockError::Io(io::Error::other("invalid kt_proof head.signature")))?;
    let head_root: [u8; 32] = BASE64
        .decode(root_b64.trim().as_bytes())
        .map_err(|_| AirlockError::Io(io::Error::other("invalid base64 kt_proof head.root")))?
        .try_into()
        .map_err(|_| AirlockError::Io(io::Error::other("kt_proof head.root must be 32 bytes")))?;
    let head_sig: [u8; 64] = BASE64
        .decode(sig_b64.trim().as_bytes())
        .map_err(|_| AirlockError::Io(io::Error::other("invalid base64 kt_proof head.signature")))?
        .try_into()
        .map_err(|_| {
            AirlockError::Io(io::Error::other("kt_proof head.signature must be 64 bytes"))
        })?;
    let position = proof
        .get("position")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| AirlockError::Io(io::Error::other("invalid kt_proof proof.position")))?;
    let raw_path = proof
        .get("path")
        .and_then(|v| v.as_array())
        .ok_or_else(|| AirlockError::Io(io::Error::other("invalid kt_proof proof.path")))?;
    let mut audit_path = Vec::with_capacity(raw_path.len());
    for entry in raw_path {
        let s = entry
            .as_str()
            .ok_or_else(|| AirlockError::Io(io::Error::other("non-string kt_proof path item")))?;
        let arr: [u8; 32] = BASE64
            .decode(s.trim().as_bytes())
            .map_err(|_| AirlockError::Io(io::Error::other("invalid base64 kt_proof path item")))?
            .try_into()
            .map_err(|_| {
                AirlockError::Io(io::Error::other("kt_proof path item must be 32 bytes"))
            })?;
        audit_path.push(arr);
    }

    let kt_target_addr = compute_kt_target_addr(email, burner_master_key);
    if version == 3 {
        // VRF leaf wire format:
        // version(1=3) || vrf_index(32) || kind(1=3) || commitment_len(1=32) || commitment(32) || unix_ms(8) = 75 bytes.
        // Bytes 35..67 already hold `kt_vrf_key_commitment(vrf_index, kind, raw_fp)`; do NOT double-hash them.
        if leaf.len() != 1 + 32 + 1 + 1 + 32 + 8 || leaf[34] != 32 {
            return Err(AirlockError::Io(io::Error::other(
                "malformed VRF PQ leaf in standalone kt_proof",
            )));
        }
        let decode_b64_exact = |obj: &serde_json::Map<String, JsonValue>,
                                field: &str,
                                len: usize|
         -> Result<Vec<u8>, AirlockError> {
            let s = obj
                .get(field)
                .and_then(|v| v.as_str())
                .ok_or_else(|| AirlockError::Io(io::Error::other(format!("missing {field}"))))?;
            let bytes = BASE64
                .decode(s.trim().as_bytes())
                .map_err(|_| AirlockError::Io(io::Error::other(format!("invalid b64 {field}"))))?;
            if bytes.len() != len {
                return Err(AirlockError::Io(io::Error::other(format!(
                    "{field} must be {len} bytes"
                ))));
            }
            Ok(bytes)
        };
        let vrf_pub: [u8; 32] = decode_b64_exact(proof, "vrf_public_key", 32)
            .or_else(|_| decode_b64_exact(head, "vrf_public_key", 32))?
            .try_into()
            .unwrap();
        let vrf_sig: [u8; 64] = decode_b64_exact(proof, "vrf_signature", 64)
            .or_else(|_| decode_b64_exact(head, "vrf_signature", 64))?
            .try_into()
            .unwrap();
        let vrf_proof_arr: [u8; KT_VRF_PROOF_LEN] =
            decode_b64_exact(proof, "vrf_proof", KT_VRF_PROOF_LEN)?
                .try_into()
                .unwrap();

        elektrine_core::verify_kt_vrf_key_endorsement(kt_key, &vrf_pub, &vrf_sig).map_err(
            |_| {
                AirlockError::Io(io::Error::other(
                    "standalone VRF KT key endorsement invalid",
                ))
            },
        )?;
        let vrf_index = elektrine_core::r255_vrf_verify(&vrf_pub, &kt_target_addr, &vrf_proof_arr)
            .map_err(|_| {
                AirlockError::Io(io::Error::other(
                    "standalone VRF KT proof verification failed",
                ))
            })?;
        if leaf[1..33] != vrf_index {
            return Err(AirlockError::Io(io::Error::other(
                "standalone VRF KT leaf index does not match recipient VRF proof",
            )));
        }
        let leaf_timestamp_ms = u64::from_be_bytes(leaf[67..75].try_into().unwrap());
        verify_kt_head_and_rfc6962_path(
            kt_key,
            freshness,
            tree_size,
            &head_root,
            head_timestamp,
            &head_sig,
            &leaf,
            position,
            &audit_path,
            leaf_timestamp_ms,
        )?;
        return Ok(true);
    }

    let (epoch_opt, fp_bytes) = match version {
        1 => {
            if leaf.len() != 1 + 32 + 1 + 1 + 32 + 8 || leaf[34] != 32 {
                return Err(AirlockError::Io(io::Error::other(
                    "malformed v1 PQ leaf in standalone kt_proof",
                )));
            }
            let mut fp = [0u8; 32];
            fp.copy_from_slice(&leaf[35..67]);
            (None, fp)
        }
        2 => {
            if leaf.len() != 1 + 32 + 1 + 1 + 1 + 32 + 8 || leaf[35] != 32 {
                return Err(AirlockError::Io(io::Error::other(
                    "malformed v2 PQ leaf in standalone kt_proof",
                )));
            }
            let mut fp = [0u8; 32];
            fp.copy_from_slice(&leaf[36..68]);
            (Some(leaf[34]), fp)
        }
        _ => {
            return Err(AirlockError::Io(io::Error::other(
                "unsupported leaf version in standalone kt_proof",
            )));
        }
    };

    verify_kt_inclusion_proof_checked(
        kt_key,
        &kt_target_addr,
        3,
        &fp_bytes,
        epoch_opt,
        Some(freshness),
        tree_size,
        &head_root,
        head_timestamp,
        &head_sig,
        &leaf,
        position,
        &audit_path,
    )
    .map_err(|_| {
        AirlockError::Io(io::Error::other(
            "standalone KT inclusion proof verification failed",
        ))
    })?;
    Ok(true)
}

pub fn verify_edge_seal_kt_proof(
    email: &str,
    edge_seal: &EdgeSealConfig,
    kt_key: &KtVerifyingKey,
) -> Result<(), AirlockError> {
    verify_edge_seal_kt_proof_with_burner(email, edge_seal, kt_key, None)
}

pub fn verify_edge_seal_kt_proof_with_burner(
    email: &str,
    edge_seal: &EdgeSealConfig,
    kt_key: &KtVerifyingKey,
    burner_master_key: Option<&[u8; 64]>,
) -> Result<(), AirlockError> {
    let freshness = KtFreshnessWindow {
        now_ms: current_unix_ms(),
        max_past_age_ms: DEFAULT_KT_MAX_STH_AGE_MS,
        max_future_skew_ms: DEFAULT_KT_MAX_FUTURE_SKEW_MS,
    };
    verify_edge_seal_kt_proof_with_policy(
        email,
        edge_seal,
        kt_key,
        burner_master_key,
        freshness,
        None,
    )
}

pub fn verify_edge_seal_kt_proof_with_policy(
    email: &str,
    edge_seal: &EdgeSealConfig,
    kt_key: &KtVerifyingKey,
    burner_master_key: Option<&[u8; 64]>,
    freshness: KtFreshnessWindow,
    monotonic_state: Option<&StdMutex<KtMonotonicState>>,
) -> Result<(), AirlockError> {
    let (expected_kind, expected_fp_bytes, expected_epoch, kt_proof_opt): (
        u8,
        [u8; 32],
        Option<u8>,
        Option<&JsonValue>,
    ) = match edge_seal {
        EdgeSealConfig::HybridPqV4 {
            epoch,
            x25519_pub,
            mlkem768_ek,
            kt_proof,
        } => {
            let mut combined = Vec::with_capacity(X25519_KEY_LEN + MLKEM768_EK_LEN);
            combined.extend_from_slice(x25519_pub);
            combined.extend_from_slice(mlkem768_ek.as_slice());
            (
                3u8,
                sha256_bytes(&combined),
                Some(epoch.as_u8()),
                kt_proof.as_ref(),
            )
        }
        EdgeSealConfig::RsaOaepV2 {
            rsa_spki_pem,
            kt_proof,
        } => {
            let der_b64: String = rsa_spki_pem
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with("-----"))
                .collect();
            let der = BASE64.decode(der_b64.as_bytes()).map_err(|_| {
                AirlockError::Io(io::Error::other("invalid RSA SPKI PEM for KT check"))
            })?;
            (2u8, sha256_bytes(&der), None, kt_proof.as_ref())
        }
    };

    let kt_target_addr = compute_kt_target_addr(email, burner_master_key);

    let Some(kt_val) = kt_proof_opt else {
        return Err(AirlockError::Io(io::Error::other(
            "missing kt_proof in edge_seal when KT verification is enabled",
        )));
    };

    let head = kt_val
        .get("head")
        .and_then(|v| v.as_object())
        .ok_or_else(|| AirlockError::Io(io::Error::other("missing head in edge_seal kt_proof")))?;
    let proof = kt_val
        .get("proof")
        .and_then(|v| v.as_object())
        .ok_or_else(|| AirlockError::Io(io::Error::other("missing proof in edge_seal kt_proof")))?;

    if let Some(proof_epoch_val) = proof.get("epoch").or_else(|| kt_val.get("epoch")) {
        let proof_ep = proof_epoch_val
            .as_u64()
            .and_then(|v| u8::try_from(v).ok())
            .filter(|&v| v >= 1)
            .ok_or_else(|| {
                AirlockError::Io(io::Error::other("invalid epoch in edge_seal kt_proof"))
            })?;
        if expected_epoch != Some(proof_ep) {
            return Err(AirlockError::Io(io::Error::other(
                "edge_seal epoch does not match kt_proof epoch",
            )));
        }
    }

    let tree_size = head
        .get("size")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| AirlockError::Io(io::Error::other("invalid kt_proof head.size")))?;
    let head_timestamp = head
        .get("timestamp")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| AirlockError::Io(io::Error::other("invalid kt_proof head.timestamp")))?;
    let root_b64 = head
        .get("root")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AirlockError::Io(io::Error::other("invalid kt_proof head.root")))?;
    let sig_b64 = head
        .get("signature")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AirlockError::Io(io::Error::other("invalid kt_proof head.signature")))?;

    let root_vec = BASE64
        .decode(root_b64.trim().as_bytes())
        .map_err(|_| AirlockError::Io(io::Error::other("invalid base64 kt_proof head.root")))?;
    let head_root: [u8; 32] = root_vec
        .try_into()
        .map_err(|_| AirlockError::Io(io::Error::other("kt_proof head.root must be 32 bytes")))?;

    let sig_vec = BASE64.decode(sig_b64.trim().as_bytes()).map_err(|_| {
        AirlockError::Io(io::Error::other("invalid base64 kt_proof head.signature"))
    })?;
    let head_sig: [u8; 64] = sig_vec.try_into().map_err(|_| {
        AirlockError::Io(io::Error::other("kt_proof head.signature must be 64 bytes"))
    })?;

    let leaf_b64 = proof
        .get("leaf")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AirlockError::Io(io::Error::other("invalid kt_proof proof.leaf")))?;
    let leaf = BASE64
        .decode(leaf_b64.trim().as_bytes())
        .map_err(|_| AirlockError::Io(io::Error::other("invalid base64 kt_proof proof.leaf")))?;
    let position = proof
        .get("position")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| AirlockError::Io(io::Error::other("invalid kt_proof proof.position")))?;
    let raw_path = proof
        .get("path")
        .and_then(|v| v.as_array())
        .ok_or_else(|| AirlockError::Io(io::Error::other("invalid kt_proof proof.path")))?;

    let mut audit_path = Vec::with_capacity(raw_path.len());
    for entry in raw_path {
        let s = entry
            .as_str()
            .ok_or_else(|| AirlockError::Io(io::Error::other("non-string kt_proof path item")))?;
        let bytes = BASE64
            .decode(s.trim().as_bytes())
            .map_err(|_| AirlockError::Io(io::Error::other("invalid base64 kt_proof path item")))?;
        let arr: [u8; 32] = bytes.try_into().map_err(|_| {
            AirlockError::Io(io::Error::other("kt_proof path item must be 32 bytes"))
        })?;
        audit_path.push(arr);
    }

    let is_vrf_leaf = !leaf.is_empty() && leaf[0] == 3;
    let verified_proof = if is_vrf_leaf {
        let decode_b64_exact = |obj: &serde_json::Map<String, JsonValue>,
                                field: &str,
                                len: usize|
         -> Result<Vec<u8>, AirlockError> {
            let s = obj
                .get(field)
                .and_then(|v| v.as_str())
                .ok_or_else(|| AirlockError::Io(io::Error::other(format!("missing {field}"))))?;
            let bytes = BASE64
                .decode(s.trim().as_bytes())
                .map_err(|_| AirlockError::Io(io::Error::other(format!("invalid b64 {field}"))))?;
            if bytes.len() != len {
                return Err(AirlockError::Io(io::Error::other(format!(
                    "{field} must be {len} bytes"
                ))));
            }
            Ok(bytes)
        };
        let vrf_pub_vec = decode_b64_exact(proof, "vrf_public_key", 32)
            .or_else(|_| decode_b64_exact(head, "vrf_public_key", 32))?;
        let vrf_sig_vec = decode_b64_exact(proof, "vrf_signature", 64)
            .or_else(|_| decode_b64_exact(head, "vrf_signature", 64))?;
        let vrf_proof_vec = decode_b64_exact(proof, "vrf_proof", KT_VRF_PROOF_LEN)?;
        let vrf_pub: [u8; 32] = vrf_pub_vec.try_into().unwrap();
        let vrf_sig: [u8; 64] = vrf_sig_vec.try_into().unwrap();
        let vrf_proof_arr: [u8; KT_VRF_PROOF_LEN] = vrf_proof_vec.try_into().unwrap();

        verify_kt_vrf_inclusion_proof(
            kt_key,
            &vrf_pub,
            &vrf_sig,
            &vrf_proof_arr,
            &kt_target_addr,
            expected_kind,
            &expected_fp_bytes,
            Some(freshness),
            tree_size,
            &head_root,
            head_timestamp,
            &head_sig,
            &leaf,
            position,
            &audit_path,
        )
        .map_err(|_| {
            AirlockError::Io(io::Error::other(
                "edge_seal VRF Key Transparency inclusion proof verification failed",
            ))
        })?
    } else {
        verify_kt_inclusion_proof_checked(
            kt_key,
            &kt_target_addr,
            expected_kind,
            &expected_fp_bytes,
            expected_epoch,
            Some(freshness),
            tree_size,
            &head_root,
            head_timestamp,
            &head_sig,
            &leaf,
            position,
            &audit_path,
        )
        .map_err(|_| {
            AirlockError::Io(io::Error::other(
                "edge_seal Key Transparency inclusion proof verification failed",
            ))
        })?
    };

    let authenticated_epoch = verified_proof.authenticated_epoch();
    if let EdgeSealConfig::HybridPqV4 { epoch, .. } = edge_seal
        && epoch.as_u8() != authenticated_epoch
    {
        return Err(AirlockError::Io(io::Error::other(
            "edge_seal epoch does not match authenticated KT leaf epoch",
        )));
    }

    if let Some(state_lock) = monotonic_state {
        let mut guard = state_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.check_and_record(
            &kt_target_addr,
            tree_size,
            head_timestamp,
            head_root,
            edge_seal,
            verified_proof.leaf_epoch,
        )?;
    }

    Ok(())
}

/// Parses `ELEKTRINE_KT_WITNESS_PUBKEYS` (`name|base64_or_hex_ed25519;...`).
pub fn parse_kt_witness_pubkeys_env(
    raw: Option<&str>,
) -> Result<Vec<(String, KtVerifyingKey)>, AirlockError> {
    let Some(text) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for entry in text.split(';') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((name, key_str)) = trimmed.split_once('|') else {
            return Err(AirlockError::TlsConfig(
                "invalid ELEKTRINE_KT_WITNESS_PUBKEYS entry: expected name|pubkey".into(),
            ));
        };
        let clean_name = name.trim();
        let clean_key = key_str.trim();
        if clean_name.is_empty() || clean_key.is_empty() {
            return Err(AirlockError::TlsConfig(
                "empty name or pubkey in ELEKTRINE_KT_WITNESS_PUBKEYS".into(),
            ));
        }
        let key_bytes: [u8; 32] = if clean_key.len() == 64
            && clean_key.bytes().all(|b| b.is_ascii_hexdigit())
        {
            let dec = HEXLOWER
                .decode(clean_key.to_ascii_lowercase().as_bytes())
                .map_err(|_| AirlockError::TlsConfig("invalid hex witness pubkey".into()))?;
            dec.try_into()
                .map_err(|_| AirlockError::TlsConfig("witness pubkey must be 32 bytes".into()))?
        } else {
            let dec = BASE64
                .decode(clean_key.as_bytes())
                .map_err(|_| AirlockError::TlsConfig("invalid base64 witness pubkey".into()))?;
            dec.try_into()
                .map_err(|_| AirlockError::TlsConfig("witness pubkey must be 32 bytes".into()))?
        };
        let vk = KtVerifyingKey::from_bytes(&key_bytes)
            .map_err(|_| AirlockError::TlsConfig("invalid Ed25519 witness pubkey".into()))?;
        out.push((clean_name.to_string(), vk));
    }
    Ok(out)
}

pub const DEFAULT_KT_CHECKPOINT_ORIGIN: &str = "elektrine.com/kt/v1";

const KT_SMT_LEAF_PREFIX: &[u8] = b"elektrine-kt-smt-leaf-v1:";
const KT_SMT_NODE_PREFIX: &[u8] = b"elektrine-kt-smt-node-v1:";
const KT_SMT_ROOT_SIG_PREFIX: &[u8] = b"elektrine-kt-smt-root-v1:";

fn kt_smt_empty_hashes() -> &'static [[u8; 32]; 257] {
    static EMPTY: OnceLock<[[u8; 32]; 257]> = OnceLock::new();
    EMPTY.get_or_init(|| {
        let mut table = [[0u8; 32]; 257];
        for h in 1..=256 {
            let mut buf = Vec::with_capacity(KT_SMT_NODE_PREFIX.len() + 64);
            buf.extend_from_slice(KT_SMT_NODE_PREFIX);
            buf.extend_from_slice(&table[h - 1]);
            buf.extend_from_slice(&table[h - 1]);
            table[h] = sha256_bytes(&buf);
        }
        table
    })
}

#[inline]
fn kt_smt_bit_at(buf: &[u8; 32], depth: usize) -> u8 {
    let byte_idx = depth / 8;
    let bit_offset = 7 - (depth % 8);
    (buf[byte_idx] >> bit_offset) & 1
}

fn kt_smt_leaf_hash(key: &[u8; 32], value: &[u8; 32]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(KT_SMT_LEAF_PREFIX.len() + 64);
    buf.extend_from_slice(KT_SMT_LEAF_PREFIX);
    buf.extend_from_slice(key);
    buf.extend_from_slice(value);
    sha256_bytes(&buf)
}

fn kt_smt_node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(KT_SMT_NODE_PREFIX.len() + 64);
    buf.extend_from_slice(KT_SMT_NODE_PREFIX);
    buf.extend_from_slice(left);
    buf.extend_from_slice(right);
    sha256_bytes(&buf)
}

fn verify_kt_smt_merkle_path(
    root: &[u8; 32],
    key: &[u8; 32],
    value: Option<&[u8; 32]>,
    bitmask: &[u8; 32],
    siblings: &[[u8; 32]],
) -> Result<(), AirlockError> {
    let empty = kt_smt_empty_hashes();
    let mut depth_siblings = [[0u8; 32]; 256];
    let mut sib_idx = 0usize;
    for depth in 0..256 {
        if kt_smt_bit_at(bitmask, depth) == 1 {
            let Some(sib) = siblings.get(sib_idx) else {
                return Err(AirlockError::Io(io::Error::other(
                    "KT SMT bitmask references more siblings than provided",
                )));
            };
            depth_siblings[depth] = *sib;
            sib_idx += 1;
        } else {
            depth_siblings[depth] = empty[255 - depth];
        }
    }
    if sib_idx != siblings.len() {
        return Err(AirlockError::Io(io::Error::other(
            "KT SMT proof has unused trailing siblings",
        )));
    }
    let mut acc = match value {
        None => empty[0],
        Some(v) => kt_smt_leaf_hash(key, v),
    };
    for depth in (0..256).rev() {
        if kt_smt_bit_at(key, depth) == 0 {
            acc = kt_smt_node_hash(&acc, &depth_siblings[depth]);
        } else {
            acc = kt_smt_node_hash(&depth_siblings[depth], &acc);
        }
    }
    if !bool::from(subtle::ConstantTimeEq::ct_eq(&acc[..], &root[..])) {
        return Err(AirlockError::Io(io::Error::other(
            "KT SMT Merkle path did not match signed SMT root",
        )));
    }
    Ok(())
}

/// Verifies a signed (and optionally C2SP-witnessed) Key Transparency 256-bit
/// Sparse Merkle Tree non-membership proof (or verified latest non-PQ RSA leaf
/// match), confirming cryptographically that `email` has NO active Hybrid PQ-KEM
/// (`kind == 3`) key logged in Key Transparency before allowing plaintext fallback.
#[allow(clippy::too_many_arguments)]
pub fn verify_kt_smt_non_membership_proof(
    email: &str,
    smt_val: &JsonValue,
    edge_seal: Option<&EdgeSealConfig>,
    kt_key: &KtVerifyingKey,
    burner_master_key: Option<&[u8; 64]>,
    witness_pubkeys: &[(String, KtVerifyingKey)],
    witness_quorum: usize,
    expected_origin: &str,
    freshness: KtFreshnessWindow,
    monotonic_state: Option<&StdMutex<KtMonotonicState>>,
) -> Result<(), AirlockError> {
    if matches!(edge_seal, Some(EdgeSealConfig::HybridPqV4 { .. })) {
        return Err(AirlockError::Io(io::Error::other(
            "KT non-membership proof refused for HybridPqV4 recipient",
        )));
    }
    let obj = smt_val
        .as_object()
        .ok_or_else(|| AirlockError::Io(io::Error::other("KT SMT proof must be a JSON object")))?;

    let decode_b64_exact = |field: &str, len: usize| -> Result<Vec<u8>, AirlockError> {
        let s = obj
            .get(field)
            .and_then(|v| v.as_str())
            .ok_or_else(|| AirlockError::Io(io::Error::other(format!("missing KT SMT {field}"))))?;
        let bytes = BASE64
            .decode(s.trim().as_bytes())
            .map_err(|_| AirlockError::Io(io::Error::other(format!("invalid base64 KT SMT {field}"))))?;
        if bytes.len() != len {
            return Err(AirlockError::Io(io::Error::other(format!(
                "KT SMT {field} must be {len} bytes"
            ))));
        }
        Ok(bytes)
    };

    let root_b64 = obj
        .get("root")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .ok_or_else(|| AirlockError::Io(io::Error::other("missing KT SMT root")))?;
    let root: [u8; 32] = decode_b64_exact("root", 32)?.try_into().unwrap();
    let tree_size = obj
        .get("tree_size")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| AirlockError::Io(io::Error::other("missing KT SMT tree_size")))?;
    let sig_arr: [u8; 64] = decode_b64_exact("signature", 64)?.try_into().unwrap();
    let key: [u8; 32] = decode_b64_exact("key", 32)?.try_into().unwrap();
    let bitmask: [u8; 32] = decode_b64_exact("bitmask", 32)?.try_into().unwrap();

    if let Some(pk_str) = obj.get("public_key").and_then(|v| v.as_str()) {
        let pk_bytes = BASE64
            .decode(pk_str.trim().as_bytes())
            .map_err(|_| AirlockError::Io(io::Error::other("invalid KT SMT public_key base64")))?;
        if pk_bytes.as_slice() != kt_key.to_bytes().as_slice() {
            return Err(AirlockError::Io(io::Error::other(
                "KT SMT public_key does not match pinned KT verifying key",
            )));
        }
    }

    // 1. Verify strict Ed25519 signature over `elektrine-kt-smt-root-v1:` || u64_be(tree_size) || root.
    let mut root_msg = Vec::with_capacity(KT_SMT_ROOT_SIG_PREFIX.len() + 8 + 32);
    root_msg.extend_from_slice(KT_SMT_ROOT_SIG_PREFIX);
    root_msg.extend_from_slice(&tree_size.to_be_bytes());
    root_msg.extend_from_slice(&root);
    let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
    kt_key
        .verify_strict(&root_msg, &sig)
        .map_err(|_| AirlockError::Io(io::Error::other("KT SMT root Ed25519 signature invalid")))?;

    // 2. Verify SMT lookup key matches recipient's canonical address hash or verified VRF index.
    let kt_target_addr = compute_kt_target_addr(email, burner_master_key);
    let has_vrf = obj.get("vrf_proof").is_some_and(|v| !v.is_null());
    if has_vrf {
        let vrf_pub: [u8; 32] = decode_b64_exact("vrf_public_key", 32)?.try_into().unwrap();
        let vrf_sig: [u8; 64] = decode_b64_exact("vrf_signature", 64)?.try_into().unwrap();
        let vrf_proof: [u8; KT_VRF_PROOF_LEN] = decode_b64_exact("vrf_proof", KT_VRF_PROOF_LEN)?
            .try_into()
            .unwrap();
        elektrine_core::verify_kt_vrf_key_endorsement(kt_key, &vrf_pub, &vrf_sig).map_err(|_| {
            AirlockError::Io(io::Error::other("KT SMT VRF key endorsement invalid"))
        })?;
        let vrf_index = elektrine_core::r255_vrf_verify(&vrf_pub, &kt_target_addr, &vrf_proof)
            .map_err(|_| AirlockError::Io(io::Error::other("KT SMT VRF proof invalid")))?;
        if !bool::from(subtle::ConstantTimeEq::ct_eq(&key[..], &vrf_index[..])) {
            return Err(AirlockError::Io(io::Error::other(
                "KT SMT key does not match recipient VRF index",
            )));
        }
    } else {
        let mut addr_in = Vec::with_capacity(13 + kt_target_addr.len());
        addr_in.extend_from_slice(b"elektrine-kt:");
        addr_in.extend_from_slice(kt_target_addr.as_bytes());
        let expected_key = sha256_bytes(&addr_in);
        if !bool::from(subtle::ConstantTimeEq::ct_eq(&key[..], &expected_key[..])) {
            return Err(AirlockError::Io(io::Error::other(
                "KT SMT key does not match canonical recipient address hash",
            )));
        }
    }

    // 3. Enforce monotonic tree_size and PQ pin anti-downgrade.
    if let Some(state_lock) = monotonic_state {
        let guard = state_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.is_recipient_pq_pinned(&kt_target_addr) {
            return Err(AirlockError::Io(io::Error::other(
                "recipient is PQ-pinned in KT monotonic state; non-membership refused",
            )));
        }
        if tree_size < guard.max_tree_size {
            return Err(AirlockError::Io(io::Error::other(
                "KT SMT tree_size rolled back below highest seen tree_size",
            )));
        }
    }

    // 4. Verify witness cosignatures binding the SMT root when witness quorum > 0.
    if witness_quorum > 0 {
        let checkpoint = obj
            .get("checkpoint")
            .and_then(|v| v.as_str())
            .or_else(|| {
                obj.get("head")
                    .and_then(|h| h.get("checkpoint"))
                    .and_then(|v| v.as_str())
            })
            .ok_or_else(|| {
                AirlockError::Io(io::Error::other(
                    "missing witnessed C2SP checkpoint in KT SMT non-membership proof",
                ))
            })?;
        verify_c2sp_smt_witness_checkpoint(
            checkpoint,
            expected_origin,
            tree_size,
            root_b64,
            witness_pubkeys,
            witness_quorum,
            freshness,
        )?;
    }

    // 5. Decode siblings and verify the 256-bit SMT path for absence (or verified non-PQ RSA leaf).
    let raw_siblings = obj
        .get("siblings")
        .and_then(|v| v.as_array())
        .ok_or_else(|| AirlockError::Io(io::Error::other("missing KT SMT siblings array")))?;
    if raw_siblings.len() > 256 {
        return Err(AirlockError::Io(io::Error::other(
            "KT SMT siblings array exceeds 256 entries",
        )));
    }
    let mut siblings = Vec::with_capacity(raw_siblings.len());
    for entry in raw_siblings {
        let s = entry
            .as_str()
            .ok_or_else(|| AirlockError::Io(io::Error::other("non-string KT SMT sibling")))?;
        let arr: [u8; 32] = BASE64
            .decode(s.trim().as_bytes())
            .map_err(|_| AirlockError::Io(io::Error::other("invalid base64 KT SMT sibling")))?
            .try_into()
            .map_err(|_| AirlockError::Io(io::Error::other("KT SMT sibling must be 32 bytes")))?;
        siblings.push(arr);
    }

    let status = obj
        .get("status")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AirlockError::Io(io::Error::other("missing KT SMT status")))?;
    match status {
        "absent" => {
            if obj.get("value").is_some_and(|v| !v.is_null()) {
                return Err(AirlockError::Io(io::Error::other(
                    "KT SMT absent proof must have null value",
                )));
            }
            verify_kt_smt_merkle_path(&root, &key, None, &bitmask, &siblings)?;
            Ok(())
        }
        "included" => {
            // Only allowed for a verified legacy RSA-OAEP-v2 recipient whose latest
            // SMT value matches the verified kind==2 RSA KT leaf (proving no PQ leaf exists).
            let Some(EdgeSealConfig::RsaOaepV2 {
                kt_proof: Some(rsa_kt),
                ..
            }) = edge_seal
            else {
                return Err(AirlockError::Io(io::Error::other(
                    "KT SMT shows recipient has logged key; plaintext fallback refused",
                )));
            };
            let val_arr: [u8; 32] = decode_b64_exact("value", 32)?.try_into().unwrap();
            verify_kt_smt_merkle_path(&root, &key, Some(&val_arr), &bitmask, &siblings)?;
            let leaf_b64 = rsa_kt
                .get("proof")
                .and_then(|p| p.get("leaf"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    AirlockError::Io(io::Error::other("missing proof.leaf in RSA edge_seal kt_proof"))
                })?;
            let leaf = BASE64
                .decode(leaf_b64.trim().as_bytes())
                .map_err(|_| AirlockError::Io(io::Error::other("invalid RSA KT leaf base64")))?;
            if leaf.len() < 35 || leaf[33] != 2 {
                return Err(AirlockError::Io(io::Error::other(
                    "KT SMT included leaf is not a legacy RSA (kind=2) leaf",
                )));
            }
            let mut leaf_in = Vec::with_capacity(1 + leaf.len());
            leaf_in.push(0x00u8);
            leaf_in.extend_from_slice(&leaf);
            let leaf_hash = sha256_bytes(&leaf_in);
            if !bool::from(subtle::ConstantTimeEq::ct_eq(&leaf_hash[..], &val_arr[..])) {
                return Err(AirlockError::Io(io::Error::other(
                    "KT SMT latest leaf hash does not match verified RSA leaf (possible PQ downgrade)",
                )));
            }
            Ok(())
        }
        _ => Err(AirlockError::Io(io::Error::other(
            "invalid KT SMT status (expected absent or included)",
        ))),
    }
}

fn verify_c2sp_smt_witness_checkpoint(
    checkpoint: &str,
    expected_origin: &str,
    expected_size: u64,
    expected_smt_root_b64: &str,
    witness_pubkeys: &[(String, KtVerifyingKey)],
    quorum: usize,
    freshness: KtFreshnessWindow,
) -> Result<(), AirlockError> {
    let expected_origin = expected_origin.trim();
    if expected_origin.is_empty() {
        return Err(AirlockError::Io(io::Error::other(
            "expected KT checkpoint origin must not be empty",
        )));
    }
    if witness_pubkeys.len() < quorum {
        return Err(AirlockError::Io(io::Error::other(
            "configured KT witness pubkeys fewer than required quorum",
        )));
    }
    let (body_part, sig_part) = checkpoint
        .split_once("\n\n")
        .ok_or_else(|| AirlockError::Io(io::Error::other("malformed C2SP SMT checkpoint note")))?;
    let body_with_nl = format!("{body_part}\n");
    let body_lines: Vec<&str> = body_part.lines().collect();
    if body_lines.len() < 3 {
        return Err(AirlockError::Io(io::Error::other(
            "incomplete C2SP SMT checkpoint body",
        )));
    }
    let cp_origin = body_lines[0].trim();
    let smt_origin = format!("{expected_origin}/smt");
    let cp_size: u64 = body_lines[1].trim().parse().map_err(|_| {
        AirlockError::Io(io::Error::other("invalid tree size in C2SP SMT checkpoint"))
    })?;
    let cp_root = body_lines[2].trim();
    if cp_size != expected_size {
        return Err(AirlockError::Io(io::Error::other(
            "C2SP SMT checkpoint size does not match SMT proof tree_size",
        )));
    }
    let root_bound = if cp_origin == smt_origin || cp_origin == expected_origin {
        cp_root == expected_smt_root_b64
            || body_lines[3..]
                .iter()
                .any(|ext| ext.trim() == format!("smt_root:{expected_smt_root_b64}"))
    } else {
        false
    };
    if !root_bound {
        return Err(AirlockError::Io(io::Error::other(
            "C2SP checkpoint does not bind KT SMT root and origin",
        )));
    }

    let mut verified_names: HashSet<String> = HashSet::new();
    for line in sig_part.lines() {
        let Some(rest) = line.strip_prefix("\u{2014} ") else {
            continue;
        };
        let Some((name, sig_b64)) = rest.split_once(' ') else {
            continue;
        };
        let Some((_, vk)) = witness_pubkeys.iter().find(|(n, _)| n == name) else {
            continue;
        };
        let Ok(raw) = BASE64.decode(sig_b64.trim().as_bytes()) else {
            continue;
        };
        if raw.len() != 4 + 8 + 64 {
            continue;
        }
        if !valid_c2sp_witness_key_id(&raw[0..4], name, vk) {
            continue;
        }
        let ts = u64::from_be_bytes(raw[4..12].try_into().unwrap());
        if ts == 0 {
            continue;
        }
        let ts_ms = ts.saturating_mul(1_000);
        if ts_ms > freshness.now_ms.saturating_add(freshness.max_future_skew_ms)
            || freshness.now_ms > ts_ms.saturating_add(freshness.max_past_age_ms)
        {
            continue;
        }
        let sig_arr: [u8; 64] = raw[12..76].try_into().unwrap();
        let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
        let msg_v1 = format!("cosignature/v1\ntime {ts}\n{body_with_nl}");
        let mut msg_legacy = body_with_nl.as_bytes().to_vec();
        msg_legacy.extend_from_slice(&ts.to_be_bytes());
        if vk.verify_strict(msg_v1.as_bytes(), &sig).is_ok()
            || vk.verify_strict(&msg_legacy, &sig).is_ok()
        {
            verified_names.insert(name.to_string());
        }
    }

    if verified_names.len() < quorum {
        return Err(AirlockError::Io(io::Error::other(format!(
            "insufficient valid KT SMT witness cosignatures: got {}, required {quorum}",
            verified_names.len()
        ))));
    }
    Ok(())
}

fn valid_c2sp_witness_key_id(kid: &[u8], name: &str, vk: &KtVerifyingKey) -> bool {
    if kid.len() != 4 {
        return false;
    }
    let pk_bytes = vk.to_bytes();
    for key_type in [0x04u8, 0x01u8] {
        let mut buf = Vec::with_capacity(name.len() + 2 + pk_bytes.len());
        buf.extend_from_slice(name.as_bytes());
        buf.push(b'\n');
        buf.push(key_type);
        buf.extend_from_slice(&pk_bytes);
        let digest = sha256_bytes(&buf);
        if digest[..4] == *kid {
            return true;
        }
    }
    false
}

/// Verifies C2SP witness cosignatures on `kt_proof.head.checkpoint` against
/// pinned witness keys, pinned log origin, and freshness window so the KT log
/// operator alone cannot forge a split-view STH or replay a cross-log checkpoint.
pub fn verify_edge_seal_kt_witness_cosignatures(
    edge_seal: &EdgeSealConfig,
    witness_pubkeys: &[(String, KtVerifyingKey)],
    quorum: usize,
    expected_origin: &str,
    freshness: KtFreshnessWindow,
) -> Result<(), AirlockError> {
    if quorum == 0 {
        return Ok(());
    }
    let expected_origin = expected_origin.trim();
    if expected_origin.is_empty() {
        return Err(AirlockError::Io(io::Error::other(
            "expected KT checkpoint origin must not be empty",
        )));
    }
    if witness_pubkeys.len() < quorum {
        return Err(AirlockError::Io(io::Error::other(
            "configured KT witness pubkeys fewer than required quorum",
        )));
    }
    let kt_val = match edge_seal {
        EdgeSealConfig::HybridPqV4 { kt_proof, .. }
        | EdgeSealConfig::RsaOaepV2 { kt_proof, .. } => kt_proof.as_ref(),
    }
    .ok_or_else(|| AirlockError::Io(io::Error::other("missing kt_proof for witness check")))?;
    let head = kt_val
        .get("head")
        .and_then(|v| v.as_object())
        .ok_or_else(|| AirlockError::Io(io::Error::other("missing head in kt_proof")))?;
    let expected_size = head
        .get("size")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| AirlockError::Io(io::Error::other("missing head.size")))?;
    let expected_root = head
        .get("root")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .ok_or_else(|| AirlockError::Io(io::Error::other("missing head.root")))?;
    let checkpoint = head
        .get("checkpoint")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            AirlockError::Io(io::Error::other(
                "missing C2SP head.checkpoint required for witness cosignature verification",
            ))
        })?;

    let (body_part, sig_part) = checkpoint
        .split_once("\n\n")
        .ok_or_else(|| AirlockError::Io(io::Error::other("malformed C2SP checkpoint note")))?;
    let body_with_nl = format!("{body_part}\n");
    let body_lines: Vec<&str> = body_part.lines().collect();
    if body_lines.len() < 3 {
        return Err(AirlockError::Io(io::Error::other(
            "incomplete C2SP checkpoint body",
        )));
    }
    let cp_origin = body_lines[0].trim();
    if cp_origin != expected_origin {
        return Err(AirlockError::Io(io::Error::other(format!(
            "C2SP checkpoint origin mismatch: got '{cp_origin}', expected '{expected_origin}'"
        ))));
    }
    let cp_size: u64 = body_lines[1]
        .trim()
        .parse()
        .map_err(|_| AirlockError::Io(io::Error::other("invalid tree size in C2SP checkpoint")))?;
    let cp_root = body_lines[2].trim();
    if cp_size != expected_size || cp_root != expected_root {
        return Err(AirlockError::Io(io::Error::other(
            "C2SP checkpoint body does not match verified KT head size/root",
        )));
    }

    let mut verified_names: HashSet<String> = HashSet::new();
    for line in sig_part.lines() {
        let Some(rest) = line.strip_prefix("\u{2014} ") else {
            continue;
        };
        let Some((name, sig_b64)) = rest.split_once(' ') else {
            continue;
        };
        let Some((_, vk)) = witness_pubkeys.iter().find(|(n, _)| n == name) else {
            continue;
        };
        let Ok(raw) = BASE64.decode(sig_b64.trim().as_bytes()) else {
            continue;
        };
        // Require timestamped C2SP cosignatures (4-byte key hash + 8-byte Unix ts + 64-byte Ed25519 sig)
        // so stale checkpoints cannot be replayed indefinitely.
        if raw.len() != 4 + 8 + 64 {
            continue;
        }
        if !valid_c2sp_witness_key_id(&raw[0..4], name, vk) {
            continue;
        }
        let ts = u64::from_be_bytes(raw[4..12].try_into().unwrap());
        if ts == 0 {
            continue;
        }
        let ts_ms = ts.saturating_mul(1_000);
        if ts_ms
            > freshness
                .now_ms
                .saturating_add(freshness.max_future_skew_ms)
        {
            continue;
        }
        if freshness.now_ms > ts_ms.saturating_add(freshness.max_past_age_ms) {
            continue;
        }
        let sig_arr: [u8; 64] = raw[12..76].try_into().unwrap();
        let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
        let msg_v1 = format!("cosignature/v1\ntime {ts}\n{body_with_nl}");
        let mut msg_legacy = body_with_nl.as_bytes().to_vec();
        msg_legacy.extend_from_slice(&ts.to_be_bytes());
        if vk.verify_strict(msg_v1.as_bytes(), &sig).is_ok()
            || vk.verify_strict(&msg_legacy, &sig).is_ok()
        {
            verified_names.insert(name.to_string());
        }
    }

    if verified_names.len() < quorum {
        return Err(AirlockError::Io(io::Error::other(format!(
            "insufficient valid KT witness cosignatures: got {}, required {quorum}",
            verified_names.len()
        ))));
    }
    Ok(())
}

pub(crate) fn parse_verify_recipient_response(
    status: u16,
    resp: &[u8],
) -> Result<RecipientVerification, AirlockError> {
    match status {
        200..=299 => {
            let v = serde_json::from_slice::<JsonValue>(resp).map_err(|e| {
                AirlockError::Io(io::Error::other(format!(
                    "verify-recipient returned invalid JSON: {e}"
                )))
            })?;
            let exists = v.get("exists").and_then(|b| b.as_bool()).ok_or_else(|| {
                AirlockError::Io(io::Error::other(
                    "verify-recipient response missing boolean 'exists'",
                ))
            })?;
            let edge_seal = if exists {
                parse_edge_seal_config(&v)?
            } else {
                None
            };
            let delivery_token = if exists {
                v.get("delivery_token")
                    .and_then(|s| s.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
            } else {
                None
            };
            let timestamp_bucket_secs = v
                .get("timestamp_bucket_secs")
                .and_then(|n| n.as_u64())
                .unwrap_or(0);
            let monarch = v.get("monarch").and_then(|b| b.as_bool()).unwrap_or(false);
            let private_storage = v
                .get("private_storage")
                .and_then(|b| b.as_bool())
                .unwrap_or(false);
            let edge_seal_required = v
                .get("edge_seal_required")
                .and_then(|b| b.as_bool())
                .unwrap_or(false);
            let top_level_kt_proof = if exists {
                v.get("kt_proof").filter(|val| !val.is_null()).cloned()
            } else {
                None
            };
            let kt_non_membership_proof = if exists {
                v.get("kt_non_membership_proof")
                    .or_else(|| v.get("smt_proof"))
                    .or_else(|| v.get("directory_proof"))
                    .filter(|val| !val.is_null())
                    .cloned()
            } else {
                None
            };
            let omr_clue_public_key = if exists {
                v.get("omr_clue_public_key_b64")
                    .and_then(|s| s.as_str())
                    .and_then(|s| BASE64.decode(s.trim().as_bytes()).ok())
                    .filter(|b| b.len() == elektrine_core::omr::OMR_CLUE_PK_BYTES)
            } else {
                None
            };
            Ok(RecipientVerification {
                exists,
                edge_seal,
                delivery_token,
                timestamp_bucket_secs,
                monarch,
                private_storage,
                edge_seal_required,
                top_level_kt_proof,
                kt_non_membership_proof,
                omr_clue_public_key,
            })
        }
        404 => Ok(RecipientVerification {
            exists: false,
            edge_seal: None,
            delivery_token: None,
            timestamp_bucket_secs: 0,
            monarch: false,
            private_storage: false,
            edge_seal_required: false,
            top_level_kt_proof: None,
            kt_non_membership_proof: None,
            omr_clue_public_key: None,
        }),
        _ => Err(AirlockError::Io(io::Error::other(format!(
            "verify-recipient returned HTTP {status}"
        )))),
    }
}

pub(crate) fn parse_smtp_auth_response(
    status: u16,
    resp: &[u8],
) -> Result<SmtpAuthResult, AirlockError> {
    match status {
        200..=299 => {
            let v = serde_json::from_slice::<JsonValue>(resp).map_err(|e| {
                AirlockError::Io(io::Error::other(format!(
                    "mta/auth returned invalid JSON: {e}"
                )))
            })?;
            match v.get("authenticated").and_then(|b| b.as_bool()) {
                Some(true) => {
                    let allowed_senders =
                        v.get("allowed_senders")
                            .and_then(|a| a.as_array())
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|item| item.as_str())
                                    .map(|s| s.trim().to_ascii_lowercase())
                                    .filter(|s| !s.is_empty())
                                    .collect::<HashSet<String>>()
                            });
                    Ok(SmtpAuthResult {
                        authenticated: true,
                        allowed_senders,
                    })
                }
                Some(false) => Ok(SmtpAuthResult {
                    authenticated: false,
                    allowed_senders: None,
                }),
                None => Err(AirlockError::Io(io::Error::other(
                    "mta/auth response missing boolean 'authenticated'",
                ))),
            }
        }
        401 | 403 => Ok(SmtpAuthResult {
            authenticated: false,
            allowed_senders: None,
        }),
        _ => Err(AirlockError::Io(io::Error::other(format!(
            "mta/auth returned HTTP {status}"
        )))),
    }
}

#[derive(Debug, Clone)]
pub struct MonarchBlindRouteTokens {
    pub domain: String,
    pub unblinded_token: [u8; 32],
    pub previous_unblinded_token: Option<[u8; 32]>,
    pub kt_target: String,
}

impl PhoenixBridgeConfig {
    pub async fn publish_ram_attestation(
        &self,
        json_body: &[u8],
    ) -> Result<(u16, Zeroizing<Vec<u8>>), AirlockError> {
        http_json_request(
            &self.https_connector,
            &self.phoenix_base_url,
            "POST",
            "/api/mta/attestation",
            &self.phoenix_api_key,
            Some(json_body),
            Duration::from_secs(10),
        )
        .await
    }

    pub async fn verify_recipient(&self, email: &str) -> Result<bool, AirlockError> {
        self.verify_recipient_with_seal(email)
            .await
            .map(|r| r.exists)
    }

    fn is_candidate_stateless_burner_local(local: &str) -> bool {
        let lower = local.trim().to_ascii_lowercase();
        let is_v1 = lower.len() == 55
            && lower
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'));
        let is_v2 = lower.starts_with("b2")
            && lower.len() >= 56
            && lower
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'));
        is_v1 || is_v2
    }

    pub(crate) fn is_candidate_stateless_burner_email(&self, email: &str) -> bool {
        let canonical = canonicalize_kt_non_burner_email(email);
        canonical
            .split_once('@')
            .map(|(local, _)| Self::is_candidate_stateless_burner_local(local))
            .unwrap_or(false)
    }

    /// Blindly evaluates `email` against Phoenix `/api/mta/blind-route` using a
    /// fresh random Ristretto255 blinding scalar and returns the deterministic
    /// unblinded lookup token(s) plus the `"monarch-blind-route:<hex>"` KT VRF
    /// verification target. Used by both `mx-1` (recipient lookup) and `mx-2`
    /// (independent Split-MX KT verification on `EnterSealedRecordData`).
    pub async fn blind_monarch_route_tokens(
        &self,
        email: &str,
    ) -> Result<Option<MonarchBlindRouteTokens>, AirlockError> {
        if !self.is_monarch_email_domain(email) {
            return Ok(None);
        }
        let canonical = canonicalize_kt_non_burner_email(email);
        let Some((local, domain)) = canonical.split_once('@') else {
            return Ok(None);
        };
        if Self::is_candidate_stateless_burner_local(local) {
            return Ok(None);
        }

        let point = elektrine_core::r255_hash_to_point("email", canonical.as_bytes());
        let mut blind_bytes = elektrine_core::sample_nonzero_r255_scalar()
            .map_err(|e| AirlockError::Io(io::Error::other(e.to_string())))?;
        let blind_scalar = elektrine_core::parse_r255_scalar_le(&blind_bytes)
            .map_err(|e| AirlockError::Io(io::Error::other(e.to_string())))?;
        zeroize_with_fence(&mut *blind_bytes);
        let blinded_pt = (point * blind_scalar).compress().to_bytes();
        let blind_body = serde_json::to_vec(&json!({
            "blinded_point": BASE64.encode(&blinded_pt),
        }))
        .map_err(|e| AirlockError::Io(io::Error::other(e.to_string())))?;

        let (blind_status, blind_resp) = http_json_request(
            &self.https_connector,
            &self.phoenix_base_url,
            "POST",
            "/api/mta/blind-route",
            &self.phoenix_api_key,
            Some(&blind_body),
            Duration::from_secs(10),
        )
        .await?;

        // Fail closed on HTTP 404 and any non-200 response: never silently
        // downgrade blind-routed Monarch recipients to plaintext lookups.
        if blind_status == 503 {
            return Err(AirlockError::Io(io::Error::other(
                "monarch blind-route oracle temporarily unavailable (503)",
            )));
        }
        if blind_status != 200 {
            return Err(AirlockError::Io(io::Error::other(format!(
                "monarch blind-route returned HTTP {blind_status}"
            ))));
        }

        let parsed: JsonValue = serde_json::from_slice(&blind_resp).map_err(|e| {
            AirlockError::Io(io::Error::other(format!(
                "invalid blind-route JSON response: {e}"
            )))
        })?;
        let eval_b64 = parsed
            .get("evaluated_point")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                AirlockError::Io(io::Error::other("missing evaluated_point in blind-route"))
            })?;
        let eval_vec = BASE64
            .decode(eval_b64.trim().as_bytes())
            .map_err(|_| AirlockError::Io(io::Error::other("invalid evaluated_point base64")))?;
        let eval_arr: [u8; 32] = eval_vec.try_into().map_err(|_| {
            AirlockError::Io(io::Error::other("evaluated_point must be 32 bytes"))
        })?;
        let eval_pt = elektrine_core::parse_r255_point(&eval_arr)
            .map_err(|e| AirlockError::Io(io::Error::other(e.to_string())))?;
        let inv = blind_scalar.invert();
        let unblinded_token = (eval_pt * inv).compress().to_bytes();

        let previous_unblinded_token = if let Some(prev_b64) = parsed
            .get("previous_evaluated_point")
            .and_then(|v| v.as_str())
            && let Ok(prev_vec) = BASE64.decode(prev_b64.trim().as_bytes())
            && let Ok(prev_arr) = <[u8; 32]>::try_from(prev_vec)
            && let Ok(prev_pt) = elektrine_core::parse_r255_point(&prev_arr)
        {
            Some((prev_pt * inv).compress().to_bytes())
        } else {
            None
        };

        let kt_target = format!("monarch-blind-route:{}", HEXLOWER.encode(&unblinded_token));
        Ok(Some(MonarchBlindRouteTokens {
            domain: domain.to_string(),
            unblinded_token,
            previous_unblinded_token,
            kt_target,
        }))
    }

    async fn try_blind_verify_monarch_recipient(
        &self,
        email: &str,
    ) -> Result<Option<(RecipientVerification, String)>, AirlockError> {
        let Some(tokens) = self.blind_monarch_route_tokens(email).await? else {
            return Ok(None);
        };

        let mut verify_obj = serde_json::Map::new();
        verify_obj.insert(
            "blinded_route_token".to_string(),
            JsonValue::String(BASE64.encode(&tokens.unblinded_token)),
        );
        verify_obj.insert("domain".to_string(), JsonValue::String(tokens.domain));

        if let Some(prev_unblinded) = tokens.previous_unblinded_token {
            verify_obj.insert(
                "previous_blinded_route_token".to_string(),
                JsonValue::String(BASE64.encode(&prev_unblinded)),
            );
        }

        let verify_body = serde_json::to_vec(&JsonValue::Object(verify_obj))
            .map_err(|e| AirlockError::Io(io::Error::other(e.to_string())))?;
        let (v_status, v_resp) = http_json_request(
            &self.https_connector,
            &self.phoenix_base_url,
            "POST",
            "/api/mta/verify-recipient",
            &self.phoenix_api_key,
            Some(&verify_body),
            Duration::from_secs(10),
        )
        .await?;

        let verified = parse_verify_recipient_response(v_status, &v_resp)?;
        Ok(Some((verified, tokens.kt_target)))
    }

    pub async fn verify_recipient_with_seal(
        &self,
        email: &str,
    ) -> Result<RecipientVerification, AirlockError> {
        let (verified, kt_verify_email) =
            if let Some((blind_ver, kt_target)) = self.try_blind_verify_monarch_recipient(email).await? {
                (blind_ver, kt_target)
            } else {
                if self.is_monarch_email_domain(email)
                    && !self.is_candidate_stateless_burner_email(email)
                {
                    return Err(AirlockError::Io(io::Error::other(
                        "plaintext verify-recipient refused for blind-routed Monarch domain",
                    )));
                }
                let body = serde_json::to_vec(&json!({ "email": email }))
                    .map_err(|e| AirlockError::Io(io::Error::other(e.to_string())))?;
                let (status, resp) = http_json_request(
                    &self.https_connector,
                    &self.phoenix_base_url,
                    "POST",
                    "/api/mta/verify-recipient",
                    &self.phoenix_api_key,
                    Some(&body),
                    Duration::from_secs(10),
                )
                .await?;
                (parse_verify_recipient_response(status, &resp)?, email.to_string())
            };
        if verified.exists && verified.edge_seal.is_none() {
            if self.must_refuse_plaintext(email, Some(&verified)) {
                return Err(AirlockError::Io(io::Error::other(
                    "plaintext delivery refused: edge_seal required for Monarch domain, flagged recipient, or KT-pinned mailbox",
                )));
            }
            if let (Some(kt_key), Some(kt_proof)) = (
                self.kt_verify_pubkey.as_ref(),
                verified.top_level_kt_proof.as_ref(),
            ) {
                let freshness = KtFreshnessWindow {
                    now_ms: current_unix_ms(),
                    max_past_age_ms: self.kt_max_sth_age_ms,
                    max_future_skew_ms: self.kt_max_future_skew_ms,
                };
                if verify_standalone_kt_proof_shows_pq_key(
                    &kt_verify_email,
                    kt_proof,
                    kt_key,
                    self.burner_master_key.as_deref().map(|k| &**k),
                    freshness,
                )? {
                    return Err(AirlockError::Io(io::Error::other(
                        "plaintext delivery refused: KT proof shows logged hybrid PQ mailbox key while preflight omitted edge_seal",
                    )));
                }
            }
            if let (Some(kt_key), Some(smt_proof)) = (
                self.kt_verify_pubkey.as_ref(),
                verified.kt_non_membership_proof.as_ref(),
            ) {
                let freshness = KtFreshnessWindow {
                    now_ms: current_unix_ms(),
                    max_past_age_ms: self.kt_max_sth_age_ms,
                    max_future_skew_ms: self.kt_max_future_skew_ms,
                };
                verify_kt_smt_non_membership_proof(
                    &kt_verify_email,
                    smt_proof,
                    None,
                    kt_key,
                    self.burner_master_key.as_deref().map(|k| &**k),
                    &self.kt_witness_pubkeys,
                    self.kt_witness_quorum,
                    &self.kt_checkpoint_origin,
                    freshness,
                    Some(&self.kt_monotonic_state),
                )?;
            }
        }
        if let (Some(kt_key), Some(edge_seal)) =
            (self.kt_verify_pubkey.as_ref(), verified.edge_seal.as_ref())
        {
            let freshness = KtFreshnessWindow {
                now_ms: current_unix_ms(),
                max_past_age_ms: self.kt_max_sth_age_ms,
                max_future_skew_ms: self.kt_max_future_skew_ms,
            };
            if self.kt_witness_quorum > 0 {
                verify_edge_seal_kt_witness_cosignatures(
                    edge_seal,
                    &self.kt_witness_pubkeys,
                    self.kt_witness_quorum,
                    &self.kt_checkpoint_origin,
                    freshness,
                )?;
            }
            verify_edge_seal_kt_proof_with_policy(
                &kt_verify_email,
                edge_seal,
                kt_key,
                self.burner_master_key.as_deref().map(|k| &**k),
                freshness,
                Some(&self.kt_monotonic_state),
            )?;
        }
        Ok(verified)
    }

    /// Queries Phoenix's `/api/v1/kt/directory-proof` endpoint for a signed
    /// 256-bit Sparse Merkle Tree inclusion/non-membership proof for `email`.
    pub async fn fetch_kt_directory_proof(&self, email: &str) -> Result<JsonValue, AirlockError> {
        let canonical = compute_kt_target_addr(email, self.burner_master_key.as_deref().map(|k| &**k));
        let mut encoded = String::with_capacity(canonical.len() * 3);
        for b in canonical.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                encoded.push(b as char);
            } else {
                encoded.push_str(&format!("%{:02X}", b));
            }
        }
        let path = format!("/api/v1/kt/directory-proof?address={encoded}");
        let (status, resp) = http_json_request(
            &self.https_connector,
            &self.phoenix_base_url,
            "GET",
            &path,
            &self.phoenix_api_key,
            None,
            Duration::from_secs(10),
        )
        .await?;
        if status != 200 {
            return Err(AirlockError::Io(io::Error::other(format!(
                "KT directory-proof returned HTTP {status}"
            ))));
        }
        serde_json::from_slice::<JsonValue>(&resp).map_err(|e| {
            AirlockError::Io(io::Error::other(format!(
                "invalid KT directory-proof JSON: {e}"
            )))
        })
    }

    /// Fail-closed cryptographic verification required before `OpenPlaintextFallback`
    /// releases `client_app_key_b`: verifies a signed (and witnessed when quorum > 0)
    /// Key Transparency SMT non-membership proof confirming `email` has NO logged
    /// Hybrid PQ-KEM key in Key Transparency.
    pub async fn verify_plaintext_fallback_kt_non_membership(
        &self,
        email: &str,
        ver: &RecipientVerification,
        supplied_smt_proof: Option<&JsonValue>,
        fallback_kt_key: Option<&KtVerifyingKey>,
        require_kt: bool,
    ) -> Result<(), AirlockError> {
        if !ver.exists {
            return Err(AirlockError::Io(io::Error::other(
                "plaintext fallback refused: unknown recipient",
            )));
        }
        if matches!(ver.edge_seal, Some(EdgeSealConfig::HybridPqV4 { .. })) {
            return Err(AirlockError::Io(io::Error::other(
                "plaintext fallback refused: recipient has HybridPqV4 key",
            )));
        }
        if ver.edge_seal.is_none() && self.must_refuse_plaintext(email, Some(ver)) {
            return Err(AirlockError::Io(io::Error::other(
                "plaintext fallback refused: edge_seal required for recipient",
            )));
        }
        let kt_key = self.kt_verify_pubkey.as_ref().or(fallback_kt_key);
        let Some(kt_key) = kt_key else {
            if require_kt {
                return Err(AirlockError::Io(io::Error::other(
                    "plaintext fallback failed closed: KT verification required but no KT verifying key configured",
                )));
            }
            return Ok(());
        };

        let fetched_proof;
        let smt_proof = if let Some(p) = ver.kt_non_membership_proof.as_ref() {
            p
        } else if let Some(p) = supplied_smt_proof {
            p
        } else {
            fetched_proof = self.fetch_kt_directory_proof(email).await.map_err(|e| {
                AirlockError::Io(io::Error::other(format!(
                    "plaintext fallback failed closed: missing verified KT SMT non-membership proof ({e})"
                )))
            })?;
            &fetched_proof
        };

        let freshness = KtFreshnessWindow {
            now_ms: current_unix_ms(),
            max_past_age_ms: self.kt_max_sth_age_ms,
            max_future_skew_ms: self.kt_max_future_skew_ms,
        };
        verify_kt_smt_non_membership_proof(
            email,
            smt_proof,
            ver.edge_seal.as_ref(),
            kt_key,
            self.burner_master_key.as_deref().map(|k| &**k),
            &self.kt_witness_pubkeys,
            self.kt_witness_quorum,
            &self.kt_checkpoint_origin,
            freshness,
            Some(&self.kt_monotonic_state),
        )
    }

    pub async fn verify_smtp_auth(
        &self,
        username: &str,
        password: &str,
        client_ip: IpAddr,
    ) -> Result<SmtpAuthResult, AirlockError> {
        let body = Zeroizing::new(
            serde_json::to_vec(&json!({
                "username": username,
                "password": password,
                "client_ip": client_ip.to_string(),
            }))
            .map_err(|e| AirlockError::Io(io::Error::other(e.to_string())))?,
        );
        let (status, resp) = http_json_request(
            &self.https_connector,
            &self.phoenix_base_url,
            "POST",
            "/api/mta/auth",
            &self.phoenix_api_key,
            Some(&body),
            Duration::from_secs(10),
        )
        .await?;

        parse_smtp_auth_response(status, &resp)
    }

    pub async fn authenticate_user(
        &self,
        username: &str,
        password: &str,
        client_ip: IpAddr,
    ) -> Result<SmtpAuthResult, AirlockError> {
        self.verify_smtp_auth(username, password, client_ip).await
    }

    pub async fn hosted_domains_snapshot(&self, verified_rcpts: &[String]) -> HashSet<String> {
        let mut set = self.primary_domains.clone();
        let needs_fetch = {
            let guard = self.cached_domains.read().await;
            if let Some((fetched_at, ref cached)) = *guard
                && fetched_at.elapsed() < Duration::from_secs(60)
            {
                set.extend(cached.iter().cloned());
                false
            } else {
                true
            }
        };

        if needs_fetch
            && let Ok((200, resp)) = http_json_request(
                &self.https_connector,
                &self.phoenix_base_url,
                "GET",
                "/api/mta/domains",
                &self.phoenix_api_key,
                None,
                Duration::from_secs(5),
            )
            .await
            && let Ok(val) = serde_json::from_slice::<JsonValue>(&resp)
            && let Some(arr) = val.get("domains").and_then(|d| d.as_array())
        {
            let mut fetched = self.primary_domains.clone();
            for item in arr {
                if let Some(s) = item.as_str() {
                    let dom = s.trim().to_ascii_lowercase();
                    if !dom.is_empty() {
                        fetched.insert(dom.clone());
                        set.insert(dom);
                    }
                }
            }
            let mut w = self.cached_domains.write().await;
            *w = Some((Instant::now(), fetched));
        }

        for rcpt in verified_rcpts {
            if let Some((_, dom)) = rcpt.rsplit_once('@') {
                let clean = dom.trim().to_ascii_lowercase();
                if !clean.is_empty() {
                    set.insert(clean);
                }
            }
        }
        set
    }

    pub async fn is_hosted_domain(&self, domain: &str) -> bool {
        let lower = domain.trim().to_ascii_lowercase();
        if self.primary_domains.contains(&lower) {
            return true;
        }
        {
            let guard = self.cached_domains.read().await;
            if let Some((fetched_at, ref set)) = *guard
                && fetched_at.elapsed() < Duration::from_secs(60)
            {
                return set.contains(&lower);
            }
        }
        if let Ok((200, resp)) = http_json_request(
            &self.https_connector,
            &self.phoenix_base_url,
            "GET",
            "/api/mta/domains",
            &self.phoenix_api_key,
            None,
            Duration::from_secs(5),
        )
        .await
            && let Ok(val) = serde_json::from_slice::<JsonValue>(&resp)
            && let Some(arr) = val.get("domains").and_then(|d| d.as_array())
        {
            let mut set = self.primary_domains.clone();
            for item in arr {
                if let Some(s) = item.as_str() {
                    set.insert(s.trim().to_ascii_lowercase());
                }
            }
            let found = set.contains(&lower);
            let mut w = self.cached_domains.write().await;
            *w = Some((Instant::now(), set));
            return found;
        }
        false
    }

    pub async fn post_inbound_webhook(
        &self,
        payload_bytes: &[u8],
    ) -> Result<WebhookDeliveryOutcome, AirlockError> {
        let (status, _) = http_json_request(
            &self.https_connector,
            &self.phoenix_base_url,
            "POST",
            "/api/mta/inbound",
            &self.phoenix_api_key,
            Some(payload_bytes),
            Duration::from_secs(30),
        )
        .await?;

        match status {
            200..=299 => Ok(WebhookDeliveryOutcome::Accepted250),
            429 | 500..=599 => Ok(WebhookDeliveryOutcome::TempDefer451),
            _ => Ok(WebhookDeliveryOutcome::PermReject550),
        }
    }

    pub async fn post_monarch_ghost_deliver(
        &self,
        payload_bytes: &[u8],
    ) -> Result<WebhookDeliveryOutcome, AirlockError> {
        let (status, _) = http_json_request(
            &self.https_connector,
            &self.phoenix_base_url,
            "POST",
            "/api/mta/monarch-ghost-deliver",
            &self.phoenix_api_key,
            Some(payload_bytes),
            Duration::from_secs(30),
        )
        .await?;

        match status {
            200..=299 => Ok(WebhookDeliveryOutcome::Accepted250),
            429 | 500..=599 => Ok(WebhookDeliveryOutcome::TempDefer451),
            _ => Ok(WebhookDeliveryOutcome::PermReject550),
        }
    }

    pub async fn relay_authenticated_outbound(
        &self,
        mail_from: &str,
        rcpts: &[String],
        raw_mime: &[u8],
    ) -> Result<(), AirlockError> {
        let (Some(url), Some(key)) = (&self.outbound_http_url, &self.outbound_api_key) else {
            return Err(AirlockError::Io(io::Error::other(
                "outbound relay URL not configured",
            )));
        };
        let mut raw_b64 = BASE64.encode(raw_mime);
        let body = Zeroizing::new(
            serde_json::to_vec(&json!({
                "raw_base64": raw_b64,
                "from": mail_from,
                "to": rcpts,
            }))
            .map_err(|e| AirlockError::Io(io::Error::other(e.to_string())))?,
        );
        zeroize_with_fence(&mut raw_b64);

        let (status, _) = http_json_request_with_hmac_mode(
            &self.https_connector,
            url,
            "POST",
            "/api/v1/send",
            key,
            Some(&body),
            Duration::from_secs(45),
            HmacBodyMode::Sha256Hex,
        )
        .await?;

        if (200..300).contains(&status) {
            Ok(())
        } else {
            Err(AirlockError::Io(io::Error::other(format!(
                "outbound HTTP relay returned {status}"
            ))))
        }
    }
}

#[cfg(test)]
mod tests;
