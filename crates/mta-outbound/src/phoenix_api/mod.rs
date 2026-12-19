use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering, compiler_fence};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305,
    aead::{Aead, Payload},
};
use data_encoding::{BASE64, BASE64_MIME, HEXLOWER, HEXUPPER};
use elektrine_core::{
    OUTBOUND_XWING_SEAL_KEY_ALG, OutboundEphemeralSealKey, OutboundSealedRecipientBytes,
    OutboundXWingSealedRecipientBytes, XWING_CIPHERTEXT_LEN, hkdf_sha256_derive_32,
    zeroize_with_fence,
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
use monarch::http::{
    ControlPeerKind, HmacReplayVerifier, hmac_sha256_bytes, is_monarch_control_path,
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
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{Mutex, RwLock, Semaphore};
use tokio_rustls::TlsConnector;
use zeroize::{Zeroize, Zeroizing};

pub use crate::tls_dane::is_public_routable_smtp_ip;
use crate::tls_dane::{
    DispatcherError, MAX_RAM_DEFERRAL_RETRIES, MAX_RAM_RING_BYTES, MAX_RAM_RING_CAPACITY,
    RsaSigningKeyRef, build_dot_stuffed_smtp_data, format_rfc5322_utc_at_secs,
    format_rfc5322_utc_now, is_dns_record_absent, is_dns_record_absent_dnssec_proven,
    strip_jpeg_exif_in_ram, verify_dane_tlsa_server_cert,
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

const RAM_RING_HKDF_SALT: &[u8] = b"elektrine-mta-ram-ring-salt-v1";
const RAM_RING_MIME_AAD: &[u8] = b"ram-ring:mime:v1";
const RAM_RING_ENVELOPE_AAD: &[u8] = b"ram-ring:envelope:v1";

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
}

pub struct LoadedDomainDkim {
    pub domain: String,
    pub selector: String,
    rsa_key: std::sync::RwLock<Option<RsaKey<MailSha256>>>,
    pub public_key_pem: String,
    pub dns_txt_value: String,
}

impl LoadedDomainDkim {
    pub(crate) fn new(
        domain: String,
        selector: String,
        rsa_key: RsaKey<MailSha256>,
        public_key_pem: String,
        dns_txt_value: String,
    ) -> Self {
        Self {
            domain,
            selector,
            rsa_key: std::sync::RwLock::new(Some(rsa_key)),
            public_key_pem,
            dns_txt_value,
        }
    }

    /// Explicitly removes and drops the in-RAM RSA private signing key so
    /// `rsa::PrivateKey::drop` (`ZeroizeOnDrop`) wipes `d`, primes, and CRT
    /// precomputed factors immediately upon key rotation or domain deletion.
    pub fn zeroize_private_key(&self) {
        let taken = {
            let mut guard = self.rsa_key.write().unwrap_or_else(|e| e.into_inner());
            guard.take()
        };
        drop(taken);
        compiler_fence(Ordering::SeqCst);
    }

    pub fn is_zeroized(&self) -> bool {
        let guard = self.rsa_key.read().unwrap_or_else(|e| e.into_inner());
        guard.is_none()
    }

    pub fn sign_dkim_header(&self, headers: &[&str], mime: &[u8]) -> Result<String, String> {
        let guard = self
            .rsa_key
            .read()
            .map_err(|_| "DKIM key lock poisoned".to_string())?;
        let Some(ref key) = *guard else {
            return Err("DKIM signing key has been rotated and zeroized".to_string());
        };
        DkimSigner::from_key(RsaSigningKeyRef(key))
            .domain(&self.domain)
            .selector(&self.selector)
            .headers(headers.iter().copied())
            .sign(mime)
            .map(|sig| sig.to_header())
            .map_err(|e| format!("DKIM signing failed: {e}"))
    }
}

impl Drop for LoadedDomainDkim {
    fn drop(&mut self) {
        self.zeroize_private_key();
    }
}

/// Shared encrypted MIME payload stored in the in-RAM deferral ring so a
/// multi-recipient email is encrypted and held in `mlockall` RAM only once
/// (HIGH-5) and zeroized on final `Arc` drop.
pub(crate) struct EncryptedDeferredMime {
    pub(crate) blob_id: u64,
    pub(crate) nonce: [u8; 24],
    pub(crate) ciphertext: Vec<u8>,
}

impl Zeroize for EncryptedDeferredMime {
    fn zeroize(&mut self) {
        zeroize_with_fence(&mut self.nonce);
        zeroize_with_fence(&mut self.ciphertext);
    }
}

impl Drop for EncryptedDeferredMime {
    fn drop(&mut self) {
        self.zeroize();
        compiler_fence(Ordering::SeqCst);
    }
}

#[derive(Default, Clone, Serialize, Deserialize)]
pub(crate) struct DeferredItemMeta {
    #[serde(default)]
    pub(crate) message_id: Option<String>,
    #[serde(default)]
    pub(crate) trace_id: Option<String>,
    #[serde(default)]
    pub(crate) require_dkim: bool,
    #[serde(default)]
    pub(crate) is_cover: bool,
}

impl Zeroize for DeferredItemMeta {
    fn zeroize(&mut self) {
        if let Some(ref mut id) = self.message_id {
            zeroize_with_fence(id);
        }
        if let Some(ref mut trace) = self.trace_id {
            zeroize_with_fence(trace);
        }
        self.message_id = None;
        self.trace_id = None;
        self.require_dkim = false;
        self.is_cover = false;
    }
}

#[derive(Serialize, Deserialize, Zeroize)]
pub(crate) struct DeferredEnvelopePlain {
    pub(crate) mail_from: String,
    pub(crate) rcpt_to: String,
    pub(crate) sign_domain: String,
    #[serde(default)]
    pub(crate) meta: DeferredItemMeta,
}

/// Encrypted RAM deferral entry (HIGH-5 + MED-1 + MED-12).
///
/// Only non-identifying scheduling metadata (`due_at`, `attempt`,
/// `needs_dkim_sign`, and an opaque keyed `domain_tag`) lives in plaintext RAM.
/// `mail_from`, `rcpt_to`, `sign_domain`, and the MIME body are all AEAD-encrypted
/// under the boot-ephemeral `ring_key`.
pub(crate) struct EncryptedHttpDeferredItem {
    pub(crate) due_at: Instant,
    pub(crate) attempt: u8,
    pub(crate) needs_dkim_sign: bool,
    pub(crate) domain_tag: [u8; 16],
    pub(crate) envelope_nonce: [u8; 24],
    pub(crate) envelope_ciphertext: Vec<u8>,
    pub(crate) shared_mime: Arc<EncryptedDeferredMime>,
}

impl Zeroize for EncryptedHttpDeferredItem {
    fn zeroize(&mut self) {
        zeroize_with_fence(&mut self.domain_tag);
        zeroize_with_fence(&mut self.envelope_nonce);
        zeroize_with_fence(&mut self.envelope_ciphertext);
    }
}

impl Drop for EncryptedHttpDeferredItem {
    fn drop(&mut self) {
        self.zeroize();
        compiler_fence(Ordering::SeqCst);
    }
}

pub(crate) struct PoppedDeferredItem {
    pub(crate) mail_from: String,
    pub(crate) rcpt_to: String,
    pub(crate) sign_domain: String,
    pub(crate) mime_bytes: Zeroizing<Vec<u8>>,
    pub(crate) attempt: u8,
    pub(crate) needs_dkim_sign: bool,
    pub(crate) domain_tag: [u8; 16],
    pub(crate) meta: DeferredItemMeta,
}

impl Zeroize for PoppedDeferredItem {
    fn zeroize(&mut self) {
        zeroize_with_fence(&mut self.mail_from);
        zeroize_with_fence(&mut self.rcpt_to);
        zeroize_with_fence(&mut self.sign_domain);
        zeroize_with_fence(&mut *self.mime_bytes);
        zeroize_with_fence(&mut self.domain_tag);
        self.meta.zeroize();
    }
}

impl Drop for PoppedDeferredItem {
    fn drop(&mut self) {
        self.zeroize();
        compiler_fence(Ordering::SeqCst);
    }
}

pub(crate) struct HttpRamDeferralRing {
    pub(crate) mime_key: Zeroizing<[u8; 32]>,
    pub(crate) envelope_key: Zeroizing<[u8; 32]>,
    pub(crate) tag_key: Zeroizing<[u8; 32]>,
    pub(crate) items: VecDeque<EncryptedHttpDeferredItem>,
    pub(crate) max_ring_bytes: usize,
    pub(crate) total_envelope_bytes: usize,
    pub(crate) total_blob_bytes: usize,
    pub(crate) blob_refs: HashMap<u64, (usize, usize)>,
    pub(crate) next_blob_id: u64,
}

impl HttpRamDeferralRing {
    pub(crate) fn new() -> Result<Self, io::Error> {
        Self::with_max_bytes(MAX_RAM_RING_BYTES)
    }

    pub(crate) fn with_max_bytes(max_ring_bytes: usize) -> Result<Self, io::Error> {
        let mut root_key = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *root_key)
            .map_err(|_| io::Error::other("OS CSPRNG unavailable for RAM deferral ring"))?;
        let mime_key = hkdf_sha256_derive_32(
            Some(RAM_RING_HKDF_SALT),
            &*root_key,
            b"ram-ring:mime-key:v1",
        );
        let envelope_key = hkdf_sha256_derive_32(
            Some(RAM_RING_HKDF_SALT),
            &*root_key,
            b"ram-ring:envelope-key:v1",
        );
        let tag_key =
            hkdf_sha256_derive_32(Some(RAM_RING_HKDF_SALT), &*root_key, b"ram-ring:tag-key:v1");
        zeroize_with_fence(&mut *root_key);
        Ok(Self {
            mime_key,
            envelope_key,
            tag_key,
            items: VecDeque::new(),
            max_ring_bytes,
            total_envelope_bytes: 0,
            total_blob_bytes: 0,
            blob_refs: HashMap::new(),
            next_blob_id: 0,
        })
    }

    pub(crate) fn total_bytes(&self) -> usize {
        self.total_envelope_bytes
            .saturating_add(self.total_blob_bytes)
    }

    pub(crate) fn compute_domain_tag(&self, rcpt_to: &str) -> [u8; 16] {
        let domain = extract_email_domain(rcpt_to).unwrap_or_default();
        let mac = hmac_sha256_bytes(&*self.tag_key, domain.as_bytes());
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&mac[..16]);
        tag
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

    pub(crate) fn encrypt_shared_mime(
        &mut self,
        mime: &[u8],
    ) -> Result<Arc<EncryptedDeferredMime>, io::Error> {
        let estimated_ct_len = mime.len().saturating_add(16);
        if self.total_bytes().saturating_add(estimated_ct_len) > self.max_ring_bytes {
            return Err(io::Error::other("RAM deferral ring byte budget exceeded"));
        }
        let mut nonce = [0u8; 24];
        getrandom::fill(&mut nonce).map_err(|_| io::Error::other("CSPRNG failure"))?;
        let cipher = XChaCha20Poly1305::new((&*self.mime_key).into());
        let ciphertext = cipher
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: mime,
                    aad: RAM_RING_MIME_AAD,
                },
            )
            .map_err(|_| io::Error::other("RAM ring AEAD seal failed"))?;
        self.next_blob_id = self.next_blob_id.wrapping_add(1);
        Ok(Arc::new(EncryptedDeferredMime {
            blob_id: self.next_blob_id,
            nonce,
            ciphertext,
        }))
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn push_with_shared_mime(
        &mut self,
        mail_from: String,
        rcpt_to: String,
        sign_domain: String,
        shared_mime: Arc<EncryptedDeferredMime>,
        attempt: u8,
        delay: Duration,
        needs_dkim_sign: bool,
    ) -> Result<(), io::Error> {
        self.push_with_shared_mime_meta(
            mail_from,
            rcpt_to,
            sign_domain,
            shared_mime,
            attempt,
            delay,
            needs_dkim_sign,
            DeferredItemMeta::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn push_with_shared_mime_meta(
        &mut self,
        mail_from: String,
        rcpt_to: String,
        sign_domain: String,
        shared_mime: Arc<EncryptedDeferredMime>,
        attempt: u8,
        delay: Duration,
        needs_dkim_sign: bool,
        meta: DeferredItemMeta,
    ) -> Result<(), io::Error> {
        if self.items.len() >= MAX_RAM_RING_CAPACITY {
            return Err(io::Error::other("RAM deferral ring at capacity"));
        }
        let domain_tag = self.compute_domain_tag(&rcpt_to);
        let mut env_plain = DeferredEnvelopePlain {
            mail_from,
            rcpt_to,
            sign_domain,
            meta,
        };
        let mut env_json = Zeroizing::new(
            serde_json::to_vec(&env_plain)
                .map_err(|_| io::Error::other("RAM ring envelope serialization failed"))?,
        );
        env_plain.zeroize();

        let mut env_nonce = [0u8; 24];
        getrandom::fill(&mut env_nonce).map_err(|_| io::Error::other("CSPRNG failure"))?;
        let cipher = XChaCha20Poly1305::new((&*self.envelope_key).into());
        let envelope_ciphertext = cipher
            .encrypt(
                (&env_nonce).into(),
                Payload {
                    msg: env_json.as_slice(),
                    aad: RAM_RING_ENVELOPE_AAD,
                },
            )
            .map_err(|_| io::Error::other("RAM ring envelope AEAD seal failed"))?;
        zeroize_with_fence(&mut *env_json);

        let added_blob_bytes = if self.blob_refs.contains_key(&shared_mime.blob_id) {
            0
        } else {
            shared_mime.ciphertext.len()
        };
        let added_env_bytes = envelope_ciphertext.len();
        if self
            .total_bytes()
            .saturating_add(added_blob_bytes)
            .saturating_add(added_env_bytes)
            > self.max_ring_bytes
        {
            return Err(io::Error::other("RAM deferral ring byte budget exceeded"));
        }

        let blob_id = shared_mime.blob_id;
        let blob_len = shared_mime.ciphertext.len();
        self.blob_refs
            .entry(blob_id)
            .and_modify(|(_, count)| *count += 1)
            .or_insert((blob_len, 1));
        self.total_blob_bytes = self.total_blob_bytes.saturating_add(added_blob_bytes);
        self.total_envelope_bytes = self.total_envelope_bytes.saturating_add(added_env_bytes);

        self.items.push_back(EncryptedHttpDeferredItem {
            due_at: Instant::now() + delay,
            attempt,
            needs_dkim_sign,
            domain_tag,
            envelope_nonce: env_nonce,
            envelope_ciphertext,
            shared_mime,
        });
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn push_with_meta(
        &mut self,
        mail_from: String,
        rcpt_to: String,
        sign_domain: String,
        mime: &[u8],
        attempt: u8,
        needs_dkim_sign: bool,
        meta: DeferredItemMeta,
    ) -> Result<(), io::Error> {
        let delay = Self::delay_for_attempt(attempt);
        let shared_mime = self.encrypt_shared_mime(mime)?;
        self.push_with_shared_mime_meta(
            mail_from,
            rcpt_to,
            sign_domain,
            shared_mime,
            attempt,
            delay,
            needs_dkim_sign,
            meta,
        )
    }

    pub(crate) fn decrypt_item_for_inspection(
        &self,
        item: &EncryptedHttpDeferredItem,
    ) -> Option<(DeferredEnvelopePlain, Zeroizing<Vec<u8>>)> {
        let env_cipher = XChaCha20Poly1305::new((&*self.envelope_key).into());
        let mut env_bytes = Zeroizing::new(
            env_cipher
                .decrypt(
                    (&item.envelope_nonce).into(),
                    Payload {
                        msg: item.envelope_ciphertext.as_slice(),
                        aad: RAM_RING_ENVELOPE_AAD,
                    },
                )
                .ok()?,
        );
        let env: DeferredEnvelopePlain = serde_json::from_slice(&env_bytes).ok()?;
        zeroize_with_fence(&mut *env_bytes);
        let mime_cipher = XChaCha20Poly1305::new((&*self.mime_key).into());
        let mime = mime_cipher
            .decrypt(
                (&item.shared_mime.nonce).into(),
                Payload {
                    msg: item.shared_mime.ciphertext.as_slice(),
                    aad: RAM_RING_MIME_AAD,
                },
            )
            .ok()?;
        Some((env, Zeroizing::new(mime)))
    }

    pub(crate) fn pop_due_eligible(
        &mut self,
        domain_inflight: &HashMap<[u8; 16], usize>,
        max_per_domain: usize,
    ) -> Option<PoppedDeferredItem> {
        let now = Instant::now();
        let eligible_indices: Vec<usize> = self
            .items
            .iter()
            .enumerate()
            .filter_map(|(i, item)| {
                if item.due_at <= now
                    && domain_inflight.get(&item.domain_tag).copied().unwrap_or(0) < max_per_domain
                {
                    Some(i)
                } else {
                    None
                }
            })
            .collect();
        if eligible_indices.is_empty() {
            return None;
        }
        let chosen_pos = if eligible_indices.len() == 1 {
            0
        } else {
            let mut rnd = [0u8; 8];
            if getrandom::fill(&mut rnd).is_ok() {
                (u64::from_le_bytes(rnd) as usize) % eligible_indices.len()
            } else {
                0
            }
        };
        let idx = eligible_indices[chosen_pos];
        let mut entry = self.items.remove(idx)?;
        self.total_envelope_bytes = self
            .total_envelope_bytes
            .saturating_sub(entry.envelope_ciphertext.len());
        let blob_id = entry.shared_mime.blob_id;
        if let Some((blob_len, count)) = self.blob_refs.get_mut(&blob_id) {
            if *count <= 1 {
                let len = *blob_len;
                self.blob_refs.remove(&blob_id);
                self.total_blob_bytes = self.total_blob_bytes.saturating_sub(len);
            } else {
                *count -= 1;
            }
        }

        let Some((mut env, mime_bytes)) = self.decrypt_item_for_inspection(&entry) else {
            entry.zeroize();
            return None;
        };
        let mail_from = std::mem::take(&mut env.mail_from);
        let rcpt_to = std::mem::take(&mut env.rcpt_to);
        let sign_domain = std::mem::take(&mut env.sign_domain);
        let meta = std::mem::take(&mut env.meta);
        env.zeroize();
        let attempt = entry.attempt;
        let needs_dkim_sign = entry.needs_dkim_sign;
        let domain_tag = entry.domain_tag;
        entry.zeroize();
        Some(PoppedDeferredItem {
            mail_from,
            rcpt_to,
            sign_domain,
            mime_bytes,
            attempt,
            needs_dkim_sign,
            domain_tag,
            meta,
        })
    }

    #[cfg(test)]
    pub(crate) fn pop_due(&mut self) -> Option<PoppedDeferredItem> {
        let empty = HashMap::new();
        self.pop_due_eligible(&empty, usize::MAX)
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

#[derive(Clone)]
pub(crate) struct PhoenixWebhookConfig {
    pub(crate) endpoint_url: String,
    pub(crate) api_key: Zeroizing<String>,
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
    default_dkim_selector: String,
    dkim_keys: RwLock<HashMap<String, Arc<LoadedDomainDkim>>>,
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
    seal_key: Arc<OutboundEphemeralSealKey>,
    pub attestation_identity: Arc<crate::attestation::OutboundAttestationIdentity>,
    pub monarch: MonarchOracleState,
    pub oracle_only: bool,
    stealth_cover: StealthCoverConfig,
    stealth_cover_last_enqueued: Mutex<Option<Instant>>,
    sealed_envelope_replay_cache:
        std::sync::Mutex<(std::collections::HashSet<String>, std::collections::VecDeque<String>)>,
    phoenix_webhook: std::sync::RwLock<Option<PhoenixWebhookConfig>>,
}

#[derive(Debug, Clone)]
pub(crate) struct StealthCoverConfig {
    pub(crate) interval_secs: u64,
    pub(crate) sink_addr: Option<String>,
    pub(crate) from_addr: String,
    pub(crate) target_bucket_bytes: usize,
}

impl StealthCoverConfig {
    pub(crate) fn from_env(primary_domain: &str) -> Self {
        let interval_secs = std::env::var("STEALTH_COVER_INTERVAL_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(|v| if v == 0 { 0 } else { v.clamp(60, 3600) })
            .unwrap_or(0);
        let sink_addr = std::env::var("STEALTH_COVER_SINK_ADDR")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty() && v.contains('@'));
        let from_addr = std::env::var("STEALTH_COVER_FROM_ADDR")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty() && v.contains('@'))
            .unwrap_or_else(|| format!("cover@{primary_domain}"));
        Self {
            interval_secs,
            sink_addr,
            from_addr,
            target_bucket_bytes: 8192,
        }
    }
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MxLookupOutcome {
    Hosts {
        hosts: Vec<(u16, String)>,
        authenticated: bool,
    },
    /// RFC 7505 Null MX (`0 .`): domain explicitly accepts no mail.
    NullMx,
}

pub(crate) fn extract_mx_lookup_outcome(
    answers: &[Record],
    ad_bit: bool,
    local_dnssec_validated: bool,
    trust_upstream_ad: bool,
) -> MxLookupOutcome {
    let mut hosts = Vec::new();
    let mut all_mx_secure = true;
    let mut saw_null_mx = false;
    for r in answers {
        if let RData::MX(mx) = &r.data {
            let exch = mx.exchange.to_utf8().trim_end_matches('.').to_string();
            if mx.exchange.is_root() || exch.is_empty() {
                if mx.preference == 0 {
                    saw_null_mx = true;
                }
                continue;
            }
            if r.proof != Proof::Secure {
                all_mx_secure = false;
            }
            hosts.push((mx.preference, exch));
        }
    }
    if saw_null_mx && hosts.is_empty() {
        return MxLookupOutcome::NullMx;
    }
    let authenticated = if local_dnssec_validated {
        !hosts.is_empty() && all_mx_secure
    } else {
        trust_upstream_ad && ad_bit && !hosts.is_empty()
    };
    MxLookupOutcome::Hosts {
        hosts,
        authenticated,
    }
}

#[cfg(test)]
pub(crate) fn extract_mx_hosts_and_dnssec_auth(
    answers: &[Record],
    ad_bit: bool,
    local_dnssec_validated: bool,
    trust_upstream_ad: bool,
) -> (Vec<(u16, String)>, bool) {
    match extract_mx_lookup_outcome(answers, ad_bit, local_dnssec_validated, trust_upstream_ad) {
        MxLookupOutcome::Hosts {
            hosts,
            authenticated,
        } => (hosts, authenticated),
        MxLookupOutcome::NullMx => (Vec::new(), false),
    }
}

pub(crate) fn resolve_seal_key_from_seed_env(
    raw_seed_hex: Option<&str>,
) -> Result<OutboundEphemeralSealKey, DispatcherError> {
    let Some(raw) = raw_seed_hex else {
        return OutboundEphemeralSealKey::generate().map_err(DispatcherError::Crypto);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return OutboundEphemeralSealKey::generate().map_err(DispatcherError::Crypto);
    }
    // LOW-7: Fail closed when MTA_IDENTITY_ED25519_SEED_HEX is explicitly set
    // but malformed, rather than silently generating a random identity key.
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
    OutboundEphemeralSealKey::generate_with_identity_seed(Zeroizing::new(seed_arr))
        .map_err(DispatcherError::Crypto)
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
    Delivered {
        message_id: String,
        content_sha256: Option<String>,
    },
    DeferredInRam {
        message_id: String,
        content_sha256: Option<String>,
        stealth_window_ms: Option<u64>,
    },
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
        for &addr in &server_addrs {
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

        let dkim_seal_key = resolve_dkim_seal_key_from_env();
        let mut initial_keys = HashMap::new();
        if !monarch.oracle_only {
            for legacy_dir in &cfg.legacy_dkim_dirs {
                load_dkim_directory(
                    legacy_dir,
                    &cfg.primary_domain,
                    &cfg.default_dkim_selector,
                    dkim_seal_key.as_deref(),
                    &mut initial_keys,
                );
            }
            if let Some(ref writable_dir) = cfg.dkim_dir {
                load_dkim_directory(
                    writable_dir,
                    &cfg.primary_domain,
                    &cfg.default_dkim_selector,
                    dkim_seal_key.as_deref(),
                    &mut initial_keys,
                );
            }
        }

        let seed_env = std::env::var("MTA_IDENTITY_ED25519_SEED_HEX").ok();
        let seal_key = resolve_seal_key_from_seed_env(seed_env.as_deref())?;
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

        let srv = Arc::new(Self {
            mx_hostname: cfg.mx_hostname,
            primary_domain: cfg.primary_domain.to_ascii_lowercase(),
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
            default_dkim_selector: cfg.default_dkim_selector,
            dkim_keys: RwLock::new(initial_keys),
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
            seal_key: Arc::new(seal_key),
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
            "bundle_signature": BASE64.encode(self.seal_key.bundle_signature_bytes()),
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

    pub fn has_dkim_seal_key(&self) -> bool {
        self.dkim_seal_key.is_some()
    }

    pub fn with_dkim_seal_key(self: Arc<Self>, key: [u8; 32]) -> Arc<Self> {
        let mut inner = Arc::try_unwrap(self)
            .unwrap_or_else(|_| panic!("with_dkim_seal_key requires unique Arc"));
        inner.dkim_seal_key = Some(Zeroizing::new(key));
        Arc::new(inner)
    }

    pub fn with_dedicated_mode(self: Arc<Self>, dedicated: bool) -> Arc<Self> {
        let mut inner = Arc::try_unwrap(self)
            .unwrap_or_else(|_| panic!("with_dedicated_mode requires unique Arc"));
        inner.dedicated_mode = dedicated;
        Arc::new(inner)
    }

    /// Generates an RSA-2048 DKIM signing keypair strictly inside enclave RAM,
    /// seals it at rest under `dkim_seal_key` (if configured), loads it into
    /// memory, and returns only the loaded public metadata. The private key
    /// never leaves `mta-outbound` and is zeroized immediately after sealing.
    pub async fn generate_enclave_dkim_domain(
        &self,
        domain: &str,
        selector: Option<&str>,
    ) -> Result<Arc<LoadedDomainDkim>, DkimDomainError> {
        use rsa::pkcs1::EncodeRsaPrivateKey as _;

        let clean_domain = sanitize_domain_name(domain).map_err(DkimDomainError::Invalid)?;
        let raw_sel = selector
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(self.default_dkim_selector.as_str());
        let clean_selector = sanitize_selector_name(raw_sel).map_err(DkimDomainError::Invalid)?;

        let pem_zeroized = tokio::task::spawn_blocking(move || -> Result<Zeroizing<String>, String> {
            let (rsa_sk, _spki_pem) = elektrine_core::edge_seal::generate_rsa_2048_spki_keypair()
                .map_err(|_| "RSA-2048 DKIM key generation failed".to_string())?;
            let pem = rsa_sk
                .to_pkcs1_pem(rsa::pkcs1::LineEnding::LF)
                .map_err(|e| format!("DKIM PKCS#1 PEM encode failed: {e}"))?;
            Ok(Zeroizing::new(pem.as_str().to_string()))
        })
        .await
        .map_err(|e| DkimDomainError::Invalid(format!("DKIM keygen task failed: {e}")))?
        .map_err(DkimDomainError::Invalid)?;

        let res = self
            .upsert_dkim_domain(&clean_domain, &clean_selector, &pem_zeroized)
            .await;
        drop(pem_zeroized);
        res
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

        // LOW-7: Serialize DKIM mutations with dkim_write_mutex so RAM and disk
        // stay consistent while offloading blocking sync_all() disk I/O to
        // spawn_blocking outside dkim_keys.write().await.
        let _write_guard = self.dkim_write_mutex.lock().await;
        if !self.dedicated_mode && clean_domain.eq_ignore_ascii_case(&self.primary_domain) {
            let existing = {
                let guard = self.dkim_keys.read().await;
                guard.get(&clean_domain).cloned()
            };
            if let Some(existing) = existing {
                if existing.selector == loaded.selector
                    && existing.dns_txt_value == loaded.dns_txt_value
                {
                    return Ok(existing);
                }
                return Err(DkimDomainError::Forbidden(
                    "cannot overwrite primary domain DKIM key".to_string(),
                ));
            }
        }

        if let Some(ref base_dir) = self.dkim_dir {
            let base_dir_owned = base_dir.clone();
            let domain_owned = clean_domain.clone();
            let selector_owned = clean_selector.clone();
            let pem_owned = Zeroizing::new(private_key_pem.to_string());
            let seal_key_owned = self.dkim_seal_key.clone();
            tokio::task::spawn_blocking(move || {
                persist_dkim_key_on_disk(
                    &base_dir_owned,
                    &domain_owned,
                    &selector_owned,
                    &pem_owned,
                    seal_key_owned.as_deref(),
                )
            })
            .await
            .map_err(|e| DkimDomainError::Invalid(format!("DKIM persist task failed: {e}")))?
            .map_err(|e| DkimDomainError::Invalid(format!("failed to persist DKIM key: {e}")))?;
        }

        let previous = {
            let mut guard = self.dkim_keys.write().await;
            guard.insert(clean_domain, Arc::clone(&loaded))
        };
        if let Some(old_dkim) = previous {
            old_dkim.zeroize_private_key();
            drop(old_dkim);
        }
        Ok(loaded)
    }

    pub async fn get_dkim_domain(&self, domain: &str) -> Option<Arc<LoadedDomainDkim>> {
        let clean_domain = sanitize_domain_name(domain).ok()?;
        let guard = self.dkim_keys.read().await;
        guard.get(&clean_domain).cloned()
    }

    pub async fn delete_dkim_domain(&self, domain: &str) -> Result<bool, DkimDomainError> {
        let clean_domain = sanitize_domain_name(domain).map_err(DkimDomainError::Invalid)?;
        if !self.dedicated_mode && clean_domain.eq_ignore_ascii_case(&self.primary_domain) {
            return Err(DkimDomainError::Forbidden(
                "cannot delete primary domain DKIM key".to_string(),
            ));
        }
        let _write_guard = self.dkim_write_mutex.lock().await;
        if let Some(ref base_dir) = self.dkim_dir {
            let domain_dir = base_dir.join(&clean_domain);
            tokio::task::spawn_blocking(move || {
                if domain_dir.exists() {
                    fs::remove_dir_all(&domain_dir)?;
                }
                Ok::<(), io::Error>(())
            })
            .await
            .map_err(|e| DkimDomainError::Invalid(format!("DKIM delete task failed: {e}")))?
            .map_err(|e| DkimDomainError::Invalid(format!("failed to delete DKIM key: {e}")))?;
        }
        let removed = {
            let mut guard = self.dkim_keys.write().await;
            guard.remove(&clean_domain)
        };
        if let Some(old_dkim) = removed {
            old_dkim.zeroize_private_key();
            drop(old_dkim);
            Ok(true)
        } else {
            Ok(false)
        }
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

    /// HIGH-4: Dispatches due deferred/held items concurrently via a bounded
    /// semaphore (`MAX_DEFERRAL_CONCURRENCY`) with a per-domain concurrency cap
    /// (`MAX_DEFERRAL_PER_DOMAIN_CONCURRENCY`), so one slow/tarpit domain cannot
    /// block outbound mail to healthy domains.
    pub(crate) async fn maybe_enqueue_stealth_cover(&self) {
        if self.oracle_only || self.stealth_cover.interval_secs == 0 {
            return;
        }
        let Some(ref sink_addr) = self.stealth_cover.sink_addr else {
            return;
        };

        let interval = Duration::from_secs(self.stealth_cover.interval_secs);
        {
            let mut last = self.stealth_cover_last_enqueued.lock().await;
            let now = Instant::now();
            if let Some(prev) = *last
                && now.duration_since(prev) < interval
            {
                return;
            }
            *last = Some(now);
        }

        let max_jitter_secs = (self.stealth_cover.interval_secs / 2).max(1);
        let mut rnd = [0u8; 8];
        if getrandom::fill(&mut rnd).is_err() {
            return;
        }
        let jitter_secs = u64::from_le_bytes(rnd) % max_jitter_secs.saturating_add(1);
        let delay = Duration::from_secs(jitter_secs.max(1));

        let Ok(now_secs) = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
        else {
            return;
        };
        let window = i64::try_from(self.stealth_cover.interval_secs.max(60)).unwrap_or(60);
        let date_epoch_secs = now_secs - now_secs.rem_euclid(window);

        let Ok(cover_mime) = build_stealth_cover_mime(
            &self.stealth_cover.from_addr,
            sink_addr,
            date_epoch_secs,
            self.stealth_cover.target_bucket_bytes,
        ) else {
            return;
        };

        let sign_domain = extract_email_domain(&self.stealth_cover.from_addr)
            .unwrap_or_else(|| self.primary_domain.clone());
        let mut ring = self.deferral_ring.lock().await;
        if let Ok(shared_mime) = ring.encrypt_shared_mime(&cover_mime)
            && ring
                .push_with_shared_mime_meta(
                    self.stealth_cover.from_addr.clone(),
                    sink_addr.clone(),
                    sign_domain,
                    shared_mime,
                    0,
                    delay,
                    true,
                    DeferredItemMeta {
                        is_cover: true,
                        ..Default::default()
                    },
                )
                .is_ok()
        {
            self.metrics
                .stealth_cover_sent_total
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    pub async fn drain_due_deferrals(self: &Arc<Self>) {
        struct DomainInflightGuard {
            map: Arc<std::sync::Mutex<HashMap<[u8; 16], usize>>>,
            tag: [u8; 16],
        }
        impl Drop for DomainInflightGuard {
            fn drop(&mut self) {
                let mut guard = self.map.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(cnt) = guard.get_mut(&self.tag) {
                    if *cnt <= 1 {
                        guard.remove(&self.tag);
                    } else {
                        *cnt -= 1;
                    }
                }
            }
        }

        loop {
            let Ok(permit) = self.deferral_semaphore.clone().try_acquire_owned() else {
                break;
            };

            let popped = {
                let mut ring = self.deferral_ring.lock().await;
                let mut inflight = self
                    .deferral_domain_inflight
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let popped = ring.pop_due_eligible(&inflight, MAX_DEFERRAL_PER_DOMAIN_CONCURRENCY);
                if let Some(ref item) = popped {
                    *inflight.entry(item.domain_tag).or_insert(0) += 1;
                }
                popped
            };

            let Some(mut item) = popped else {
                drop(permit);
                break;
            };

            let domain_guard = DomainInflightGuard {
                map: Arc::clone(&self.deferral_domain_inflight),
                tag: item.domain_tag,
            };
            let srv = Arc::clone(self);
            tokio::spawn(async move {
                let _permit = permit;
                let _domain_guard = domain_guard;

                let rcpt_domain = extract_email_domain(&item.rcpt_to).unwrap_or_default();
                if !rcpt_domain.is_empty() {
                    // MED-1: Deferred-sign held messages upon release so DKIM `t=`
                    // reflects post-hold delivery time rather than pre-hold submission.
                    let mut wire_mime = if item.needs_dkim_sign {
                        match srv
                            .maybe_sign_dkim_in_ram_strict(
                                &item.sign_domain,
                                &item.mime_bytes,
                                item.meta.require_dkim,
                            )
                            .await
                        {
                            Ok(signed) => signed,
                            Err(err_msg) => {
                                srv.metrics
                                    .deferral_dropped_total
                                    .fetch_add(1, Ordering::Relaxed);
                                let warning = format_sanitized_delivery_warning(
                                    "dropping deferred message (post-hold DKIM sign failed)",
                                    &DispatcherError::DkimSign(err_msg),
                                );
                                eprintln!("mta-outbound warning: {warning}");
                                srv.report_deferred_provider_event(
                                    "bounced",
                                    &item,
                                    Some("550 post-hold DKIM signing failed"),
                                )
                                .await;
                                zeroize_with_fence(&mut *item.mime_bytes);
                                return;
                            }
                        }
                    } else {
                        std::mem::replace(&mut item.mime_bytes, Zeroizing::new(Vec::new()))
                    };
                    zeroize_with_fence(&mut *item.mime_bytes);

                    match srv
                        .deliver_single_recipient(
                            &item.mail_from,
                            &item.rcpt_to,
                            &rcpt_domain,
                            &wire_mime,
                        )
                        .await
                    {
                        Ok(()) => {
                            srv.report_deferred_provider_event("delivered", &item, None)
                                .await;
                        }
                        Err(DispatcherError::RemoteTempDeferral4xx(reason))
                            if item.attempt < MAX_RAM_DEFERRAL_RETRIES =>
                        {
                            let mut ring = srv.deferral_ring.lock().await;
                            let mail_from = std::mem::take(&mut item.mail_from);
                            let rcpt_to = std::mem::take(&mut item.rcpt_to);
                            let sign_domain = std::mem::take(&mut item.sign_domain);
                            let meta = item.meta.clone();
                            if ring
                                .push_with_meta(
                                    mail_from.clone(),
                                    rcpt_to.clone(),
                                    sign_domain.clone(),
                                    &wire_mime,
                                    item.attempt + 1,
                                    false,
                                    meta,
                                )
                                .is_ok()
                            {
                                srv.metrics
                                    .deferred_in_ram_total
                                    .fetch_add(1, Ordering::Relaxed);
                                let _ = reason;
                                eprintln!(
                                    "mta-outbound warning: {}",
                                    format_sanitized_delivery_warning(
                                        &format!("deferral retry {} re-queued", item.attempt),
                                        &DispatcherError::RemoteTempDeferral4xx(String::new())
                                    )
                                );
                            } else {
                                item.mail_from = mail_from;
                                item.rcpt_to = rcpt_to;
                                item.sign_domain = sign_domain;
                                srv.metrics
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
                                srv.report_deferred_provider_event(
                                    "bounced",
                                    &item,
                                    Some("451 deferred retry ring full"),
                                )
                                .await;
                            }
                        }
                        Err(err) => {
                            srv.metrics
                                .deferral_dropped_total
                                .fetch_add(1, Ordering::Relaxed);
                            let reason = format_sanitized_provider_bounce_reason(&err);
                            eprintln!(
                                "mta-outbound warning: {}",
                                format_sanitized_delivery_warning(
                                    &format!(
                                        "dropping deferred message after attempt {}",
                                        item.attempt
                                    ),
                                    &err
                                )
                            );
                            srv.report_deferred_provider_event("bounced", &item, Some(&reason))
                                .await;
                        }
                    }
                    zeroize_with_fence(&mut *wire_mime);
                } else {
                    zeroize_with_fence(&mut *item.mime_bytes);
                }
            });
        }
    }

    pub async fn handle_send_or_sealed_request(
        &self,
        body_bytes: Zeroizing<Vec<u8>>,
    ) -> Result<SendDispatchOutcome, SendHttpError> {
        self.handle_send_or_sealed_request_with_permit(body_bytes, None)
            .await
    }

    pub(crate) async fn handle_send_or_sealed_request_with_permit(
        &self,
        mut body_bytes: Zeroizing<Vec<u8>>,
        body_budget_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    ) -> Result<SendDispatchOutcome, SendHttpError> {
        let parsed_val: JsonValue = serde_json::from_slice(&body_bytes)
            .map_err(|e| SendHttpError::Status(400, format!("invalid send JSON payload: {e}")))?;

        if let Some(env_val) = parsed_val.get("sealed_envelope").filter(|v| !v.is_null()) {
            let content_sha256 = crate::attestation::canonical_sealed_envelope_digest_hex(env_val);
            if let Some(ref digest_hex) = content_sha256 {
                let cache = self
                    .sealed_envelope_replay_cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if cache.0.contains(digest_hex) {
                    zeroize_with_fence(&mut *body_bytes);
                    return Err(SendHttpError::Status(
                        409,
                        "replayed sealed_envelope rejected".into(),
                    ));
                }
            }
            zeroize_with_fence(&mut *body_bytes);
            drop(body_bytes);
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
            // Insert into the replay cache ONLY AFTER AEAD authentication succeeds so
            // malformed envelopes can never flush legitimate digests out of the cache.
            if let Some(ref digest_hex) = content_sha256 {
                let mut cache = self
                    .sealed_envelope_replay_cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if !cache.0.insert(digest_hex.clone()) {
                    return Err(SendHttpError::Status(
                        409,
                        "replayed sealed_envelope rejected".into(),
                    ));
                }
                const MAX_SEALED_REPLAY_ENTRIES: usize = 65_536;
                if cache.1.len() >= MAX_SEALED_REPLAY_ENTRIES
                    && let Some(evicted) = cache.1.pop_front()
                {
                    cache.0.remove(&evicted);
                }
                cache.1.push_back(digest_hex.clone());
            }
            return self
                .handle_send_payload_outcome_inner(
                    inner_plain,
                    body_budget_permit,
                    self.http_send_delivery_deadline,
                    content_sha256,
                )
                .await
                .map_err(|(code, msg)| SendHttpError::Status(code, msg));
        }

        let content_sha256 = Some(crate::attestation::canonical_send_body_digest_hex(
            &body_bytes,
        ));
        drop(parsed_val);
        self.handle_send_payload_outcome_inner(
            body_bytes,
            body_budget_permit,
            self.http_send_delivery_deadline,
            content_sha256,
        )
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
        body_bytes: Zeroizing<Vec<u8>>,
    ) -> Result<SendDispatchOutcome, (u16, String)> {
        let content_sha256 = Some(crate::attestation::canonical_send_body_digest_hex(
            &body_bytes,
        ));
        self.handle_send_payload_outcome_inner(
            body_bytes,
            None,
            self.http_send_delivery_deadline,
            content_sha256,
        )
        .await
    }

    pub(crate) async fn handle_send_payload_outcome_inner(
        &self,
        mut body_bytes: Zeroizing<Vec<u8>>,
        body_budget_permit: Option<tokio::sync::OwnedSemaphorePermit>,
        send_delivery_deadline: Duration,
        content_sha256: Option<String>,
    ) -> Result<SendDispatchOutcome, (u16, String)> {
        let mut req: SendApiRequest = serde_json::from_slice(&body_bytes)
            .map_err(|e| (400, format!("invalid send JSON payload: {e}")))?;
        zeroize_with_fence(&mut *body_bytes);
        drop(body_bytes);
        // Release the global raw HTTP body budget semaphore as soon as the raw
        // HTTP body buffer has been parsed, zeroized, and freed, so multi-second
        // outbound SMTP deliveries do not hold raw HTTP body byte permits.
        drop(body_budget_permit);

        let min_delay_ms = req.min_delay_ms.unwrap_or(0).min(MAX_OUTBOUND_MIN_DELAY_MS);
        let stealth_active = req.stealth_send == Some(true) || req.stealth_window_ms.is_some();
        let stealth_plan = if stealth_active {
            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
                .unwrap_or(0);
            let requested_window = req.stealth_window_ms.unwrap_or(DEFAULT_STEALTH_WINDOW_MS);
            Some(
                compute_stealth_release_plan(now_ms, requested_window, req.min_delay_ms)
                    .map_err(|e| (503, e))?,
            )
        } else {
            None
        };
        let defer_hold_ms = stealth_plan.map(|p| p.hold_ms).unwrap_or(min_delay_ms);
        let defer_in_ram = stealth_plan.is_some() || defer_hold_ms > 0;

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
        // HIGH-5: Cap recipients per send request to prevent fan-out amplification
        // and RAM exhaustion.
        if all_recipients.len() > MAX_RECIPIENTS_PER_REQUEST {
            return Err((
                400,
                format!("too many recipients (max {MAX_RECIPIENTS_PER_REQUEST})"),
            ));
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
            // Strip any untrusted pre-existing DKIM-Signature headers for `sign_domain`
            // so a forged syntactic header can never bypass EXIF scrubbing, post-hold
            // Date quantization, or fresh server DKIM signing.
            let stripped_dkim = strip_dkim_signatures_for_domain_in_ram(&sanitized, &sign_domain);
            zeroize_with_fence(&mut *sanitized);
            sanitized = stripped_dkim;
            // LOW-6: Always scrub JPEG EXIF/GPS metadata from raw_base64 attachments.
            let scrubbed = strip_jpeg_exif_in_raw_mime_parts(&sanitized);
            zeroize_with_fence(&mut *sanitized);
            sanitized = scrubbed;
            if let Some(plan) = stealth_plan {
                let stealth_date = format_quantized_utc_date_secs(plan.date_epoch_secs);
                let rewritten = replace_or_insert_date_header_in_ram(&sanitized, &stealth_date);
                zeroize_with_fence(&mut *sanitized);
                sanitized = rewritten;
            } else if min_delay_ms > 0 {
                let post_hold_date = format_post_hold_quantized_utc_date(min_delay_ms);
                let rewritten = replace_or_insert_date_header_in_ram(&sanitized, &post_hold_date);
                zeroize_with_fence(&mut *sanitized);
                sanitized = rewritten;
            }
            let msg_id = match extract_header_value(&sanitized, "message-id") {
                Some(id) => id,
                None => generate_msg_id(&sign_domain).map_err(|e| (500, e))?,
            };
            (sanitized, msg_id)
        } else {
            let date_override =
                stealth_plan.map(|plan| format_quantized_utc_date_secs(plan.date_epoch_secs));
            build_structured_mime_with_date_override(&mut req, &sign_domain, date_override.as_deref())
                .map_err(|e| (400, e))?
        };

        let require_dkim = req.require_dkim;
        let delivery_trace_id = req
            .headers
            .as_ref()
            .and_then(|hdrs| {
                hdrs.iter().find_map(|(k, v)| {
                    if k.eq_ignore_ascii_case("x-elektrine-delivery-trace") {
                        v.as_str()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                    } else {
                        None
                    }
                })
            })
            .or_else(|| extract_header_value(&mime_bytes, "x-elektrine-delivery-trace"));
        let deferred_meta = DeferredItemMeta {
            message_id: Some(message_id.clone()),
            trace_id: delivery_trace_id,
            require_dkim,
            is_cover: false,
        };

        // MED-1: When min_delay_ms > 0 or Stealth Send is enabled, defer DKIM signing
        // until release from the RAM hold ring so `DKIM-Signature: t=` reflects post-hold
        // batch release time rather than leaking the exact pre-hold click second.
        let mut scan_and_send_mime = if defer_in_ram {
            if require_dkim && !self.has_dkim_key_for_domain(&sign_domain).await {
                zeroize_with_fence(&mut *mime_bytes);
                return Err((503, format!("DKIM signing key not loaded for {sign_domain}")));
            }
            std::mem::replace(&mut mime_bytes, Zeroizing::new(Vec::new()))
        } else {
            let signed = self
                .maybe_sign_dkim_in_ram_strict(&sign_domain, &mime_bytes, require_dkim)
                .await
                .map_err(|e| {
                    let status = if e.contains("DKIM signing key not loaded") {
                        503
                    } else {
                        500
                    };
                    (status, e)
                })?;
            zeroize_with_fence(&mut *mime_bytes);
            signed
        };

        // Outbound content/malware scanning via pure-Rust local `mta-filter`
        // (zero external network/DNS queries).
        if self.builtin_filter_enabled
            && mta_filter::scan_outbound_local(
                &scan_and_send_mime,
                self.builtin_filter_reject_score,
            ) == mta_filter::OutboundVerdict::Reject
        {
            zeroize_with_fence(&mut *scan_and_send_mime);
            return Err((422, "outbound message rejected by spam filter".into()));
        }

        if defer_in_ram {
            let hold_delay = Duration::from_millis(defer_hold_ms);
            let mut queued = 0usize;
            let mut last_err: Option<String> = None;
            {
                let mut ring = self.deferral_ring.lock().await;
                // HIGH-5: Encrypt MIME payload ONCE and share Arc across all recipients.
                match ring.encrypt_shared_mime(&scan_and_send_mime) {
                    Ok(shared_mime) => {
                        for rcpt in &all_recipients {
                            if extract_email_domain(rcpt).is_none() {
                                last_err = Some(format!("invalid recipient address: {rcpt}"));
                                continue;
                            }
                            match ring.push_with_shared_mime_meta(
                                envelope_from.clone(),
                                rcpt.clone(),
                                sign_domain.clone(),
                                Arc::clone(&shared_mime),
                                0,
                                hold_delay,
                                true,
                                deferred_meta.clone(),
                            ) {
                                Ok(()) => queued += 1,
                                Err(e) => last_err = Some(e.to_string()),
                            }
                        }
                    }
                    Err(e) => {
                        last_err = Some(e.to_string());
                    }
                }
            }
            zeroize_with_fence(&mut *scan_and_send_mime);
            compiler_fence(Ordering::SeqCst);

            if queued == 0 {
                return Err((
                    503,
                    last_err.unwrap_or_else(|| "RAM deferral ring unavailable".into()),
                ));
            }
            if stealth_plan.is_some() {
                self.metrics
                    .stealth_deferred_total
                    .fetch_add(queued as u64, Ordering::Relaxed);
            }
            self.metrics
                .deferred_in_ram_total
                .fetch_add(queued as u64, Ordering::Relaxed);
            return Ok(SendDispatchOutcome::DeferredInRam {
                message_id,
                content_sha256,
                stealth_window_ms: stealth_plan.map(|p| p.window_ms),
            });
        }

        let mut last_hard_err: Option<String> = None;
        let mut delivered_now = 0usize;
        let mut deferred_now = 0usize;
        let mut deadline_exceeded = false;
        let mut shared_deferred_mime: Option<Arc<EncryptedDeferredMime>> = None;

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

        let request_deadline = Instant::now() + send_delivery_deadline;

        for (rcpt_domain, rcpts) in domain_groups {
            let remaining = request_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                deadline_exceeded = true;
                let mut ring = self.deferral_ring.lock().await;
                let shared_res = match shared_deferred_mime {
                    Some(ref existing) => Ok(Arc::clone(existing)),
                    None => match ring.encrypt_shared_mime(&scan_and_send_mime) {
                        Ok(created) => {
                            shared_deferred_mime = Some(Arc::clone(&created));
                            Ok(created)
                        }
                        Err(e) => Err(e),
                    },
                };
                match shared_res {
                    Ok(shared) => {
                        for rcpt in rcpts {
                            match ring.push_with_shared_mime_meta(
                                envelope_from.clone(),
                                rcpt,
                                sign_domain.clone(),
                                Arc::clone(&shared),
                                0,
                                Duration::from_secs(1),
                                false,
                                deferred_meta.clone(),
                            ) {
                                Ok(()) => {
                                    deferred_now += 1;
                                    self.metrics
                                        .deferred_in_ram_total
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                                Err(_) => {
                                    last_hard_err = Some(
                                        "request delivery deadline exceeded and RAM ring unavailable"
                                            .into(),
                                    );
                                }
                            }
                        }
                    }
                    Err(_) => {
                        last_hard_err = Some(
                            "request delivery deadline exceeded and RAM ring unavailable".into(),
                        );
                    }
                }
                continue;
            }

            let domain_deadline = DOMAIN_DELIVERY_DEADLINE.min(remaining);
            let per_rcpt = self
                .deliver_domain_recipients_with_deadline(
                    &envelope_from,
                    &rcpts,
                    &rcpt_domain,
                    &scan_and_send_mime,
                    domain_deadline,
                )
                .await;
            if Instant::now() >= request_deadline {
                deadline_exceeded = true;
            }
            for (rcpt, res) in per_rcpt {
                match res {
                    Ok(()) => {
                        delivered_now += 1;
                    }
                    Err(DispatcherError::RemoteTempDeferral4xx(reason)) => {
                        let mut ring = self.deferral_ring.lock().await;
                        let shared_res = match shared_deferred_mime {
                            Some(ref existing) => Ok(Arc::clone(existing)),
                            None => match ring.encrypt_shared_mime(&scan_and_send_mime) {
                                Ok(created) => {
                                    shared_deferred_mime = Some(Arc::clone(&created));
                                    Ok(created)
                                }
                                Err(e) => Err(e),
                            },
                        };
                        let delay = HttpRamDeferralRing::delay_for_attempt(1);
                        let push_res = shared_res.and_then(|shared| {
                            ring.push_with_shared_mime_meta(
                                envelope_from.clone(),
                                rcpt,
                                sign_domain.clone(),
                                shared,
                                1,
                                delay,
                                false,
                                deferred_meta.clone(),
                            )
                        });
                        match push_res {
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

        zeroize_with_fence(&mut *scan_and_send_mime);
        compiler_fence(Ordering::SeqCst);

        if delivered_now == 0 && deferred_now == 0 {
            return Err((
                502,
                last_hard_err.unwrap_or_else(|| "SMTP delivery failed".into()),
            ));
        }

        if delivered_now == 0 || (deadline_exceeded && deferred_now > 0) {
            return Ok(SendDispatchOutcome::DeferredInRam {
                message_id,
                content_sha256,
                stealth_window_ms: None,
            });
        }

        Ok(SendDispatchOutcome::Delivered {
            message_id,
            content_sha256,
        })
    }

    pub(crate) async fn has_dkim_key_for_domain(&self, sender_domain: &str) -> bool {
        let domain_key = sender_domain.to_ascii_lowercase();
        let guard = self.dkim_keys.read().await;
        guard.contains_key(&domain_key)
    }

    #[cfg(test)]
    pub(crate) async fn maybe_sign_dkim_in_ram(
        &self,
        sender_domain: &str,
        unsigned_mime: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        self.maybe_sign_dkim_in_ram_strict(sender_domain, unsigned_mime, false)
            .await
    }

    pub(crate) async fn maybe_sign_dkim_in_ram_strict(
        &self,
        sender_domain: &str,
        unsigned_mime: &[u8],
        require_dkim: bool,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        let stripped_mime = strip_dkim_signatures_for_domain_in_ram(unsigned_mime, sender_domain);
        let domain_key = sender_domain.to_ascii_lowercase();

        // Retry once if an ephemeral rotation zeroized the grabbed Arc right
        // between map lookup and entering `spawn_blocking`.
        let mut owned_mime = stripped_mime;
        for attempt in 0..2 {
            let dkim_key = {
                let guard = self.dkim_keys.read().await;
                guard.get(&domain_key).cloned()
            };

            let Some(dkim) = dkim_key else {
                if require_dkim {
                    return Err(format!("DKIM signing key not loaded for {domain_key}"));
                }
                return Ok(owned_mime);
            };

            let res = tokio::task::spawn_blocking(move || {
                // HIGH-7: Oversign single-instance critical headers (RFC 6376 §5.4)
                // and include `Sender` and `Content-Transfer-Encoding` so prepended
                // duplicate headers invalidate the DKIM signature.
                let signed_headers = [
                    "From",
                    "From",
                    "Sender",
                    "Sender",
                    "To",
                    "To",
                    "Cc",
                    "Cc",
                    "Reply-To",
                    "Reply-To",
                    "Subject",
                    "Subject",
                    "Date",
                    "Date",
                    "Message-ID",
                    "Message-ID",
                    "MIME-Version",
                    "MIME-Version",
                    "Content-Type",
                    "Content-Type",
                    "Content-Transfer-Encoding",
                    "Content-Transfer-Encoding",
                    "In-Reply-To",
                    "References",
                ];

                match dkim.sign_dkim_header(&signed_headers, &owned_mime) {
                    Ok(sig_header) => {
                        let mut out =
                            Zeroizing::new(Vec::with_capacity(sig_header.len() + owned_mime.len()));
                        out.extend_from_slice(sig_header.as_bytes());
                        out.extend_from_slice(&owned_mime);
                        let mut drop_mime = owned_mime;
                        zeroize_with_fence(&mut *drop_mime);
                        Ok(out)
                    }
                    Err(err) => Err((err, owned_mime)),
                }
            })
            .await
            .map_err(|e| format!("DKIM sign join error: {e}"))?;

            match res {
                Ok(signed) => return Ok(signed),
                Err((err, returned_mime))
                    if attempt == 0 && err.contains("rotated and zeroized") =>
                {
                    owned_mime = returned_mime;
                    continue;
                }
                Err((err, mut returned_mime)) => {
                    zeroize_with_fence(&mut *returned_mime);
                    return Err(err);
                }
            }
        }

        Err("DKIM signing interrupted by key rotation".to_string())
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
        self.deliver_domain_recipients_with_deadline(
            mail_from,
            rcpts,
            rcpt_domain,
            signed_mime,
            DOMAIN_DELIVERY_DEADLINE,
        )
        .await
    }

    pub(crate) async fn deliver_domain_recipients_with_deadline(
        &self,
        mail_from: &str,
        rcpts: &[String],
        rcpt_domain: &str,
        signed_mime: &[u8],
        deadline: Duration,
    ) -> Vec<(String, Result<(), DispatcherError>)> {
        // HIGH-4: Enforce an overall wall-clock deadline per domain delivery attempt.
        match tokio::time::timeout(
            deadline,
            self.deliver_domain_recipients_inner(mail_from, rcpts, rcpt_domain, signed_mime),
        )
        .await
        {
            Ok(results) => results,
            Err(_) => rcpts
                .iter()
                .map(|r| {
                    (
                        r.clone(),
                        Err(DispatcherError::RemoteTempDeferral4xx(
                            "outbound domain delivery deadline exceeded".into(),
                        )),
                    )
                })
                .collect(),
        }
    }

    async fn deliver_domain_recipients_inner(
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
        let (mut mx_hosts, mx_dnssec_ad): (Vec<(u16, String)>, bool) = match mx_resolver
            .mx_lookup(rcpt_domain)
            .await
        {
            Ok(lookup) => match extract_mx_lookup_outcome(
                lookup.answers(),
                lookup.message().metadata.authentic_data,
                mx_local_dnssec,
                self.trust_dnssec_ad,
            ) {
                MxLookupOutcome::NullMx => {
                    // MED-2: RFC 7505 Null MX (`0 .`) explicitly refuses mail
                    // with a permanent 5xx hard bounce instead of falling back to A/AAAA.
                    let err = DispatcherError::RemoteHardBounce5xx(format!(
                        "domain {rcpt_domain} publishes RFC 7505 Null MX (accepts no mail)"
                    ));
                    return finalize_domain_rcpt_outcomes(rcpts, outcomes, per_idx_err, Some(err));
                }
                MxLookupOutcome::Hosts {
                    hosts,
                    authenticated,
                } => {
                    let implicit_ad = if hosts.is_empty() {
                        if mx_local_dnssec {
                            lookup.answers().iter().all(|r| r.proof == Proof::Secure)
                                && lookup.message().metadata.authentic_data
                        } else {
                            self.trust_dnssec_ad && lookup.message().metadata.authentic_data
                        }
                    } else {
                        authenticated
                    };
                    (hosts, implicit_ad)
                }
            },
            Err(e) if is_dns_record_absent(&e) => {
                // MED-2 (RFC 7672 §2.2.1): When MX absence is DNSSEC-proven,
                // enforce `_25._tcp.<rcpt_domain>` TLSA records on the implicit MX.
                // Never blindly trust `self.trust_dnssec_ad` without a verified
                // DNSSEC proof or explicit wire AD=1 bit on the negative response.
                let implicit_ad = if mx_local_dnssec {
                    implicit_mx_absence_dnssec_authenticated(&e, true)
                } else if self.trust_dnssec_ad {
                    probe_mx_negative_ad_bit(&self.dns_servers, rcpt_domain).await
                } else {
                    false
                };
                (Vec::new(), implicit_ad)
            }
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
            // HIGH-4: Cap MX hosts after sorting by preference to defeat fan-out tarpits.
            mx_hosts.truncate(MAX_MX_HOSTS);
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
            // HIGH-4: Cap resolved IPs per MX host to defeat multi-A/AAAA tarpits.
            addrs.truncate(MAX_IPS_PER_MX);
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

pub(crate) fn implicit_mx_absence_dnssec_authenticated(
    err: &hickory_resolver::net::NetError,
    mx_local_dnssec: bool,
) -> bool {
    // Only treat MX absence as DNSSEC-authenticated when local DNSSEC
    // validation cryptographically proved the negative answer (NSEC/NSEC3 or
    // Proof::Secure SOA/authorities). Hickory's `NoRecords` error does not carry
    // the upstream AD flag, so callers without local DNSSEC validation MUST verify
    // the wire AD=1 bit explicitly via `probe_mx_negative_ad_bit`.
    mx_local_dnssec && is_dns_record_absent_dnssec_proven(err)
}

pub(crate) async fn probe_mx_negative_ad_bit(
    dns_servers: &[SocketAddr],
    rcpt_domain: &str,
) -> bool {
    use hickory_resolver::proto::op::{Message, MessageType, Query, ResponseCode};
    use hickory_resolver::proto::rr::Name;

    let fqdn = if rcpt_domain.ends_with('.') {
        rcpt_domain.to_string()
    } else {
        format!("{rcpt_domain}.")
    };
    let Ok(name) = Name::from_utf8(&fqdn) else {
        return false;
    };

    let mut id_bytes = [0u8; 2];
    if getrandom::fill(&mut id_bytes).is_err() {
        return false;
    }
    let tx_id = u16::from_be_bytes(id_bytes);
    let mut query_msg = Message::query();
    query_msg.metadata.id = tx_id;
    query_msg.metadata.recursion_desired = true;
    query_msg.metadata.authentic_data = true;
    query_msg.add_query(Query::query(name, RecordType::MX));
    let Ok(wire) = query_msg.to_vec() else {
        return false;
    };

    for &server in dns_servers {
        let bind_addr: SocketAddr = match server {
            SocketAddr::V4(v4) if v4.ip().is_loopback() => SocketAddr::from(([127, 0, 0, 1], 0)),
            SocketAddr::V4(_) => SocketAddr::from(([0, 0, 0, 0], 0)),
            SocketAddr::V6(v6) if v6.ip().is_loopback() => {
                SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 0))
            }
            SocketAddr::V6(_) => SocketAddr::from(([0u16; 8], 0)),
        };
        let Ok(sock) = tokio::net::UdpSocket::bind(bind_addr).await else {
            continue;
        };
        if sock.connect(server).await.is_err() {
            continue;
        }
        if tokio::time::timeout(Duration::from_secs(2), sock.send(&wire))
            .await
            .ok()
            .and_then(|r| r.ok())
            .is_none()
        {
            continue;
        }
        let mut buf = [0u8; 4096];
        let Ok(Ok(len)) = tokio::time::timeout(Duration::from_secs(2), sock.recv(&mut buf)).await
        else {
            continue;
        };
        let Ok(resp) = Message::from_vec(&buf[..len]) else {
            continue;
        };
        if resp.metadata.id != tx_id
            || resp.metadata.message_type != MessageType::Response
            || resp.metadata.truncation
            || !matches!(
                resp.metadata.response_code,
                ResponseCode::NoError | ResponseCode::NXDomain
            )
        {
            continue;
        }
        if resp.answers.iter().any(|r| r.record_type() == RecordType::MX) {
            return false;
        }
        return resp.metadata.authentic_data;
    }
    false
}

fn resolve_phoenix_webhook_from_env() -> Option<PhoenixWebhookConfig> {
    let base_url = std::env::var("PHOENIX_BASE_URL")
        .ok()
        .map(|v| v.trim().trim_end_matches('/').to_string())
        .filter(|v| !v.is_empty())
        .or_else(|| {
            std::env::var("MTA_WEBHOOK_URL")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .map(|u| {
                    if let Some((prefix, _)) = u.split_once("/api/mta/") {
                        prefix.trim_end_matches('/').to_string()
                    } else {
                        u.trim_end_matches('/').to_string()
                    }
                })
        })?;
    let api_key = ["PHOENIX_API_KEY", "MTA_INBOUND_API_KEY", "MTA_API_KEY"]
        .into_iter()
        .find_map(|k| {
            std::env::var(k)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        })?;
    let endpoint_url = if base_url.ends_with("/api/mta/provider-event") {
        base_url
    } else {
        format!("{base_url}/api/mta/provider-event")
    };
    Some(PhoenixWebhookConfig {
        endpoint_url,
        api_key: Zeroizing::new(api_key),
    })
}

fn format_sanitized_provider_bounce_reason(err: &DispatcherError) -> String {
    match err {
        DispatcherError::RemoteHardBounce5xx(_) => {
            "550 remote MTA rejected message permanently".into()
        }
        DispatcherError::RemoteTempDeferral4xx(_) => {
            "451 remote MTA temporary deferral retries exhausted".into()
        }
        DispatcherError::MissingDkimDomain(_) | DispatcherError::DkimSign(_) => {
            "550 DKIM signing failed".into()
        }
        DispatcherError::DnsResolution(_) => "451 recipient DNS resolution failed".into(),
        DispatcherError::DaneTls(_) => "451 remote MTA TLS/DANE handshake failed".into(),
        DispatcherError::Io(_) => "451 remote MTA connection failed".into(),
        DispatcherError::Crypto(_) => "550 outbound cryptographic error".into(),
    }
}

fn parse_webhook_endpoint_url(raw: &str) -> Option<(bool, String, u16, String)> {
    let trimmed = raw.trim();
    let (use_tls, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        return None;
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/api/mta/provider-event"),
    };
    let (host, port) = if authority.starts_with('[') {
        let close = authority.find(']')?;
        let h = &authority[1..close];
        let p = authority[close + 1..]
            .strip_prefix(':')
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(if use_tls { 443 } else { 80 });
        (h.to_string(), p)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str.parse::<u16>().ok()?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), if use_tls { 443 } else { 80 })
    };
    if host.is_empty() || host.contains('\r') || host.contains('\n') {
        return None;
    }
    Some((use_tls, host, port, path.to_string()))
}

fn build_signed_provider_event_http_request(
    host: &str,
    port: u16,
    use_tls: bool,
    path: &str,
    api_key: &str,
    body_bytes: &[u8],
) -> Result<Vec<u8>, io::Error> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut nonce_raw = [0u8; 16];
    getrandom::fill(&mut nonce_raw)
        .map_err(|_| io::Error::other("CSPRNG failure generating webhook nonce"))?;
    let nonce_hex = HEXLOWER.encode(&nonce_raw);
    let prefix = format!("POST\n{path}\n{ts}\n{nonce_hex}\n");
    let mut signing_input = Vec::with_capacity(prefix.len() + body_bytes.len());
    signing_input.extend_from_slice(prefix.as_bytes());
    signing_input.extend_from_slice(body_bytes);
    let sig = hmac_sha256_bytes(api_key.trim().as_bytes(), &signing_input);
    let sig_hex = HEXLOWER.encode(&sig);

    let host_header = if (use_tls && port == 443) || (!use_tls && port == 80) {
        host.to_string()
    } else if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };

    let trimmed_key = api_key.trim();
    let head = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         X-API-Key: {trimmed_key}\r\n\
         Authorization: Bearer {trimmed_key}\r\n\
         X-Elektrine-Timestamp: {ts}\r\n\
         X-Elektrine-Nonce: {nonce_hex}\r\n\
         X-Elektrine-Signature: {sig_hex}\r\n\
         Connection: close\r\n\r\n",
        body_bytes.len()
    );
    let mut wire = Vec::with_capacity(head.len() + body_bytes.len());
    wire.extend_from_slice(head.as_bytes());
    wire.extend_from_slice(body_bytes);
    Ok(wire)
}

async fn post_signed_phoenix_provider_event(
    cfg: &PhoenixWebhookConfig,
    payload: &JsonValue,
) -> Result<u16, String> {
    let (use_tls, host, port, path) = parse_webhook_endpoint_url(&cfg.endpoint_url)
        .ok_or_else(|| "invalid Phoenix webhook URL".to_string())?;
    let body_bytes = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    let wire = build_signed_provider_event_http_request(
        &host,
        port,
        use_tls,
        &path,
        &cfg.api_key,
        &body_bytes,
    )
    .map_err(|e| e.to_string())?;

    let timeout = Duration::from_secs(8);
    let tcp = tokio::time::timeout(timeout, TcpStream::connect((host.as_str(), port)))
        .await
        .map_err(|_| "Phoenix webhook connect timeout".to_string())?
        .map_err(|e| format!("Phoenix webhook connect failed: {e}"))?;

    let mut resp_buf = vec![0u8; 1024];
    let n = if use_tls {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = RustlsClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let server_name = ServerName::try_from(host.clone())
            .map_err(|_| "invalid TLS server name for Phoenix webhook".to_string())?;
        let mut tls = tokio::time::timeout(timeout, connector.connect(server_name, tcp))
            .await
            .map_err(|_| "Phoenix webhook TLS timeout".to_string())?
            .map_err(|e| format!("Phoenix webhook TLS failed: {e}"))?;
        tokio::time::timeout(timeout, tls.write_all(&wire))
            .await
            .map_err(|_| "Phoenix webhook write timeout".to_string())?
            .map_err(|e| e.to_string())?;
        let _ = tls.flush().await;
        tokio::time::timeout(timeout, tls.read(&mut resp_buf))
            .await
            .map_err(|_| "Phoenix webhook read timeout".to_string())?
            .map_err(|e| e.to_string())?
    } else {
        let mut tcp = tcp;
        tokio::time::timeout(timeout, tcp.write_all(&wire))
            .await
            .map_err(|_| "Phoenix webhook write timeout".to_string())?
            .map_err(|e| e.to_string())?;
        let _ = tcp.flush().await;
        tokio::time::timeout(timeout, tcp.read(&mut resp_buf))
            .await
            .map_err(|_| "Phoenix webhook read timeout".to_string())?
            .map_err(|e| e.to_string())?
    };

    let head_line = String::from_utf8_lossy(&resp_buf[..n]);
    let status = head_line
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    Ok(status)
}

impl PhoenixOutboundServer {
    #[cfg(test)]
    pub(crate) fn set_phoenix_webhook_for_test(&self, endpoint_url: String, api_key: String) {
        let mut guard = self
            .phoenix_webhook
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *guard = Some(PhoenixWebhookConfig {
            endpoint_url,
            api_key: Zeroizing::new(api_key),
        });
    }

    pub(crate) async fn report_deferred_provider_event(
        &self,
        event: &str,
        item: &PoppedDeferredItem,
        reason: Option<&str>,
    ) {
        if item.meta.is_cover || item.rcpt_to.trim().is_empty() {
            return;
        }
        if item.meta.message_id.is_none() && item.meta.trace_id.is_none() {
            return;
        }
        let webhook_cfg = {
            let guard = self
                .phoenix_webhook
                .read()
                .unwrap_or_else(|e| e.into_inner());
            guard.clone()
        };
        let Some(cfg) = webhook_cfg else {
            return;
        };

        let mut payload = JsonMap::new();
        payload.insert("event".into(), json!(event));
        payload.insert("recipient".into(), json!(item.rcpt_to));
        if !item.sign_domain.trim().is_empty() {
            payload.insert("sender_domain".into(), json!(item.sign_domain));
        }
        if let Some(ref mid) = item.meta.message_id {
            payload.insert("message_id".into(), json!(mid));
        }
        if let Some(ref tid) = item.meta.trace_id {
            payload.insert("trace_id".into(), json!(tid));
        }
        if let Some(r) = reason {
            payload.insert("reason".into(), json!(r));
        }

        match post_signed_phoenix_provider_event(&cfg, &JsonValue::Object(payload)).await {
            Ok(status) if (200..300).contains(&status) => {}
            Ok(status) => {
                eprintln!(
                    "mta-outbound warning: provider-event webhook returned HTTP {status}"
                );
            }
            Err(err) => {
                eprintln!("mta-outbound warning: provider-event webhook failed: {err}");
            }
        }
    }
}

#[cfg(test)]
mod tests;
