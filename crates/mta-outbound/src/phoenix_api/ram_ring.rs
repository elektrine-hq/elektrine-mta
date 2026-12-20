use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::Arc;
use std::sync::atomic::{Ordering, compiler_fence};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305,
    aead::{Aead, Payload},
};
use elektrine_core::{hkdf_sha256_derive_32, zeroize_with_fence};
use monarch::http::hmac_sha256_bytes;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::tls_dane::{
    DispatcherError, MAX_RAM_DEFERRAL_RETRIES, MAX_RAM_RING_BYTES, MAX_RAM_RING_CAPACITY,
};

use super::{
    MAX_DEFERRAL_PER_DOMAIN_CONCURRENCY, PhoenixOutboundServer, build_stealth_cover_mime,
    extract_email_domain, format_sanitized_delivery_warning,
    format_sanitized_provider_bounce_reason,
};

pub(crate) const RAM_RING_HKDF_SALT: &[u8] = b"elektrine-mta-ram-ring-salt-v1";
pub(crate) const RAM_RING_MIME_AAD: &[u8] = b"ram-ring:mime:v1";
pub(crate) const RAM_RING_ENVELOPE_AAD: &[u8] = b"ram-ring:envelope:v1";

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

impl PhoenixOutboundServer {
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
}
