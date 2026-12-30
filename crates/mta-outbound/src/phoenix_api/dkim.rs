use std::fs;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{Ordering, compiler_fence};

use data_encoding::{BASE64, HEXLOWER};
use elektrine_core::{
    THRESHOLD_RSA_EXPONENT_E, THRESHOLD_RSA_MODULUS_BYTES, threshold_rsa_combine_and_verify,
    zeroize_with_fence,
};
use mail_auth::crypto::{Algorithm, RsaKey, Sha256 as MailSha256, SigningKey};
use mail_auth::dkim::DkimSigner;
use mail_auth::headers::{HeaderWriter, Writable};
use monarch::{FrostQuorumConfig, monarch_http_post_json};
use serde_json::{Value as JsonValue, json};
use sha2::Digest;
use zeroize::Zeroizing;

use crate::tls_dane::RsaSigningKeyRef;

use super::{
    PhoenixOutboundServer, parse_loaded_dkim_key, persist_dkim_key_on_disk_with_policy,
    sanitize_domain_name, sanitize_selector_name, strip_dkim_signatures_for_domain_in_ram,
};

/// Returns `true` ONLY when `ELEKTRINE_DEV_ALLOW_PLAINTEXT_DKIM=1/true/yes` is
/// explicitly configured for local development. Defaults to `false` (fail closed)
/// so enclave/production outbound relays never silently fall back to plaintext
/// `dkim.json` persistence on disk.
pub fn allow_plaintext_dkim_disk_for_dev() -> bool {
    std::env::var("ELEKTRINE_DEV_ALLOW_PLAINTEXT_DKIM")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

/// Monarch FROST RFC 8463 Ed25519 DKIM signing configuration (`a=ed25519-sha256`).
///
/// The outbound MX holds ZERO Ed25519 DKIM private key material in RAM; every
/// secondary Ed25519 DKIM signature is produced by the `t-of-n` Monarch FROST
/// quorum (`key_id: "dkim"` by default) so single-box `tee.fail` cannot steal it.
#[derive(Clone, Debug)]
pub struct FrostEd25519DkimConfig {
    pub domain: String,
    pub selector: String,
    pub quorum: FrostQuorumConfig,
}

impl FrostEd25519DkimConfig {
    /// Loads optional FROST Ed25519 DKIM config from env (`MONARCH_FROST_DKIM_*`,
    /// `DKIM_FROST_DOMAIN`, `DKIM_FROST_SELECTOR` defaulting to `"ed25519"`).
    pub fn from_env(default_domain: &str) -> Option<Self> {
        let key_id = std::env::var("DKIM_FROST_KEY_ID")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "dkim".to_string());
        let quorum = FrostQuorumConfig::from_env(&key_id).ok()??;
        let domain = std::env::var("DKIM_FROST_DOMAIN")
            .ok()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| default_domain.trim().to_ascii_lowercase());
        let selector = std::env::var("DKIM_FROST_SELECTOR")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "ed25519".to_string());
        Some(Self {
            domain,
            selector,
            quorum,
        })
    }

    /// Returns the RFC 8463 DNS TXT value to publish at `<selector>._domainkey.<domain>`.
    #[allow(dead_code)]
    pub fn dns_txt_value(&self) -> String {
        format!(
            "v=DKIM1; k=ed25519; p={}",
            self.quorum.group_pubkey_base64()
        )
    }

    pub fn sign_dkim_header(&self, headers: &[&str], mime: &[u8]) -> Result<String, String> {
        let signer_key = FrostEd25519SigningKey::new(|digest| self.quorum.sign_sync(digest));
        DkimSigner::from_key(signer_key)
            .domain(&self.domain)
            .selector(&self.selector)
            .headers(headers.iter().copied())
            .sign(mime)
            .map(|sig| sig.to_header())
            .map_err(|e| format!("FROST Ed25519 DKIM signing failed: {e}"))
    }
}

/// Generic `mail_auth::crypto::SigningKey` adapter for RFC 8463 `ed25519-sha256`
/// delegating the 32-byte SHA-256 header digest to Monarch FROST (or test transport).
pub struct FrostEd25519SigningKey<F>
where
    F: Fn(&[u8]) -> Result<[u8; 64], String>,
{
    sign_fn: F,
}

impl<F> FrostEd25519SigningKey<F>
where
    F: Fn(&[u8]) -> Result<[u8; 64], String>,
{
    pub fn new(sign_fn: F) -> Self {
        Self { sign_fn }
    }
}

impl<F> SigningKey for FrostEd25519SigningKey<F>
where
    F: Fn(&[u8]) -> Result<[u8; 64], String>,
{
    type Hasher = MailSha256;

    fn sign(&self, input: impl Writable) -> mail_auth::Result<Vec<u8>> {
        let hash = self.hash(input);
        (self.sign_fn)(hash.as_ref())
            .map(|sig| sig.to_vec())
            .map_err(mail_auth::Error::Io)
    }

    fn algorithm(&self) -> Algorithm {
        Algorithm::Ed25519Sha256
    }

    fn heap_size(&self) -> usize {
        0
    }
}

/// Monarch 2-of-N Additive-Pair Threshold RSA-2048 DKIM signing config (`a=rsa-sha256`).
///
/// The outbound MX holds ZERO RSA DKIM private key material in RAM; every
/// `rsa-sha256` DKIM signature is produced by querying 2 Monarch nodes for
/// partial signatures and combining `s = (s_a * s_b) mod N` locally with
/// `s^e mod N == EM(digest)` verification.
#[derive(Clone)]
pub struct ThresholdRsaDkimConfig {
    pub domain: String,
    pub selector: String,
    pub key_id: String,
    pub nodes: Vec<(u16, String)>,
    pub api_key: Zeroizing<String>,
    pub modulus_be: Vec<u8>,
}

impl std::fmt::Debug for ThresholdRsaDkimConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ThresholdRsaDkimConfig")
            .field("domain", &self.domain)
            .field("selector", &self.selector)
            .field("key_id", &self.key_id)
            .field("nodes", &self.nodes.len())
            .finish()
    }
}

impl ThresholdRsaDkimConfig {
    pub fn from_env(default_domain: &str) -> Option<Self> {
        let mod_b64 = std::env::var("MONARCH_RSA_DKIM_MODULUS_B64")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())?;
        let modulus_be = BASE64.decode(mod_b64.as_bytes()).ok()?;
        if modulus_be.len() != THRESHOLD_RSA_MODULUS_BYTES {
            return None;
        }
        let key_id = std::env::var("MONARCH_RSA_DKIM_KEY_ID")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "dkim_rsa_elektrine_com".to_string());
        let domain = std::env::var("MONARCH_RSA_DKIM_DOMAIN")
            .ok()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| default_domain.trim().to_ascii_lowercase());
        let selector = std::env::var("MONARCH_RSA_DKIM_SELECTOR")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "monarch".to_string());
        let api_key = std::env::var("MONARCH_RSA_DKIM_API_KEY")
            .or_else(|_| std::env::var("MONARCH_ORACLE_API_KEY"))
            .or_else(|_| std::env::var("MTA_HTTP_API_KEY"))
            .or_else(|_| std::env::var("MTA_API_KEY"))
            .unwrap_or_default();

        let nodes = if let Ok(raw_nodes) = std::env::var("MONARCH_RSA_DKIM_NODES") {
            parse_node_url_pairs(&raw_nodes)
        } else {
            let urls: Vec<String> = std::env::var("MONARCH_ORACLE_URLS")
                .unwrap_or_default()
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect();
            let ids: Vec<u16> = std::env::var("MONARCH_ORACLE_NODE_IDS")
                .unwrap_or_default()
                .split(',')
                .filter_map(|s| s.trim().parse::<u16>().ok())
                .collect();
            if urls.len() == ids.len() {
                ids.into_iter().zip(urls).collect()
            } else {
                urls.into_iter()
                    .enumerate()
                    .map(|(idx, u)| ((idx + 1) as u16, u))
                    .collect()
            }
        };
        if nodes.len() < 2 {
            return None;
        }
        Some(Self {
            domain,
            selector,
            key_id,
            nodes,
            api_key: Zeroizing::new(api_key.trim().to_string()),
            modulus_be,
        })
    }

    pub fn sign_sha256_digest_sync(&self, digest: &[u8; 32]) -> Result<Vec<u8>, String> {
        self.sign_dkim_preimage_sync(digest, None)
    }

    pub fn sign_dkim_preimage_sync(
        &self,
        digest: &[u8; 32],
        canonical_headers: Option<&[u8]>,
    ) -> Result<Vec<u8>, String> {
        let api_key = self.api_key.clone();
        self.sign_dkim_preimage_with_transport(
            digest,
            canonical_headers,
            move |url, path, body| monarch_http_post_json(url, path, &api_key, body),
        )
    }

    pub fn sign_sha256_digest_with_transport<F>(
        &self,
        digest: &[u8; 32],
        transport: F,
    ) -> Result<Vec<u8>, String>
    where
        F: FnMut(&str, &str, &[u8]) -> Result<JsonValue, String>,
    {
        self.sign_dkim_preimage_with_transport(digest, None, transport)
    }

    pub fn sign_dkim_preimage_with_transport<F>(
        &self,
        digest: &[u8; 32],
        canonical_headers: Option<&[u8]>,
        mut transport: F,
    ) -> Result<Vec<u8>, String>
    where
        F: FnMut(&str, &str, &[u8]) -> Result<JsonValue, String>,
    {
        let digest_hex = HEXLOWER.encode(digest);
        let canonical_headers_b64 = canonical_headers.map(|b| BASE64.encode(b));
        let mut last_err = "no live Monarch RSA-DKIM node pair".to_string();
        for a in 0..self.nodes.len() {
            for b in (a + 1)..self.nodes.len() {
                let (id_a, ref url_a) = self.nodes[a];
                let (id_b, ref url_b) = self.nodes[b];
                let mut req_a = json!({
                    "key_id": self.key_id,
                    "peer_node_id": id_b,
                    "sha256_digest_hex": digest_hex,
                });
                let mut req_b = json!({
                    "key_id": self.key_id,
                    "peer_node_id": id_a,
                    "sha256_digest_hex": digest_hex,
                });
                if let Some(ref hdrs_b64) = canonical_headers_b64 {
                    req_a["canonical_headers_b64"] = json!(hdrs_b64);
                    req_b["canonical_headers_b64"] = json!(hdrs_b64);
                }
                let body_a = serde_json::to_vec(&req_a)
                    .map_err(|e| format!("serialize rsa-dkim req A failed: {e}"))?;
                let body_b = serde_json::to_vec(&req_b)
                    .map_err(|e| format!("serialize rsa-dkim req B failed: {e}"))?;

                let resp_a = match transport(url_a, "/api/v1/rsa-dkim/sign-partial", &body_a) {
                    Ok(v) => v,
                    Err(e) => {
                        last_err = format!("node {id_a} partial sign failed: {e}");
                        continue;
                    }
                };
                let resp_b = match transport(url_b, "/api/v1/rsa-dkim/sign-partial", &body_b) {
                    Ok(v) => v,
                    Err(e) => {
                        last_err = format!("node {id_b} partial sign failed: {e}");
                        continue;
                    }
                };
                let Some(pa_b64) = resp_a.get("partial_sig_b64").and_then(JsonValue::as_str) else {
                    last_err = format!("node {id_a} missing partial_sig_b64");
                    continue;
                };
                let Some(pb_b64) = resp_b.get("partial_sig_b64").and_then(JsonValue::as_str) else {
                    last_err = format!("node {id_b} missing partial_sig_b64");
                    continue;
                };
                let Ok(pa) = BASE64.decode(pa_b64.as_bytes()) else {
                    last_err = format!("node {id_a} bad base64 partial_sig_b64");
                    continue;
                };
                let Ok(pb) = BASE64.decode(pb_b64.as_bytes()) else {
                    last_err = format!("node {id_b} bad base64 partial_sig_b64");
                    continue;
                };
                match threshold_rsa_combine_and_verify(
                    &self.modulus_be,
                    THRESHOLD_RSA_EXPONENT_E,
                    digest,
                    &pa,
                    &pb,
                ) {
                    Ok(sig) => return Ok(sig),
                    Err(e) => {
                        last_err = format!("pair ({id_a},{id_b}) combine/verify failed: {e}");
                    }
                }
            }
        }
        Err(format!("Threshold RSA-2048 DKIM quorum failed: {last_err}"))
    }

    pub fn sign_dkim_header(&self, headers: &[&str], mime: &[u8]) -> Result<String, String> {
        let signer_key = ThresholdRsaSigningKey::new(|digest, canonical_headers| {
            self.sign_dkim_preimage_sync(digest, canonical_headers)
        });
        DkimSigner::from_key(signer_key)
            .domain(&self.domain)
            .selector(&self.selector)
            .headers(headers.iter().copied())
            .sign(mime)
            .map(|sig| sig.to_header())
            .map_err(|e| format!("Threshold RSA-2048 DKIM signing failed: {e}"))
    }
}

fn parse_node_url_pairs(raw: &str) -> Vec<(u16, String)> {
    raw.split(',')
        .filter_map(|entry| {
            let (id_str, url) = entry.trim().split_once('=')?;
            let id = id_str.trim().parse::<u16>().ok()?;
            let url = url.trim().to_string();
            if id == 0 || url.is_empty() {
                None
            } else {
                Some((id, url))
            }
        })
        .collect()
}

pub struct ThresholdRsaSigningKey<F>
where
    F: Fn(&[u8; 32], Option<&[u8]>) -> Result<Vec<u8>, String>,
{
    sign_fn: F,
}

impl<F> ThresholdRsaSigningKey<F>
where
    F: Fn(&[u8; 32], Option<&[u8]>) -> Result<Vec<u8>, String>,
{
    pub fn new(sign_fn: F) -> Self {
        Self { sign_fn }
    }
}

impl<F> SigningKey for ThresholdRsaSigningKey<F>
where
    F: Fn(&[u8; 32], Option<&[u8]>) -> Result<Vec<u8>, String>,
{
    type Hasher = MailSha256;

    fn sign(&self, input: impl Writable) -> mail_auth::Result<Vec<u8>> {
        let mut preimage = Vec::new();
        input.write(&mut preimage);
        let digest: [u8; 32] = sha2::Sha256::digest(&preimage).into();
        (self.sign_fn)(&digest, Some(&preimage)).map_err(mail_auth::Error::Io)
    }

    fn algorithm(&self) -> Algorithm {
        Algorithm::RsaSha256
    }

    fn heap_size(&self) -> usize {
        0
    }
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
    pub fn has_dkim_seal_key(&self) -> bool {
        self.dkim_seal_key.is_some()
    }

    pub fn with_dkim_seal_key(self: Arc<Self>, key: [u8; 32]) -> Arc<Self> {
        let mut inner = Arc::try_unwrap(self)
            .unwrap_or_else(|_| panic!("with_dkim_seal_key requires unique Arc"));
        inner.dkim_seal_key = Some(Zeroizing::new(key));
        Arc::new(inner)
    }

    /// Explicitly opts into plaintext `dkim.json` persistence for dev/unit tests only.
    pub fn with_allow_plaintext_dkim_for_dev(self: Arc<Self>, allow: bool) -> Arc<Self> {
        let mut inner = Arc::try_unwrap(self)
            .unwrap_or_else(|_| panic!("with_allow_plaintext_dkim_for_dev requires unique Arc"));
        inner.allow_plaintext_dkim_dev = allow;
        Arc::new(inner)
    }

    /// Generates an RSA-2048 DKIM signing keypair strictly inside enclave RAM,
    /// seals it at rest under `dkim_seal_key` (failing closed if `dkim_dir` is
    /// configured without `dkim_seal_key`), loads it into memory, and returns
    /// only the loaded public metadata. The private key never leaves `mta-outbound`
    /// and is zeroized immediately after sealing.
    pub async fn generate_enclave_dkim_domain(
        &self,
        domain: &str,
        selector: Option<&str>,
    ) -> Result<Arc<LoadedDomainDkim>, DkimDomainError> {
        use rsa::pkcs1::EncodeRsaPrivateKey as _;

        if self.dkim_dir.is_some() && self.dkim_seal_key.is_none() && !self.allow_plaintext_dkim_dev
        {
            return Err(DkimDomainError::Forbidden(
                "enclave DKIM persistence requires dkim_seal_key; refusing plaintext dkim.json fallback"
                    .to_string(),
            ));
        }

        let clean_domain = sanitize_domain_name(domain).map_err(DkimDomainError::Invalid)?;
        let raw_sel = selector
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(self.default_dkim_selector.as_str());
        let clean_selector = sanitize_selector_name(raw_sel).map_err(DkimDomainError::Invalid)?;

        let pem_zeroized =
            tokio::task::spawn_blocking(move || -> Result<Zeroizing<String>, String> {
                let (rsa_sk, _spki_pem) =
                    elektrine_core::edge_seal::generate_rsa_2048_spki_keypair()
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
            if self.dkim_seal_key.is_none() && !self.allow_plaintext_dkim_dev {
                return Err(DkimDomainError::Forbidden(
                    "DKIM disk persistence requires dkim_seal_key (set ELEKTRINE_DEV_ALLOW_PLAINTEXT_DKIM=1 only for local dev)"
                        .to_string(),
                ));
            }
            let base_dir_owned = base_dir.clone();
            let domain_owned = clean_domain.clone();
            let selector_owned = clean_selector.clone();
            let pem_owned = Zeroizing::new(private_key_pem.to_string());
            let seal_key_owned = self.dkim_seal_key.clone();
            let allow_plain = self.allow_plaintext_dkim_dev;
            tokio::task::spawn_blocking(move || {
                persist_dkim_key_on_disk_with_policy(
                    &base_dir_owned,
                    &domain_owned,
                    &selector_owned,
                    &pem_owned,
                    seal_key_owned.as_deref(),
                    allow_plain,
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

    pub(crate) async fn has_dkim_key_for_domain(&self, sender_domain: &str) -> bool {
        let domain_key = sender_domain.to_ascii_lowercase();
        {
            let guard = self.threshold_rsa_dkim.read().await;
            if guard
                .as_ref()
                .is_some_and(|cfg| cfg.domain.eq_ignore_ascii_case(&domain_key))
            {
                return true;
            }
        }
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
            let threshold_rsa_dkim = {
                let guard = self.threshold_rsa_dkim.read().await;
                guard
                    .as_ref()
                    .filter(|cfg| cfg.domain.eq_ignore_ascii_case(&domain_key))
                    .cloned()
            };

            let dkim_key = if threshold_rsa_dkim.is_some() {
                None
            } else {
                let guard = self.dkim_keys.read().await;
                guard.get(&domain_key).cloned()
            };

            if threshold_rsa_dkim.is_none() && dkim_key.is_none() {
                if require_dkim {
                    return Err(format!("DKIM signing key not loaded for {domain_key}"));
                }
                return Ok(owned_mime);
            }

            let frost_dkim = {
                let guard = self.frost_dkim.read().await;
                guard
                    .as_ref()
                    .filter(|cfg| cfg.domain.eq_ignore_ascii_case(&domain_key))
                    .cloned()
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

                let rsa_res = if let Some(ref trsa) = threshold_rsa_dkim {
                    trsa.sign_dkim_header(&signed_headers, &owned_mime)
                } else {
                    dkim_key
                        .as_ref()
                        .expect("checked Some above")
                        .sign_dkim_header(&signed_headers, &owned_mime)
                };

                match rsa_res {
                    Ok(rsa_sig_header) => {
                        // Optional secondary RFC 8463 Ed25519 DKIM signature via Monarch FROST
                        // (zero Ed25519 private key in outbound MX RAM).
                        let ed_sig_header = frost_dkim
                            .as_ref()
                            .and_then(|cfg| cfg.sign_dkim_header(&signed_headers, &owned_mime).ok())
                            .unwrap_or_default();
                        let mut out = Zeroizing::new(Vec::with_capacity(
                            ed_sig_header.len() + rsa_sig_header.len() + owned_mime.len(),
                        ));
                        out.extend_from_slice(ed_sig_header.as_bytes());
                        out.extend_from_slice(rsa_sig_header.as_bytes());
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
}
