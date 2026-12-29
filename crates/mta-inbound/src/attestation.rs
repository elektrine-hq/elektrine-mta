use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File};
use std::io::Read;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use data_encoding::{BASE64, HEXLOWER};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Map as JsonMap, Value as JsonValue, json};
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

use crate::error::AirlockError;
use crate::phoenix_bridge::PhoenixBridgeConfig;
use crate::secret_ram::SecretRamBuffer;
use elektrine_core::CoreError;
use elektrine_core::runtime_invariants::{RuntimeInvariants, collect_live_runtime_invariants};

pub const ATTESTATION_VERSION: &str = "mta-ram-attest-v1";
pub const SEAL_RECEIPT_VERSION: &str = "mta-seal-receipt-v1";
pub const RECEIVE_RECEIPT_VERSION: &str = "mta-receive-receipt-v1";
pub const INBOUND_SEV_SNP_REPORT_DATA_VERSION: &str = "v2";
pub const INBOUND_SEV_SNP_REPORT_DATA_VERSION_V3: &str = "v3";
pub const ATTESTATION_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(60);
const SENDER_HASH_SALT_ROTATION_SECS: u64 = 86_400;

struct DailySenderSalt {
    epoch_day: u64,
    salt: Zeroizing<[u8; 32]>,
}

impl DailySenderSalt {
    fn current_epoch_day(now: SystemTime) -> u64 {
        now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
            / SENDER_HASH_SALT_ROTATION_SECS
    }

    fn new_for_day(epoch_day: u64) -> Result<Self, AirlockError> {
        let mut salt = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *salt)
            .map_err(|_| AirlockError::Crypto(CoreError::EntropyUnavailable))?;
        Ok(Self { epoch_day, salt })
    }

    fn hash_with_current(&mut self, sender: &str, now: SystemTime) -> Option<String> {
        let trimmed = sender.trim().to_ascii_lowercase();
        if trimmed.is_empty() {
            return None;
        }
        let day = Self::current_epoch_day(now);
        if day != self.epoch_day {
            let mut fresh = Zeroizing::new([0u8; 32]);
            if getrandom::fill(&mut *fresh).is_ok() {
                self.salt = fresh;
                self.epoch_day = day;
            }
        }
        let mut hasher = Sha256::new();
        hasher.update(b"mta-sender-v1\0");
        hasher.update(*self.salt);
        hasher.update(b"\0");
        hasher.update(trimmed.as_bytes());
        Some(HEXLOWER.encode(&hasher.finalize()))
    }
}

#[derive(Clone)]
pub struct AttestationIdentity {
    signing_seed: Arc<Zeroizing<[u8; 32]>>,
    daily_sender_salt: Arc<Mutex<DailySenderSalt>>,
    public_key_b64: String,
    booted_at: String,
    boot_id: String,
    binary_sha256: String,
    kernel_release: String,
    hostname: String,
    role: String,
    country_code: Option<String>,
    mlockall_active: bool,
    memfd_secret_active: bool,
    cached_sev_snp_report: Option<String>,
    tls_spki_sha256: Option<String>,
    tls_key_enclave_generated: bool,
}

/// Optional TEE-attested security verdicts and Key Transparency metadata
/// signed inside a `mta-seal-receipt-v1` receipt so neither the app server
/// nor any proxy can alter authentication verdicts, spam score, or KT epoch
/// without invalidating the enclave's Ed25519 signature.
#[derive(Debug, Clone, Default)]
pub struct SealReceiptMetadata {
    pub spf: Option<String>,
    pub dkim: Option<String>,
    pub dmarc: Option<String>,
    pub spam_score: Option<f64>,
    pub kt_epoch: Option<u8>,
    pub kt_tree_size: Option<u64>,
    pub sender_hash: Option<String>,
}

fn clean_sha256_hex(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim().to_ascii_lowercase();
    if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(s)
    } else {
        None
    }
}

fn clean_auth_verdict(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim().to_ascii_lowercase();
    if s.is_empty()
        || s.len() > 32
        || !s
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return None;
    }
    Some(s)
}

fn format_spam_score(score: Option<f64>) -> Option<String> {
    let v = score?;
    if !v.is_finite() {
        return None;
    }
    Some(format!("{v:.2}"))
}

impl AttestationIdentity {
    pub fn capture(
        hostname: String,
        role: String,
        country_code: Option<String>,
        mlockall_active: bool,
    ) -> Result<Self, AirlockError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *seed)
            .map_err(|_| AirlockError::Crypto(CoreError::EntropyUnavailable))?;
        let signing_key = SigningKey::from_bytes(&seed);
        let public_key_b64 = BASE64.encode(signing_key.verifying_key().as_bytes());

        let booted_at = format_utc_iso8601(SystemTime::now());
        let boot_id = read_boot_id();
        let binary_sha256 = compute_self_binary_sha256();
        let kernel_release = read_kernel_release();
        let memfd_secret_active = probe_memfd_secret();
        let normalized_host = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
        let normalized_role = normalize_role(&role, &normalized_host);
        let normalized_country = normalize_country(country_code);
        let user_data = sev_snp_report_user_data_v2(
            &public_key_b64,
            &normalized_host,
            &normalized_role,
            &boot_id,
        );
        let cached_sev_snp_report = capture_sev_snp_report(user_data);
        let daily_sender_salt =
            DailySenderSalt::new_for_day(DailySenderSalt::current_epoch_day(SystemTime::now()))?;

        Ok(Self {
            signing_seed: Arc::new(seed),
            daily_sender_salt: Arc::new(Mutex::new(daily_sender_salt)),
            public_key_b64,
            booted_at,
            boot_id,
            binary_sha256,
            kernel_release,
            hostname: normalized_host,
            role: normalized_role,
            country_code: normalized_country,
            mlockall_active,
            memfd_secret_active,
            cached_sev_snp_report,
            tls_spki_sha256: None,
            tls_key_enclave_generated: false,
        })
    }

    /// Binds this MX's active TLS SubjectPublicKeyInfo SHA-256 (`TLSA 3 1 1`)
    /// and whether the private key was generated exclusively inside the TEE
    /// into the signed `mta-ram-attest-v1` attestation manifest.
    pub fn with_tls_identity(mut self, spki_sha256_hex: String, enclave_generated: bool) -> Self {
        let clean = spki_sha256_hex.trim().to_ascii_lowercase();
        if clean.len() == 64 && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
            self.tls_spki_sha256 = Some(clean);
            self.tls_key_enclave_generated = enclave_generated;
        }
        self
    }

    pub fn public_key_b64(&self) -> &str {
        &self.public_key_b64
    }

    /// Computes a non-reversible, daily-rotated RAM-salted sender commitment
    /// (`SHA-256("mta-sender-v1\0" || daily_salt || "\0" || sender_lower)`) for
    /// binding into `mta-seal-receipt-v1` without exposing plaintext sender
    /// addresses outside the enclave.
    pub fn daily_sender_hash(&self, sender: &str) -> Option<String> {
        let mut guard = self.daily_sender_salt.lock().ok()?;
        guard.hash_with_current(sender, SystemTime::now())
    }

    pub fn sign_seal_receipt(&self, sealed_payload: &JsonValue) -> Option<JsonValue> {
        self.sign_seal_receipt_bucketed(sealed_payload, 0)
    }

    pub fn sign_seal_receipt_bucketed(
        &self,
        sealed_payload: &JsonValue,
        bucket_secs: u64,
    ) -> Option<JsonValue> {
        self.sign_seal_receipt_with_metadata(
            sealed_payload,
            bucket_secs,
            &SealReceiptMetadata::default(),
        )
    }

    pub fn sign_seal_receipt_with_metadata(
        &self,
        sealed_payload: &JsonValue,
        bucket_secs: u64,
        meta: &SealReceiptMetadata,
    ) -> Option<JsonValue> {
        let payload_sha256 = canonical_sealed_payload_digest_hex(sealed_payload)?;
        let ts = bucket_unix_timestamp(SystemTime::now(), bucket_secs);
        let sealed_at = format_utc_iso8601(ts);
        Some(self.sign_seal_receipt_at_with_metadata(&payload_sha256, &sealed_at, meta))
    }

    pub fn sign_seal_receipt_at(&self, payload_sha256: &str, sealed_at: &str) -> JsonValue {
        self.sign_seal_receipt_at_with_metadata(
            payload_sha256,
            sealed_at,
            &SealReceiptMetadata::default(),
        )
    }

    pub fn sign_seal_receipt_at_with_metadata(
        &self,
        payload_sha256: &str,
        sealed_at: &str,
        meta: &SealReceiptMetadata,
    ) -> JsonValue {
        let mut fields = BTreeMap::new();
        fields.insert("boot_id".to_string(), self.boot_id.clone());
        fields.insert("hostname".to_string(), self.hostname.clone());
        fields.insert("payload_sha256".to_string(), payload_sha256.to_string());
        fields.insert("public_key".to_string(), self.public_key_b64.clone());
        fields.insert("role".to_string(), self.role.clone());
        fields.insert("sealed_at".to_string(), sealed_at.to_string());

        let clean_spf = clean_auth_verdict(meta.spf.as_deref());
        let clean_dkim = clean_auth_verdict(meta.dkim.as_deref());
        let clean_dmarc = clean_auth_verdict(meta.dmarc.as_deref());
        let clean_spam = format_spam_score(meta.spam_score);
        let clean_kt_epoch = meta.kt_epoch.map(|e| e.to_string());
        let clean_kt_tree_size = meta.kt_tree_size.map(|n| n.to_string());
        let clean_sender_hash = clean_sha256_hex(meta.sender_hash.as_deref());

        if let Some(ref v) = clean_dkim {
            fields.insert("dkim".to_string(), v.clone());
        }
        if let Some(ref v) = clean_dmarc {
            fields.insert("dmarc".to_string(), v.clone());
        }
        if let Some(ref v) = clean_kt_epoch {
            fields.insert("kt_epoch".to_string(), v.clone());
        }
        if let Some(ref v) = clean_kt_tree_size {
            fields.insert("kt_tree_size".to_string(), v.clone());
        }
        if let Some(ref v) = clean_sender_hash {
            fields.insert("sender_hash".to_string(), v.clone());
        }
        if let Some(ref v) = clean_spam {
            fields.insert("spam_score".to_string(), v.clone());
        }
        if let Some(ref v) = clean_spf {
            fields.insert("spf".to_string(), v.clone());
        }

        let canonical = build_seal_receipt_canonical_payload(&fields);
        let signing_key = SigningKey::from_bytes(&self.signing_seed);
        let sig = signing_key.sign(canonical.as_bytes());
        let sig_b64 = BASE64.encode(&sig.to_bytes());

        let mut receipt = serde_json::Map::new();
        receipt.insert("version".to_string(), json!(SEAL_RECEIPT_VERSION));
        receipt.insert("hostname".to_string(), json!(self.hostname));
        receipt.insert("role".to_string(), json!(self.role));
        receipt.insert("boot_id".to_string(), json!(self.boot_id));
        receipt.insert("public_key".to_string(), json!(self.public_key_b64));
        receipt.insert("payload_sha256".to_string(), json!(payload_sha256));
        receipt.insert("sealed_at".to_string(), json!(sealed_at));
        if let Some(v) = clean_spf {
            receipt.insert("spf".to_string(), json!(v));
        }
        if let Some(v) = clean_dkim {
            receipt.insert("dkim".to_string(), json!(v));
        }
        if let Some(v) = clean_dmarc {
            receipt.insert("dmarc".to_string(), json!(v));
        }
        if let Some(v) = clean_spam {
            receipt.insert("spam_score".to_string(), json!(v));
        }
        if let Some(v) = clean_kt_epoch {
            receipt.insert("kt_epoch".to_string(), json!(v));
        }
        if let Some(v) = clean_kt_tree_size {
            receipt.insert("kt_tree_size".to_string(), json!(v));
        }
        if let Some(v) = clean_sender_hash {
            receipt.insert("sender_hash".to_string(), json!(v));
        }
        receipt.insert("signature".to_string(), json!(sig_b64));
        JsonValue::Object(receipt)
    }

    pub fn sign_receive_receipt(&self, raw_sha256: &str, message_id: Option<&str>) -> JsonValue {
        let received_at = format_utc_iso8601(SystemTime::now());
        self.sign_receive_receipt_at(raw_sha256, message_id, &received_at)
    }

    pub fn sign_receive_receipt_at(
        &self,
        raw_sha256: &str,
        message_id: Option<&str>,
        received_at: &str,
    ) -> JsonValue {
        let clean_msg_id = message_id
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 256);

        let mut fields = BTreeMap::new();
        fields.insert("boot_id".to_string(), self.boot_id.clone());
        fields.insert("hostname".to_string(), self.hostname.clone());
        if let Some(mid) = clean_msg_id {
            fields.insert("message_id".to_string(), mid.to_string());
        }
        fields.insert("public_key".to_string(), self.public_key_b64.clone());
        fields.insert("raw_sha256".to_string(), raw_sha256.to_string());
        fields.insert("received_at".to_string(), received_at.to_string());
        fields.insert("role".to_string(), self.role.clone());

        let canonical = build_receive_receipt_canonical_payload(&fields);
        let signing_key = SigningKey::from_bytes(&self.signing_seed);
        let sig = signing_key.sign(canonical.as_bytes());
        let sig_b64 = BASE64.encode(&sig.to_bytes());

        let mut receipt = serde_json::Map::new();
        receipt.insert("version".to_string(), json!(RECEIVE_RECEIPT_VERSION));
        receipt.insert("hostname".to_string(), json!(self.hostname));
        receipt.insert("role".to_string(), json!(self.role));
        receipt.insert("boot_id".to_string(), json!(self.boot_id));
        receipt.insert("public_key".to_string(), json!(self.public_key_b64));
        receipt.insert("raw_sha256".to_string(), json!(raw_sha256));
        receipt.insert("received_at".to_string(), json!(received_at));
        if let Some(mid) = clean_msg_id {
            receipt.insert("message_id".to_string(), json!(mid));
        }
        receipt.insert("signature".to_string(), json!(sig_b64));
        JsonValue::Object(receipt)
    }

    pub fn build_signed_payload(&self) -> JsonValue {
        self.build_signed_payload_with_challenge(None)
    }

    /// Captures a fresh, challenge-bound `/dev/sev-guest` attestation report.
    /// Rejects empty/malformed challenges and NEVER falls back to an unchallenged
    /// cached boot report.
    pub fn capture_challenged_sev_snp_report(
        &self,
        challenge_nonce: &str,
    ) -> Result<String, AirlockError> {
        let clean = validate_challenge_nonce(challenge_nonce)?;
        let user_data = sev_snp_report_user_data_v3(
            &self.public_key_b64,
            &self.hostname,
            &self.role,
            &self.boot_id,
            clean,
        );
        capture_live_sev_snp_report(user_data).ok_or_else(|| {
            AirlockError::TlsConfig(
                "fresh challenge-bound /dev/sev-guest report unavailable".to_string(),
            )
        })
    }

    pub fn build_signed_payload_with_challenge(&self, challenge_nonce: Option<&str>) -> JsonValue {
        let attested_at = format_utc_iso8601(SystemTime::now());
        let swap_bytes = read_swap_bytes();
        let readonly_root = read_readonly_root();
        let rlimit_core_zero = check_rlimit_core_zero();
        // Probe live VmLck on Linux rather than blindly trusting a static boot-time bool.
        let mlockall_live = if cfg!(target_os = "linux") {
            self.mlockall_active && probe_mlockall_active()
        } else {
            self.mlockall_active
        };
        let (sev_snp_report, sev_snp_version, sev_snp_challenge) =
            if let Some(raw_nonce) = challenge_nonce {
                if let Ok(clean) = validate_challenge_nonce(raw_nonce) {
                    let ud = sev_snp_report_user_data_v3(
                        &self.public_key_b64,
                        &self.hostname,
                        &self.role,
                        &self.boot_id,
                        clean,
                    );
                    (
                        capture_live_sev_snp_report(ud),
                        Some(INBOUND_SEV_SNP_REPORT_DATA_VERSION_V3),
                        Some(clean.to_string()),
                    )
                } else {
                    (None, None, None)
                }
            } else {
                let rep = read_sev_snp_report().or_else(|| self.cached_sev_snp_report.clone());
                let ver = rep.as_ref().map(|_| INBOUND_SEV_SNP_REPORT_DATA_VERSION);
                (rep, ver, None)
            };
        let runtime_invariants = collect_live_runtime_invariants();

        self.sign_measurements(LiveMeasurements {
            attested_at,
            swap_bytes,
            readonly_root,
            rlimit_core_zero,
            mlockall_active_override: Some(mlockall_live),
            sev_snp_report,
            sev_snp_report_data_version: sev_snp_version,
            sev_snp_challenge_nonce: sev_snp_challenge,
            runtime_invariants,
        })
    }

    fn sign_measurements(&self, live: LiveMeasurements) -> JsonValue {
        let invariants_digest = live.runtime_invariants.invariants_digest_hex.clone();
        let ram_only =
            live.readonly_root && live.swap_bytes == 0 && live.runtime_invariants.all_passed;
        let effective_mlockall = live
            .mlockall_active_override
            .unwrap_or(self.mlockall_active);

        let mut canonical_fields = BTreeMap::new();
        canonical_fields.insert("attested_at".to_string(), live.attested_at.clone());
        canonical_fields.insert("binary_sha256".to_string(), self.binary_sha256.clone());
        canonical_fields.insert("boot_id".to_string(), self.boot_id.clone());
        canonical_fields.insert("booted_at".to_string(), self.booted_at.clone());
        if let Some(ref cc) = self.country_code {
            canonical_fields.insert("country_code".to_string(), cc.clone());
        }
        canonical_fields.insert("hostname".to_string(), self.hostname.clone());
        canonical_fields.insert("kernel_release".to_string(), self.kernel_release.clone());
        canonical_fields.insert(
            "memfd_secret_active".to_string(),
            self.memfd_secret_active.to_string(),
        );
        canonical_fields.insert(
            "mlockall_active".to_string(),
            effective_mlockall.to_string(),
        );
        canonical_fields.insert("ram_only".to_string(), ram_only.to_string());
        canonical_fields.insert("readonly_root".to_string(), live.readonly_root.to_string());
        canonical_fields.insert(
            "rlimit_core_zero".to_string(),
            live.rlimit_core_zero.to_string(),
        );
        canonical_fields.insert("role".to_string(), self.role.clone());
        canonical_fields.insert(
            "runtime_invariants_digest".to_string(),
            invariants_digest.clone(),
        );
        if let Some(ref report) = live.sev_snp_report {
            let ver = live
                .sev_snp_report_data_version
                .unwrap_or(INBOUND_SEV_SNP_REPORT_DATA_VERSION);
            if let Some(ref nonce) = live.sev_snp_challenge_nonce {
                canonical_fields.insert("sev_snp_challenge_nonce".to_string(), nonce.clone());
            }
            canonical_fields.insert("sev_snp_report".to_string(), report.clone());
            canonical_fields.insert("sev_snp_report_data_version".to_string(), ver.to_string());
        }
        canonical_fields.insert("swap_bytes".to_string(), live.swap_bytes.to_string());
        if let Some(ref spki) = self.tls_spki_sha256 {
            canonical_fields.insert(
                "tls_key_enclave_generated".to_string(),
                self.tls_key_enclave_generated.to_string(),
            );
            canonical_fields.insert("tls_spki_sha256".to_string(), spki.clone());
        }

        let canonical = build_canonical_payload(&canonical_fields);
        let signing_key = SigningKey::from_bytes(&self.signing_seed);
        let sig = signing_key.sign(canonical.as_bytes());
        let sig_b64 = BASE64.encode(&sig.to_bytes());

        let mut measurements = JsonMap::new();
        measurements.insert("hostname".into(), json!(self.hostname));
        measurements.insert("role".into(), json!(self.role));
        if let Some(ref cc) = self.country_code {
            measurements.insert("country_code".into(), json!(cc));
        }
        measurements.insert("ram_only".into(), json!(ram_only));
        measurements.insert("readonly_root".into(), json!(live.readonly_root));
        measurements.insert("mlockall_active".into(), json!(effective_mlockall));
        measurements.insert("rlimit_core_zero".into(), json!(live.rlimit_core_zero));
        measurements.insert(
            "memfd_secret_active".into(),
            json!(self.memfd_secret_active),
        );
        measurements.insert("swap_bytes".into(), json!(live.swap_bytes));
        measurements.insert("boot_id".into(), json!(self.boot_id));
        measurements.insert("kernel_release".into(), json!(self.kernel_release));
        measurements.insert("binary_sha256".into(), json!(self.binary_sha256));
        measurements.insert("booted_at".into(), json!(self.booted_at));
        measurements.insert("attested_at".into(), json!(live.attested_at));
        measurements.insert("runtime_invariants_digest".into(), json!(invariants_digest));
        if let Some(report) = live.sev_snp_report {
            let ver = live
                .sev_snp_report_data_version
                .unwrap_or(INBOUND_SEV_SNP_REPORT_DATA_VERSION);
            if let Some(nonce) = live.sev_snp_challenge_nonce {
                measurements.insert("sev_snp_challenge_nonce".into(), json!(nonce));
            }
            measurements.insert("sev_snp_report".into(), json!(report));
            measurements.insert("sev_snp_report_data_version".into(), json!(ver));
        }
        if let Some(ref spki) = self.tls_spki_sha256 {
            measurements.insert("tls_spki_sha256".into(), json!(spki));
            measurements.insert(
                "tls_key_enclave_generated".into(),
                json!(self.tls_key_enclave_generated),
            );
        }

        json!({
            "version": ATTESTATION_VERSION,
            "public_key": self.public_key_b64,
            "signature": sig_b64,
            "measurements": JsonValue::Object(measurements),
            "runtime_invariants": live.runtime_invariants,
            "runtime_invariants_digest": invariants_digest,
        })
    }
}

struct LiveMeasurements {
    attested_at: String,
    swap_bytes: u64,
    readonly_root: bool,
    rlimit_core_zero: bool,
    mlockall_active_override: Option<bool>,
    sev_snp_report: Option<String>,
    sev_snp_report_data_version: Option<&'static str>,
    sev_snp_challenge_nonce: Option<String>,
    runtime_invariants: RuntimeInvariants,
}

pub fn canonical_sealed_payload_digest_hex(payload: &JsonValue) -> Option<String> {
    if let Some(blob) = payload
        .get("blob")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        let mut hasher = Sha256::new();
        hasher.update(b"blob:");
        hasher.update(blob.as_bytes());
        return Some(HEXLOWER.encode(&hasher.finalize()));
    }
    if let Some(ct) = payload
        .get("ciphertext")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        let mut hasher = Sha256::new();
        hasher.update(b"ciphertext:");
        hasher.update(ct.as_bytes());
        return Some(HEXLOWER.encode(&hasher.finalize()));
    }
    if let Some(ct) = payload
        .get("ciphertext_b64")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        let mut hasher = Sha256::new();
        hasher.update(b"split_mx_2pc:");
        hasher.update(ct.as_bytes());
        return Some(HEXLOWER.encode(&hasher.finalize()));
    }
    if let (Some(iv), Some(start_seq), Some(blob_a), Some(blob_b), Some(records)) = (
        payload
            .get("client_app_iv_b64")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty()),
        payload.get("start_seq").and_then(|v| v.as_u64()),
        payload
            .get("sealed_key_a")
            .and_then(|v| v.get("blob"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty()),
        payload
            .get("sealed_key_b")
            .and_then(|v| v.get("blob"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty()),
        payload
            .get("records")
            .and_then(|v| v.as_array())
            .filter(|r| !r.is_empty()),
    ) {
        let mut hasher = Sha256::new();
        hasher.update(b"split_mx_sealed_records_v1:");
        hasher.update(iv.as_bytes());
        hasher.update(b":");
        hasher.update(start_seq.to_string().as_bytes());
        hasher.update(b":");
        hasher.update(blob_a.as_bytes());
        hasher.update(b":");
        hasher.update(blob_b.as_bytes());
        hasher.update(b":");
        for (idx, rec) in records.iter().enumerate() {
            let aad = rec.get("aad_b64").and_then(|v| v.as_str()).filter(|s| !s.is_empty())?;
            let body = rec.get("body_b64").and_then(|v| v.as_str()).filter(|s| !s.is_empty())?;
            if idx > 0 {
                hasher.update(b",");
            }
            hasher.update(aad.as_bytes());
            hasher.update(b".");
            hasher.update(body.as_bytes());
        }
        return Some(HEXLOWER.encode(&hasher.finalize()));
    }
    None
}

pub fn canonical_raw_payload_digest_hex(raw_bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"raw:");
    hasher.update(raw_bytes);
    HEXLOWER.encode(&hasher.finalize())
}

pub fn build_seal_receipt_canonical_payload(fields: &BTreeMap<String, String>) -> String {
    let mut out = String::with_capacity(256);
    out.push_str(SEAL_RECEIPT_VERSION);
    out.push('\n');
    for (k, v) in fields {
        out.push_str(k);
        out.push('=');
        out.push_str(v);
        out.push('\n');
    }
    out
}

pub fn build_receive_receipt_canonical_payload(fields: &BTreeMap<String, String>) -> String {
    let mut out = String::with_capacity(256);
    out.push_str(RECEIVE_RECEIPT_VERSION);
    out.push('\n');
    for (k, v) in fields {
        out.push_str(k);
        out.push('=');
        out.push_str(v);
        out.push('\n');
    }
    out
}

pub fn build_canonical_payload(fields: &BTreeMap<String, String>) -> String {
    let mut out = String::with_capacity(512);
    out.push_str(ATTESTATION_VERSION);
    out.push('\n');
    for (k, v) in fields {
        out.push_str(k);
        out.push('=');
        out.push_str(v);
        out.push('\n');
    }
    out
}

pub fn spawn_attestation_heartbeat(
    bridge_cfg: Arc<PhoenixBridgeConfig>,
    identity: Arc<AttestationIdentity>,
) {
    tokio::spawn(async move {
        let initial_delays = [
            Duration::from_secs(0),
            Duration::from_secs(5),
            Duration::from_secs(15),
            Duration::from_secs(30),
        ];

        let mut initial_ok = false;
        for delay in initial_delays {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            if post_once(&bridge_cfg, &identity).await {
                initial_ok = true;
                break;
            }
        }

        if !initial_ok {
            eprintln!("WARN: initial RAM attestation failed; will retry on heartbeat interval");
        }

        let mut ticker = tokio::time::interval(ATTESTATION_HEARTBEAT_INTERVAL);
        ticker.tick().await;

        loop {
            ticker.tick().await;
            let _ = post_once(&bridge_cfg, &identity).await;
        }
    });
}

async fn post_once(bridge_cfg: &PhoenixBridgeConfig, identity: &AttestationIdentity) -> bool {
    let payload = identity.build_signed_payload();
    let body = match serde_json::to_vec(&payload) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("WARN: failed to serialize RAM attestation payload: {err}");
            return false;
        }
    };

    match bridge_cfg.publish_ram_attestation(&body).await {
        Ok((200..=299, _resp)) => true,
        Ok((status, resp)) => {
            let preview = String::from_utf8_lossy(&resp[..resp.len().min(200)]);
            eprintln!("WARN: RAM attestation rejected by Phoenix (HTTP {status}): {preview}");
            false
        }
        Err(err) => {
            eprintln!("WARN: RAM attestation post failed: {err}");
            false
        }
    }
}

fn normalize_role(role: &str, hostname: &str) -> String {
    match role.trim().to_ascii_lowercase().as_str() {
        "primary" => "primary".to_string(),
        "backup" => "backup".to_string(),
        _ => {
            if hostname.starts_with("mail.") {
                "backup".to_string()
            } else {
                "primary".to_string()
            }
        }
    }
}

fn normalize_country(country: Option<String>) -> Option<String> {
    let raw = country?;
    let up = raw.trim().to_ascii_uppercase();
    if up.len() == 2 && up.bytes().all(|b| b.is_ascii_uppercase()) {
        Some(up)
    } else {
        None
    }
}

fn probe_memfd_secret() -> bool {
    SecretRamBuffer::allocate_with_policy(4096, false)
        .map(|buf| buf.uses_memfd_secret())
        .unwrap_or(false)
}

/// Parses `VmLck: <N> kB` from Linux `/proc/self/status`.
pub fn parse_proc_status_vmlck_kb(content: &str) -> Option<u64> {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("VmLck:") {
            let num = rest.split_whitespace().next()?;
            return num.parse::<u64>().ok();
        }
    }
    None
}

/// Probes whether this process actually has locked RAM pages (`VmLck > 0` in
/// `/proc/self/status` on Linux) rather than hardcoding `cfg!(target_os = "linux")`.
pub fn probe_mlockall_active() -> bool {
    #[cfg(target_os = "linux")]
    {
        fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|raw| parse_proc_status_vmlck_kb(&raw))
            .is_some_and(|kb| kb > 0)
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

fn read_boot_id() -> String {
    let instance_id = uuid::Uuid::new_v4();
    if let Ok(raw) = fs::read_to_string("/proc/sys/kernel/random/boot_id") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && trimmed.len() <= 90 {
            return format!("{trimmed}:{instance_id}");
        }
    }
    instance_id.to_string()
}

fn read_kernel_release() -> String {
    if let Ok(raw) = fs::read_to_string("/proc/sys/kernel/osrelease") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && trimmed.len() <= 128 {
            return trimmed.to_string();
        }
    }
    format!("{}-{}", env::consts::OS, env::consts::ARCH)
}

fn compute_self_binary_sha256() -> String {
    let path = if std::path::Path::new("/proc/self/exe").exists() {
        std::path::PathBuf::from("/proc/self/exe")
    } else if let Ok(p) = env::current_exe() {
        p
    } else {
        return "0".repeat(64);
    };

    match hash_file_sha256(&path) {
        Ok(hex) => hex,
        Err(_) => "0".repeat(64),
    }
}

fn hash_file_sha256(path: &std::path::Path) -> std::io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(HEXLOWER.encode(&hasher.finalize()))
}

fn parse_swap_read_result(res: std::io::Result<String>, fail_closed: bool) -> u64 {
    match res {
        Ok(content) => parse_proc_swaps(&content),
        Err(_) if fail_closed => u64::MAX,
        Err(_) => 0,
    }
}

fn read_swap_bytes() -> u64 {
    parse_swap_read_result(fs::read_to_string("/proc/swaps"), cfg!(target_os = "linux"))
}

pub fn parse_proc_swaps(content: &str) -> u64 {
    let mut total_kib: u64 = 0;
    for line in content.lines().skip(1) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(size_str) = trimmed.split_whitespace().nth(2) {
            total_kib = total_kib.saturating_add(size_str.parse::<u64>().unwrap_or(1));
        } else {
            total_kib = total_kib.saturating_add(1);
        }
    }
    total_kib.saturating_mul(1024)
}

fn read_readonly_root() -> bool {
    match fs::read_to_string("/proc/mounts") {
        Ok(content) => parse_proc_mounts_ro_root(&content),
        Err(_) => false,
    }
}

pub fn parse_proc_mounts_ro_root(content: &str) -> bool {
    let mut ro = false;
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let _dev = parts.next();
        let mount_point = parts.next();
        let _fstype = parts.next();
        let options = parts.next();
        if mount_point == Some("/")
            && let Some(opts) = options
        {
            ro = opts.split(',').any(|o| o == "ro");
        }
    }
    ro
}

fn check_rlimit_core_zero() -> bool {
    let mut rlim = libc::rlimit {
        rlim_cur: 1,
        rlim_max: 1,
    };
    // SAFETY: Standard POSIX getrlimit call for RLIMIT_CORE.
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut rlim) };
    rc == 0 && rlim.rlim_cur == 0 && rlim.rlim_max == 0
}

const SEV_SNP_REPORT_BYTES: usize = 1184;
const SEV_SNP_RESP_HEADER_BYTES: usize = 32;

#[repr(C)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct SnpGuestRequestIoctl {
    msg_version: u8,
    req_data: u64,
    resp_data: u64,
    exitinfo2: u64,
}

#[repr(C)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct SnpReportReq {
    user_data: [u8; 64],
    vmpl: u32,
    rsvd: [u8; 28],
}

#[repr(C)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct SnpReportResp {
    data: [u8; 4000],
}

pub fn sev_snp_report_user_data(public_key_b64: &str) -> [u8; 64] {
    Sha512::digest(public_key_b64.as_bytes()).into()
}

pub fn sev_snp_report_user_data_v2(
    public_key_b64: &str,
    hostname: &str,
    role: &str,
    boot_id: &str,
) -> [u8; 64] {
    let mut hasher = Sha512::new();
    hasher.update(b"mta-inbound-sev-snp-v2\0");
    hasher.update(public_key_b64.as_bytes());
    hasher.update(b"\0");
    hasher.update(hostname.as_bytes());
    hasher.update(b"\0");
    hasher.update(role.as_bytes());
    hasher.update(b"\0");
    hasher.update(boot_id.as_bytes());
    hasher.finalize().into()
}

pub fn sev_snp_report_user_data_v3(
    public_key_b64: &str,
    hostname: &str,
    role: &str,
    boot_id: &str,
    challenge_nonce: &str,
) -> [u8; 64] {
    let mut hasher = Sha512::new();
    hasher.update(b"mta-inbound-sev-snp-v3\0");
    hasher.update(public_key_b64.as_bytes());
    hasher.update(b"\0");
    hasher.update(hostname.as_bytes());
    hasher.update(b"\0");
    hasher.update(role.as_bytes());
    hasher.update(b"\0");
    hasher.update(boot_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(challenge_nonce.as_bytes());
    hasher.finalize().into()
}

fn validate_challenge_nonce(raw: &str) -> Result<&str, AirlockError> {
    let trimmed = raw.trim();
    if trimmed.len() < 16
        || trimmed.len() > 128
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(AirlockError::TlsConfig(
            "invalid SEV-SNP attestation challenge nonce".to_string(),
        ));
    }
    Ok(trimmed)
}

fn capture_live_sev_snp_report(user_data: [u8; 64]) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        open_and_ioctl_sev_guest(user_data)
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = user_data;
        None
    }
}

pub fn encode_sev_guest_response(raw_resp: &[u8]) -> Option<String> {
    if raw_resp.len() < SEV_SNP_RESP_HEADER_BYTES + SEV_SNP_REPORT_BYTES {
        return None;
    }
    let status = u32::from_le_bytes(raw_resp[0..4].try_into().ok()?);
    let report_size = u32::from_le_bytes(raw_resp[4..8].try_into().ok()?) as usize;
    if status != 0 || report_size != SEV_SNP_REPORT_BYTES {
        return None;
    }
    let end = SEV_SNP_RESP_HEADER_BYTES + report_size;
    Some(BASE64.encode(&raw_resp[SEV_SNP_RESP_HEADER_BYTES..end]))
}

fn capture_sev_snp_report(user_data: [u8; 64]) -> Option<String> {
    if let Some(explicit) = read_sev_snp_report() {
        return Some(explicit);
    }

    #[cfg(target_os = "linux")]
    {
        open_and_ioctl_sev_guest(user_data)
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = user_data;
        None
    }
}

#[cfg(target_os = "linux")]
fn open_and_ioctl_sev_guest(user_data: [u8; 64]) -> Option<String> {
    use std::fs::OpenOptions;
    use std::os::fd::AsRawFd;
    use std::path::Path;

    const SNP_GET_REPORT: u64 = 0xC020_5300;

    let path = Path::new("/dev/sev-guest");
    if !path.exists() {
        return None;
    }

    let file = match OpenOptions::new().read(true).write(true).open(path) {
        Ok(f) => f,
        Err(err) => {
            eprintln!("WARN: /dev/sev-guest present but open failed: {err}");
            return None;
        }
    };

    let req = SnpReportReq {
        user_data,
        vmpl: 0,
        rsvd: [0u8; 28],
    };
    let mut resp = SnpReportResp { data: [0u8; 4000] };
    let mut ioctl_arg = SnpGuestRequestIoctl {
        msg_version: 1,
        req_data: (&req as *const SnpReportReq) as u64,
        resp_data: (&mut resp as *mut SnpReportResp) as u64,
        exitinfo2: 0,
    };

    // SAFETY: Standard Linux `/dev/sev-guest` `SNP_GET_REPORT` ioctl with
    // properly aligned UAPI request and response structs kept alive across the call.
    let rc = unsafe {
        libc::ioctl(
            file.as_raw_fd(),
            SNP_GET_REPORT as libc::Ioctl,
            &mut ioctl_arg as *mut SnpGuestRequestIoctl,
        )
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        eprintln!(
            "WARN: /dev/sev-guest SNP_GET_REPORT ioctl failed ({err}, exitinfo2=0x{:x})",
            ioctl_arg.exitinfo2
        );
        return None;
    }

    let encoded = encode_sev_guest_response(&resp.data);
    if encoded.is_none() {
        let status = u32::from_le_bytes(resp.data[0..4].try_into().unwrap_or([0; 4]));
        let report_size = u32::from_le_bytes(resp.data[4..8].try_into().unwrap_or([0; 4]));
        eprintln!(
            "WARN: /dev/sev-guest returned invalid report envelope (status={status}, size={report_size})"
        );
    }
    encoded
}

#[cfg(test)]
fn read_sev_snp_report() -> Option<String> {
    if let Ok(raw) = env::var("ELEKTRINE_SEV_SNP_REPORT") {
        let trimmed = raw.trim();
        if trimmed.len() >= 16 && trimmed.len() <= 8192 && !trimmed.contains(['\n', '\r', '\0']) {
            return Some(trimmed.to_string());
        }
    }

    if let Ok(path) = env::var("ELEKTRINE_SEV_SNP_REPORT_PATH") {
        let trimmed_path = path.trim();
        if !trimmed_path.is_empty()
            && let Ok(raw) = fs::read_to_string(trimmed_path)
        {
            let trimmed = raw.trim();
            if trimmed.len() >= 16 && trimmed.len() <= 8192 && !trimmed.contains(['\n', '\r', '\0'])
            {
                return Some(trimmed.to_string());
            }
        }
    }

    None
}

#[cfg(not(test))]
fn read_sev_snp_report() -> Option<String> {
    None
}

pub fn bucket_unix_timestamp(ts: SystemTime, bucket_secs: u64) -> SystemTime {
    if bucket_secs == 0 {
        return ts;
    }
    let secs = ts
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let floored = secs - (secs % bucket_secs);
    UNIX_EPOCH + Duration::from_secs(floored)
}

pub fn format_utc_iso8601(ts: SystemTime) -> String {
    let secs = ts
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    #[test]
    fn format_utc_iso8601_matches_known_timestamps() {
        assert_eq!(format_utc_iso8601(UNIX_EPOCH), "1970-01-01T00:00:00Z");
        let ts = UNIX_EPOCH + Duration::from_secs(1_796_060_712);
        assert_eq!(format_utc_iso8601(ts), "2026-11-30T17:45:12Z");
    }

    #[test]
    fn parse_proc_swaps_handles_empty_and_active_swap() {
        let empty = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n";
        assert_eq!(parse_proc_swaps(empty), 0);

        let active = "Filename\tType\tSize\tUsed\tPriority\n/swapfile\tfile\t1048576\t0\t-2\n";
        assert_eq!(parse_proc_swaps(active), 1_048_576 * 1024);
    }

    #[test]
    fn parse_proc_mounts_detects_readonly_root() {
        let ro_mounts = "overlay / overlay ro,relatime,lowerdir=/a,upperdir=/b 0 0\nproc /proc proc rw,nosuid 0 0\n";
        assert!(parse_proc_mounts_ro_root(ro_mounts));

        let rw_mounts = "overlay / overlay rw,relatime 0 0\n";
        assert!(!parse_proc_mounts_ro_root(rw_mounts));
    }

    #[test]
    fn parse_swap_read_result_fails_closed_on_linux_errors() {
        let err = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied");
        assert_eq!(parse_swap_read_result(Err(err), true), u64::MAX);
        let err2 = std::io::Error::new(std::io::ErrorKind::NotFound, "missing");
        assert_eq!(parse_swap_read_result(Err(err2), false), 0);
    }

    #[test]
    fn signed_payload_verifies_canonical_ed25519_signature() {
        let identity = AttestationIdentity::capture(
            "mx.elektrine.com".to_string(),
            "primary".to_string(),
            Some("BG".to_string()),
            true,
        )
        .expect("capture attestation identity");

        let inv = RuntimeInvariants::from_inputs("", "SwapTotal: 0 kB\n", &[], &[]);
        let payload = identity.sign_measurements(LiveMeasurements {
            attested_at: "2026-11-30T17:45:12Z".to_string(),
            swap_bytes: 0,
            readonly_root: true,
            rlimit_core_zero: true,
            mlockall_active_override: None,
            sev_snp_report: None,
            sev_snp_report_data_version: None,
            sev_snp_challenge_nonce: None,
            runtime_invariants: inv.clone(),
        });

        assert_eq!(payload["version"], ATTESTATION_VERSION);
        assert_eq!(
            payload["runtime_invariants_digest"],
            inv.invariants_digest_hex
        );
        let parsed_inv: RuntimeInvariants =
            serde_json::from_value(payload["runtime_invariants"].clone()).unwrap();
        assert!(parsed_inv.verify_digest());
        assert_eq!(parsed_inv.invariants_digest_hex, inv.invariants_digest_hex);

        let pub_bytes = BASE64
            .decode(payload["public_key"].as_str().unwrap().as_bytes())
            .unwrap();
        let sig_bytes = BASE64
            .decode(payload["signature"].as_str().unwrap().as_bytes())
            .unwrap();

        let vk = VerifyingKey::from_bytes(&pub_bytes.try_into().unwrap()).unwrap();
        let sig = Signature::from_bytes(&sig_bytes.try_into().unwrap());

        let measurements = payload["measurements"].as_object().unwrap();
        let mut sorted = BTreeMap::new();
        for (k, v) in measurements {
            let s = match v {
                JsonValue::String(s) => s.clone(),
                JsonValue::Bool(b) => b.to_string(),
                JsonValue::Number(n) => n.to_string(),
                other => other.to_string(),
            };
            sorted.insert(k.clone(), s);
        }
        let canonical = build_canonical_payload(&sorted);
        assert!(vk.verify(canonical.as_bytes(), &sig).is_ok());

        let mut tampered_sorted = sorted.clone();
        tampered_sorted.insert("runtime_invariants_digest".to_string(), "f".repeat(64));
        let tampered_canonical = build_canonical_payload(&tampered_sorted);
        assert!(vk.verify(tampered_canonical.as_bytes(), &sig).is_err());

        assert_eq!(measurements["hostname"], "mx.elektrine.com");
        assert_eq!(measurements["country_code"], "BG");
        assert_eq!(measurements["role"], "primary");
        assert_eq!(measurements["swap_bytes"], 0);
        assert_eq!(
            measurements["runtime_invariants_digest"],
            inv.invariants_digest_hex
        );
    }

    #[test]
    fn sev_guest_uapi_structs_match_kernel_abi() {
        assert_eq!(std::mem::size_of::<SnpGuestRequestIoctl>(), 32);
        assert_eq!(std::mem::size_of::<SnpReportReq>(), 96);
        assert_eq!(std::mem::size_of::<SnpReportResp>(), 4000);

        let user_data = sev_snp_report_user_data("dGVzdC1wdWJrZXk=");
        assert_eq!(user_data.len(), 64);
        assert_ne!(user_data, [0u8; 64]);

        let mut buf = vec![0u8; 32 + 1184];
        buf[0..4].copy_from_slice(&0u32.to_le_bytes());
        buf[4..8].copy_from_slice(&1184u32.to_le_bytes());
        buf[32..32 + 64].copy_from_slice(&[0xAB; 64]);

        let b64 = encode_sev_guest_response(&buf).expect("valid response");
        let decoded = BASE64.decode(b64.as_bytes()).unwrap();
        assert_eq!(decoded.len(), 1184);
        assert_eq!(&decoded[0..64], &[0xAB; 64]);

        buf[0..4].copy_from_slice(&1u32.to_le_bytes());
        assert!(encode_sev_guest_response(&buf).is_none());
    }

    #[test]
    fn capture_generates_unique_boot_id_per_process_instance() {
        let id1 = AttestationIdentity::capture(
            "mx.elektrine.com".to_string(),
            "primary".to_string(),
            Some("BG".to_string()),
            false,
        )
        .expect("capture first identity");
        let id2 = AttestationIdentity::capture(
            "mx.elektrine.com".to_string(),
            "primary".to_string(),
            Some("BG".to_string()),
            false,
        )
        .expect("capture second identity");

        let inv = collect_live_runtime_invariants();
        let live = LiveMeasurements {
            attested_at: "2026-12-02T20:00:00Z".to_string(),
            swap_bytes: 0,
            readonly_root: true,
            rlimit_core_zero: true,
            mlockall_active_override: None,
            sev_snp_report: None,
            sev_snp_report_data_version: None,
            sev_snp_challenge_nonce: None,
            runtime_invariants: inv.clone(),
        };
        let p1 = id1.sign_measurements(LiveMeasurements {
            attested_at: live.attested_at.clone(),
            swap_bytes: live.swap_bytes,
            readonly_root: live.readonly_root,
            rlimit_core_zero: live.rlimit_core_zero,
            mlockall_active_override: None,
            sev_snp_report: None,
            sev_snp_report_data_version: None,
            sev_snp_challenge_nonce: None,
            runtime_invariants: inv,
        });
        let p2 = id2.sign_measurements(live);

        let b1 = p1["measurements"]["boot_id"].as_str().unwrap();
        let b2 = p2["measurements"]["boot_id"].as_str().unwrap();
        assert!(!b1.is_empty() && b1.len() <= 128);
        assert!(!b2.is_empty() && b2.len() <= 128);
        assert_ne!(b1, b2);
        assert_ne!(p1["public_key"], p2["public_key"]);

        if let Ok(raw) = fs::read_to_string("/proc/sys/kernel/random/boot_id") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && trimmed.len() <= 90 {
                let prefix = format!("{trimmed}:");
                assert!(b1.starts_with(&prefix));
                assert!(b2.starts_with(&prefix));
            }
        }
    }

    #[test]
    fn seal_receipt_signs_blob_and_ciphertext_digests_and_detects_tamper() {
        let identity = AttestationIdentity::capture(
            "mx.elektrine.com".to_string(),
            "primary".to_string(),
            Some("BG".to_string()),
            false,
        )
        .expect("capture attestation identity");

        let blob_payload = json!({ "v": 4, "blob": "YWJjMTIz" });
        let blob_digest = canonical_sealed_payload_digest_hex(&blob_payload).unwrap();
        assert_eq!(blob_digest.len(), 64);

        let ct_payload = json!({ "v": 2, "ciphertext": "ZW5jcnlwdGVk" });
        let ct_digest = canonical_sealed_payload_digest_hex(&ct_payload).unwrap();
        assert_eq!(ct_digest.len(), 64);
        assert_ne!(blob_digest, ct_digest);
        assert!(canonical_sealed_payload_digest_hex(&json!({})).is_none());

        let receipt = identity.sign_seal_receipt(&blob_payload).expect("receipt");
        assert_eq!(receipt["version"], SEAL_RECEIPT_VERSION);
        assert_eq!(receipt["hostname"], "mx.elektrine.com");
        assert_eq!(receipt["role"], "primary");
        assert_eq!(receipt["payload_sha256"], blob_digest);

        let pub_bytes = BASE64
            .decode(receipt["public_key"].as_str().unwrap().as_bytes())
            .unwrap();
        let sig_bytes = BASE64
            .decode(receipt["signature"].as_str().unwrap().as_bytes())
            .unwrap();
        let vk = VerifyingKey::from_bytes(&pub_bytes.try_into().unwrap()).unwrap();
        let sig = Signature::from_bytes(&sig_bytes.try_into().unwrap());

        let mut fields = BTreeMap::new();
        for key in [
            "boot_id",
            "hostname",
            "payload_sha256",
            "public_key",
            "role",
            "sealed_at",
        ] {
            fields.insert(key.to_string(), receipt[key].as_str().unwrap().to_string());
        }
        let canonical = build_seal_receipt_canonical_payload(&fields);
        assert!(vk.verify(canonical.as_bytes(), &sig).is_ok());

        fields.insert("hostname".to_string(), "mail.elektrine.com".to_string());
        let tampered = build_seal_receipt_canonical_payload(&fields);
        assert!(vk.verify(tampered.as_bytes(), &sig).is_err());
    }

    #[test]
    fn receive_receipt_signs_raw_digest_and_detects_tamper() {
        let identity = AttestationIdentity::capture(
            "mx.elektrine.com".to_string(),
            "primary".to_string(),
            Some("BG".to_string()),
            false,
        )
        .expect("capture attestation identity");

        let raw_digest = canonical_raw_payload_digest_hex(b"From: a@example.org\r\n\r\nhi\r\n");
        assert_eq!(raw_digest.len(), 64);

        let verify_receipt = |receipt: &JsonValue, expected_msg_id: Option<&str>| {
            let pub_bytes = BASE64
                .decode(receipt["public_key"].as_str().unwrap().as_bytes())
                .unwrap();
            let sig_bytes = BASE64
                .decode(receipt["signature"].as_str().unwrap().as_bytes())
                .unwrap();
            let vk = VerifyingKey::from_bytes(&pub_bytes.try_into().unwrap()).unwrap();
            let sig = Signature::from_bytes(&sig_bytes.try_into().unwrap());

            let mut fields = BTreeMap::new();
            for key in [
                "boot_id",
                "hostname",
                "public_key",
                "raw_sha256",
                "received_at",
                "role",
            ] {
                fields.insert(key.to_string(), receipt[key].as_str().unwrap().to_string());
            }
            if let Some(mid) = expected_msg_id {
                assert_eq!(receipt["message_id"], mid);
                fields.insert("message_id".to_string(), mid.to_string());
            } else {
                assert!(receipt.get("message_id").is_none());
            }
            let canonical = build_receive_receipt_canonical_payload(&fields);
            assert!(vk.verify(canonical.as_bytes(), &sig).is_ok());

            fields.insert("raw_sha256".to_string(), "0".repeat(64));
            let tampered = build_receive_receipt_canonical_payload(&fields);
            assert!(vk.verify(tampered.as_bytes(), &sig).is_err());
        };

        let with_id = identity.sign_receive_receipt(&raw_digest, Some("<msg-1@example.org>"));
        assert_eq!(with_id["version"], RECEIVE_RECEIPT_VERSION);
        assert_eq!(with_id["hostname"], "mx.elektrine.com");
        assert_eq!(with_id["role"], "primary");
        assert_eq!(with_id["raw_sha256"], raw_digest);
        verify_receipt(&with_id, Some("<msg-1@example.org>"));

        let without_id = identity.sign_receive_receipt(&raw_digest, Some("   "));
        verify_receipt(&without_id, None);
    }

    #[test]
    fn sev_snp_report_user_data_v2_binds_identity_fields() {
        let a = sev_snp_report_user_data_v2("pubA", "mx.elektrine.com", "primary", "boot-1");
        let b = sev_snp_report_user_data_v2("pubA", "mail.elektrine.com", "primary", "boot-1");
        let c = sev_snp_report_user_data_v2("pubA", "mx.elektrine.com", "backup", "boot-1");
        let d = sev_snp_report_user_data_v2("pubA", "mx.elektrine.com", "primary", "boot-2");
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, d);
    }

    #[test]
    fn ram_only_reflects_readonly_root_zero_swap_and_passing_invariants() {
        let identity = AttestationIdentity::capture(
            "mx.elektrine.com".to_string(),
            "primary".to_string(),
            Some("BG".to_string()),
            true,
        )
        .expect("capture attestation identity");

        let clean_net = "  sl local rem st\n   0: 00000000:0019 00000000:0000 0A 0:0 0:0 0 0 0 1\n";
        let clean_inv = RuntimeInvariants::from_inputs(
            "tmpfs /run tmpfs rw 0 0\n",
            "SwapTotal: 0 kB\n",
            &[],
            &[clean_net],
        );
        assert!(clean_inv.all_passed);

        let ok_payload = identity.sign_measurements(LiveMeasurements {
            attested_at: "2026-12-08T00:00:00Z".to_string(),
            swap_bytes: 0,
            readonly_root: true,
            rlimit_core_zero: true,
            mlockall_active_override: None,
            sev_snp_report: None,
            sev_snp_report_data_version: None,
            sev_snp_challenge_nonce: None,
            runtime_invariants: clean_inv.clone(),
        });
        assert_eq!(ok_payload["measurements"]["ram_only"], json!(true));

        let writable_root_payload = identity.sign_measurements(LiveMeasurements {
            attested_at: "2026-12-08T00:00:00Z".to_string(),
            swap_bytes: 0,
            readonly_root: false,
            rlimit_core_zero: true,
            mlockall_active_override: None,
            sev_snp_report: None,
            sev_snp_report_data_version: None,
            sev_snp_challenge_nonce: None,
            runtime_invariants: clean_inv.clone(),
        });
        assert_eq!(
            writable_root_payload["measurements"]["ram_only"],
            json!(false)
        );

        let nonzero_swap_payload = identity.sign_measurements(LiveMeasurements {
            attested_at: "2026-12-08T00:00:00Z".to_string(),
            swap_bytes: 4096,
            readonly_root: true,
            rlimit_core_zero: true,
            mlockall_active_override: None,
            sev_snp_report: None,
            sev_snp_report_data_version: None,
            sev_snp_challenge_nonce: None,
            runtime_invariants: clean_inv,
        });
        assert_eq!(
            nonzero_swap_payload["measurements"]["ram_only"],
            json!(false)
        );

        let dirty_inv = RuntimeInvariants::from_inputs(
            "/dev/vda1 / ext4 rw 0 0\n",
            "SwapTotal: 0 kB\n",
            &[],
            &[clean_net],
        );
        assert!(!dirty_inv.all_passed);
        let dirty_inv_payload = identity.sign_measurements(LiveMeasurements {
            attested_at: "2026-12-08T00:00:00Z".to_string(),
            swap_bytes: 0,
            readonly_root: true,
            rlimit_core_zero: true,
            mlockall_active_override: None,
            sev_snp_report: None,
            sev_snp_report_data_version: None,
            sev_snp_challenge_nonce: None,
            runtime_invariants: dirty_inv,
        });
        assert_eq!(dirty_inv_payload["measurements"]["ram_only"], json!(false));
    }

    #[test]
    fn probe_vmlck_and_challenged_sev_snp_binding_behave_honestly() {
        assert_eq!(
            parse_proc_status_vmlck_kb("Name:\tmta\nVmLck:\t       0 kB\n"),
            Some(0)
        );
        assert_eq!(
            parse_proc_status_vmlck_kb("Name:\tmta\nVmLck:\t   16384 kB\n"),
            Some(16384)
        );
        assert_eq!(
            parse_proc_status_vmlck_kb("Name:\tmta\nVmRSS:\t1000 kB\n"),
            None
        );

        let u1 = sev_snp_report_user_data_v3(
            "pubA",
            "mx.elektrine.com",
            "primary",
            "boot-1",
            "challenge-nonce-1111111111",
        );
        let u2 = sev_snp_report_user_data_v3(
            "pubA",
            "mx.elektrine.com",
            "primary",
            "boot-1",
            "challenge-nonce-2222222222",
        );
        let v2 = sev_snp_report_user_data_v2("pubA", "mx.elektrine.com", "primary", "boot-1");
        assert_ne!(u1, u2);
        assert_ne!(u1, v2);

        let identity = AttestationIdentity::capture(
            "mx.elektrine.com".to_string(),
            "primary".to_string(),
            Some("BG".to_string()),
            false,
        )
        .unwrap();
        // Empty / short / malformed challenge nonces must be rejected
        assert!(identity.capture_challenged_sev_snp_report("").is_err());
        assert!(identity.capture_challenged_sev_snp_report("short").is_err());
        assert!(
            identity
                .capture_challenged_sev_snp_report("bad nonce with spaces!!")
                .is_err()
        );
        // Without /dev/sev-guest hardware, challenged capture must fail closed (never reuse static cache)
        #[cfg(not(target_os = "linux"))]
        assert!(
            identity
                .capture_challenged_sev_snp_report("valid_challenge_nonce_123456")
                .is_err()
        );
    }

    #[test]
    fn seal_receipt_with_metadata_signs_verdicts_and_detects_tamper() {
        let identity = AttestationIdentity::capture(
            "mx.elektrine.com".to_string(),
            "primary".to_string(),
            Some("BG".to_string()),
            false,
        )
        .expect("capture attestation identity");

        let sealed_payload = json!({"blob": "c2VhbGVkLWJsb2I="});
        let sender_hash = identity
            .daily_sender_hash("Alice@Example.COM")
            .expect("daily sender hash");
        assert_eq!(sender_hash.len(), 64);
        assert_eq!(
            identity.daily_sender_hash("alice@example.com").as_deref(),
            Some(sender_hash.as_str())
        );
        assert_ne!(
            identity.daily_sender_hash("bob@example.com").as_deref(),
            Some(sender_hash.as_str())
        );
        assert!(identity.daily_sender_hash("   ").is_none());

        let meta = SealReceiptMetadata {
            spf: Some("Pass".to_string()),
            dkim: Some("pass".to_string()),
            dmarc: Some("none".to_string()),
            spam_score: Some(1.25),
            kt_epoch: Some(3),
            kt_tree_size: Some(18_536),
            sender_hash: Some(sender_hash.clone()),
        };
        let receipt = identity
            .sign_seal_receipt_with_metadata(&sealed_payload, 0, &meta)
            .expect("sign rich receipt");

        assert_eq!(receipt["spf"], "pass");
        assert_eq!(receipt["dkim"], "pass");
        assert_eq!(receipt["dmarc"], "none");
        assert_eq!(receipt["spam_score"], "1.25");
        assert_eq!(receipt["kt_epoch"], "3");
        assert_eq!(receipt["kt_tree_size"], "18536");
        assert_eq!(receipt["sender_hash"], sender_hash);

        let pub_bytes = BASE64
            .decode(receipt["public_key"].as_str().unwrap().as_bytes())
            .unwrap();
        let sig_bytes = BASE64
            .decode(receipt["signature"].as_str().unwrap().as_bytes())
            .unwrap();
        let vk = VerifyingKey::from_bytes(&pub_bytes.try_into().unwrap()).unwrap();
        let sig = Signature::from_bytes(&sig_bytes.try_into().unwrap());

        let mut fields = BTreeMap::new();
        for key in [
            "boot_id",
            "dkim",
            "dmarc",
            "hostname",
            "kt_epoch",
            "kt_tree_size",
            "payload_sha256",
            "public_key",
            "role",
            "sealed_at",
            "sender_hash",
            "spam_score",
            "spf",
        ] {
            fields.insert(key.to_string(), receipt[key].as_str().unwrap().to_string());
        }
        let canonical = build_seal_receipt_canonical_payload(&fields);
        assert!(vk.verify(canonical.as_bytes(), &sig).is_ok());

        // Tampering with an attested verdict or KT epoch breaks verification.
        let mut tampered_dkim = fields.clone();
        tampered_dkim.insert("dkim".to_string(), "fail".to_string());
        assert!(
            vk.verify(
                build_seal_receipt_canonical_payload(&tampered_dkim).as_bytes(),
                &sig
            )
            .is_err()
        );

        let mut tampered_epoch = fields;
        tampered_epoch.insert("kt_epoch".to_string(), "4".to_string());
        assert!(
            vk.verify(
                build_seal_receipt_canonical_payload(&tampered_epoch).as_bytes(),
                &sig
            )
            .is_err()
        );
    }
}
