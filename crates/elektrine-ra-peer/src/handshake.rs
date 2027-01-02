//! Mutual AMD SEV-SNP attested ephemeral X25519 key exchange, ChaCha20-Poly1305
//! frame encryption, and HTTP RA session signing/verification.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use data_encoding::{BASE64, HEXLOWER, HEXLOWER_PERMISSIVE};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use elektrine_core::hmac_sha256_slices;
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, X25519};
use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
use ring::rand::SystemRandom;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::sev_snp::{
    AmdGeneration, SevSnpAttestationBundle, SevSnpTcb, VerifiedReportSummary, VerifyOptions,
    capture_local_sev_snp_bundle, expected_peer_report_data, verify_sev_snp_bundle,
};

const MAX_VERIFIED_BUNDLE_CACHE: usize = 64;
const VERIFIED_BUNDLE_CACHE_TTL: Duration = Duration::from_secs(300);
const MAX_RA_HTTP_SESSIONS: usize = 256;
const MAX_RA_SESSIONS_PER_PEER: usize = 4;
const MAX_CLIENT_NONCE_REPLAY_ENTRIES: usize = 4_096;
const CLIENT_NONCE_REPLAY_TTL: Duration = Duration::from_secs(300);
const CLIENT_HELLO_MAX_SKEW_SECS: u64 = 60;
pub const DEFAULT_RA_HTTP_SESSION_TTL: Duration = Duration::from_secs(3600);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RaPeerMode {
    /// Disable hardware-attested peer auth.
    Off,
    /// Use mutual SEV-SNP peer auth whenever both peers support it; degrade gracefully
    /// to legacy HMAC during rolling UKI upgrades or non-SEV-SNP dev environments.
    Auto,
    /// Fail closed: require verified mutual AMD SEV-SNP peer auth on every connection.
    Required,
}

impl RaPeerMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Auto => "auto",
            Self::Required => "required",
        }
    }
}

pub fn parse_ra_mode_env(specific_var: &str, default: RaPeerMode) -> RaPeerMode {
    let raw = std::env::var(specific_var)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| {
            std::env::var("ELEKTRINE_RA_PEER_MODE")
                .ok()
                .filter(|v| !v.trim().is_empty())
        });
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("off" | "0" | "false" | "disabled") => RaPeerMode::Off,
        Some("required" | "strict" | "enforce" | "1" | "true") => RaPeerMode::Required,
        Some("auto" | "optional" | "observe") => RaPeerMode::Auto,
        _ => default,
    }
}

pub fn parse_allowed_measurements_env(var_name: &str) -> Vec<[u8; 48]> {
    let Ok(raw) = std::env::var(var_name) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for tok in raw.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
        let trimmed = tok.trim();
        if trimmed.len() == 96
            && let Ok(bytes) = HEXLOWER_PERMISSIVE.decode(trimmed.as_bytes())
            && bytes.len() == 48
        {
            let mut arr = [0u8; 48];
            arr.copy_from_slice(&bytes);
            out.push(arr);
        }
    }
    out
}

/// Parses active (non-retired) SEV-SNP launch measurements from `uki_measurements.json` bytes,
/// optionally filtered to entries whose `profile` matches `allowed_profiles`.
pub fn parse_uki_measurements_json(raw: &[u8], allowed_profiles: &[&str]) -> Vec<[u8; 48]> {
    let Ok(doc) = serde_json::from_slice::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    let Some(entries) = doc.get("measurements").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries {
        if !allowed_profiles.is_empty() {
            let Some(profile) = entry.get("profile").and_then(|v| v.as_str()) else {
                continue;
            };
            let norm = profile.trim();
            if !allowed_profiles
                .iter()
                .any(|p| p.eq_ignore_ascii_case(norm))
            {
                continue;
            }
        }
        let Some(hex_str) = entry.get("measurement").and_then(|v| v.as_str()) else {
            continue;
        };
        let trimmed = hex_str.trim();
        if trimmed.len() == 96
            && let Ok(bytes) = HEXLOWER_PERMISSIVE.decode(trimmed.as_bytes())
            && bytes.len() == 48
        {
            let mut arr = [0u8; 48];
            arr.copy_from_slice(&bytes);
            if !out.contains(&arr) {
                out.push(arr);
            }
        }
    }
    out
}

/// Loads pinned SEV-SNP measurements from `var_name`, falling back to `uki_measurements.json`
/// (`SEV_SNP_UKI_MEASUREMENTS_PATH`, `/etc/elektrine/uki_measurements.json`, or
/// `/etc/elektrine/security/uki_measurements.json`) filtered by `allowed_profiles`.
pub fn load_allowed_measurements_env_or_file(
    var_name: &str,
    allowed_profiles: &[&str],
) -> Vec<[u8; 48]> {
    let from_env = parse_allowed_measurements_env(var_name);
    if !from_env.is_empty() {
        return from_env;
    }
    let mut candidate_paths: Vec<String> = Vec::with_capacity(3);
    if let Ok(p) = std::env::var("SEV_SNP_UKI_MEASUREMENTS_PATH") {
        let trimmed = p.trim();
        if !trimmed.is_empty() {
            candidate_paths.push(trimmed.to_string());
        }
    }
    candidate_paths.push("/etc/elektrine/uki_measurements.json".to_string());
    candidate_paths.push("/etc/elektrine/security/uki_measurements.json".to_string());

    for path in candidate_paths {
        if let Ok(bytes) = std::fs::read(&path) {
            let parsed = parse_uki_measurements_json(&bytes, allowed_profiles);
            if !parsed.is_empty() {
                return parsed;
            }
        }
    }
    Vec::new()
}

pub fn parse_allow_v1_hello_env() -> bool {
    let raw = std::env::var("ELEKTRINE_RA_ALLOW_V1_HELLO")
        .ok()
        .filter(|v| !v.trim().is_empty());
    !matches!(
        raw.map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        Some("0" | "false" | "off" | "disabled" | "no")
    )
}

#[derive(Debug, Clone)]
pub struct RaVerifyPolicy {
    pub allowed_roles: Vec<String>,
    pub verify_opts: VerifyOptions,
    /// Allow legacy v1 `RaClientHello` (without `client_timestamp_unix`) during rolling UKI
    /// upgrades. Still enforces full mutual SEV-SNP verification and the 5-minute nonce replay
    /// cache. Set `ELEKTRINE_RA_ALLOW_V1_HELLO=0` once all UKI peers run v2.
    pub allow_legacy_v1_hello: bool,
}

impl RaVerifyPolicy {
    pub fn for_roles(roles: &[&str], allowed_measurements: Vec<[u8; 48]>) -> Self {
        let verify_opts = VerifyOptions {
            allowed_measurements,
            ..Default::default()
        };
        Self {
            allowed_roles: roles.iter().map(|r| r.trim().to_ascii_lowercase()).collect(),
            verify_opts,
            allow_legacy_v1_hello: parse_allow_v1_hello_env(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPeerIdentity {
    pub role: String,
    pub generation: AmdGeneration,
    pub measurement: [u8; 48],
    pub chip_id: [u8; 64],
    pub reported_tcb: SevSnpTcb,
    pub ed25519_pub: [u8; 32],
}

impl VerifiedPeerIdentity {
    pub fn measurement_hex(&self) -> String {
        HEXLOWER.encode(&self.measurement)
    }

    pub fn chip_id_fp(&self) -> String {
        let d = Sha256::digest(self.chip_id);
        HEXLOWER.encode(&d[..8])
    }
}

/// Boot-ephemeral enclave RA identity bound into an AMD SEV-SNP hardware report.
#[derive(Clone)]
pub struct LocalRaIdentity {
    role: String,
    signing_seed: Arc<Zeroizing<[u8; 32]>>,
    ed25519_pub: [u8; 32],
    bundle: Arc<SevSnpAttestationBundle>,
    bundle_hash: [u8; 32],
    verified_peer_cache: Arc<Mutex<VerifiedBundleCache>>,
    seen_client_nonces: Arc<Mutex<ClientNonceReplayCache>>,
}

struct VerifiedBundleCache {
    entries: HashMap<[u8; 32], (VerifiedReportSummary, Instant)>,
    order: VecDeque<[u8; 32]>,
}

impl VerifiedBundleCache {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get(&mut self, key: &[u8; 32]) -> Option<VerifiedReportSummary> {
        let now = Instant::now();
        if let Some((summary, expires_at)) = self.entries.get(key) {
            if *expires_at > now {
                return Some(summary.clone());
            }
            self.entries.remove(key);
        }
        None
    }

    fn insert(&mut self, key: [u8; 32], val: VerifiedReportSummary) {
        let now = Instant::now();
        self.entries.retain(|_, (_, exp)| *exp > now);
        self.order.retain(|k| self.entries.contains_key(k));
        if self.entries.contains_key(&key) {
            return;
        }
        if self.entries.len() >= MAX_VERIFIED_BUNDLE_CACHE
            && let Some(old) = self.order.pop_front()
        {
            self.entries.remove(&old);
        }
        self.entries
            .insert(key, (val, now + VERIFIED_BUNDLE_CACHE_TTL));
        self.order.push_back(key);
    }
}

struct ClientNonceReplayCache {
    seen: HashMap<[u8; 32], Instant>,
    order: VecDeque<([u8; 32], Instant)>,
}

impl ClientNonceReplayCache {
    fn new() -> Self {
        Self {
            seen: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn prune(&mut self, now: Instant) {
        while let Some((nonce, exp)) = self.order.front() {
            if *exp <= now {
                let n = *nonce;
                let e = *exp;
                self.order.pop_front();
                if self.seen.get(&n).copied() == Some(e) {
                    self.seen.remove(&n);
                }
            } else {
                break;
            }
        }
    }

    fn contains(&mut self, nonce: &[u8; 32]) -> bool {
        let now = Instant::now();
        self.prune(now);
        self.seen.get(nonce).is_some_and(|exp| *exp > now)
    }

    fn check_and_insert(&mut self, nonce: [u8; 32]) -> Result<(), &'static str> {
        let now = Instant::now();
        self.prune(now);
        if self.seen.contains_key(&nonce) {
            return Err("replayed RA client_nonce");
        }
        if self.seen.len() >= MAX_CLIENT_NONCE_REPLAY_ENTRIES {
            return Err("RA client_nonce replay cache saturated");
        }
        let exp = now + CLIENT_NONCE_REPLAY_TTL;
        self.seen.insert(nonce, exp);
        self.order.push_back((nonce, exp));
        Ok(())
    }
}

impl LocalRaIdentity {
    /// Captures a fresh boot-ephemeral Ed25519 key bound into a live AMD SEV-SNP report.
    pub fn capture_live(role: &str) -> Result<Self, String> {
        let norm_role = role.trim().to_ascii_lowercase();
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *seed).map_err(|e| format!("CSPRNG failed: {e}"))?;
        let signing_key = SigningKey::from_bytes(&seed);
        let ed25519_pub = signing_key.verifying_key().to_bytes();
        let report_data = expected_peer_report_data(&norm_role, &ed25519_pub);
        let bundle = capture_local_sev_snp_bundle(&report_data)?;
        Ok(Self::from_parts(norm_role, seed, ed25519_pub, bundle))
    }

    /// Constructs a `LocalRaIdentity` from explicit parts (used by tests with synthetic chains).
    pub fn from_parts(
        role: String,
        signing_seed: Zeroizing<[u8; 32]>,
        ed25519_pub: [u8; 32],
        bundle: SevSnpAttestationBundle,
    ) -> Self {
        let bundle_hash = bundle.sha256_digest();
        Self {
            role: role.trim().to_ascii_lowercase(),
            signing_seed: Arc::new(signing_seed),
            ed25519_pub,
            bundle: Arc::new(bundle),
            bundle_hash,
            verified_peer_cache: Arc::new(Mutex::new(VerifiedBundleCache::new())),
            seen_client_nonces: Arc::new(Mutex::new(ClientNonceReplayCache::new())),
        }
    }

    pub fn role(&self) -> &str {
        &self.role
    }

    pub fn ed25519_pub(&self) -> [u8; 32] {
        self.ed25519_pub
    }

    pub fn bundle(&self) -> &SevSnpAttestationBundle {
        &self.bundle
    }

    fn sign(&self, msg: &[u8]) -> [u8; 64] {
        let sk = SigningKey::from_bytes(&self.signing_seed);
        sk.sign(msg).to_bytes()
    }

    fn verify_peer_bundle_cached(
        &self,
        role: &str,
        ed25519_pub: &[u8; 32],
        bundle: &SevSnpAttestationBundle,
        policy: &RaVerifyPolicy,
    ) -> Result<VerifiedPeerIdentity, String> {
        let norm_role = role.trim().to_ascii_lowercase();
        if !policy.allowed_roles.is_empty() && !policy.allowed_roles.iter().any(|r| r == &norm_role)
        {
            return Err(format!("peer RA role '{norm_role}' is not allowed"));
        }

        let expected_rd = expected_peer_report_data(&norm_role, ed25519_pub);
        let mut cache_key_hasher = Sha256::new();
        cache_key_hasher.update(bundle.sha256_digest());
        cache_key_hasher.update(expected_rd);
        cache_key_hasher.update(if policy.verify_opts.enforce_tcb_floors {
            [1u8]
        } else {
            [0u8]
        });
        cache_key_hasher.update(if policy.verify_opts.allow_unpinned_measurements {
            [1u8]
        } else {
            [0u8]
        });
        for m in &policy.verify_opts.allowed_measurements {
            cache_key_hasher.update(m);
        }
        let cache_key: [u8; 32] = cache_key_hasher.finalize().into();

        if let Ok(mut guard) = self.verified_peer_cache.lock()
            && let Some(summary) = guard.get(&cache_key)
        {
            return Ok(VerifiedPeerIdentity {
                role: norm_role,
                generation: summary.generation,
                measurement: summary.measurement,
                chip_id: summary.chip_id,
                reported_tcb: summary.reported_tcb,
                ed25519_pub: *ed25519_pub,
            });
        }

        let summary = verify_sev_snp_bundle(bundle, &expected_rd, &policy.verify_opts)?;
        if let Ok(mut guard) = self.verified_peer_cache.lock() {
            guard.insert(cache_key, summary.clone());
        }
        Ok(VerifiedPeerIdentity {
            role: norm_role,
            generation: summary.generation,
            measurement: summary.measurement,
            chip_id: summary.chip_id,
            reported_tcb: summary.reported_tcb,
            ed25519_pub: *ed25519_pub,
        })
    }

    /// Initiates a mutual SEV-SNP RA handshake as the client (v2 with signed client timestamp).
    pub fn begin_client_handshake(
        &self,
        context: &str,
    ) -> Result<(RaHandshakeState, RaClientHello), String> {
        self.begin_client_handshake_with_version(context, 2)
    }

    /// Initiates a legacy v1 mutual SEV-SNP RA handshake for rolling UKI upgrades against
    /// pre-v2 peers that have not yet rolled forward.
    pub fn begin_client_handshake_v1(
        &self,
        context: &str,
    ) -> Result<(RaHandshakeState, RaClientHello), String> {
        self.begin_client_handshake_with_version(context, 1)
    }

    fn begin_client_handshake_with_version(
        &self,
        context: &str,
        version: u8,
    ) -> Result<(RaHandshakeState, RaClientHello), String> {
        let mut client_nonce = [0u8; 32];
        getrandom::fill(&mut client_nonce).map_err(|e| format!("CSPRNG failed: {e}"))?;

        let rng = SystemRandom::new();
        let eph_priv = EphemeralPrivateKey::generate(&X25519, &rng)
            .map_err(|_| "ephemeral X25519 keygen failed".to_string())?;
        let eph_pub_bytes = eph_priv
            .compute_public_key()
            .map_err(|_| "ephemeral X25519 pubkey failed".to_string())?;
        let mut client_eph_x25519 = [0u8; 32];
        client_eph_x25519.copy_from_slice(eph_pub_bytes.as_ref());

        let (client_timestamp_unix, sig_input) = if version == 2 {
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| "system clock before UNIX_EPOCH".to_string())?
                .as_secs();
            let input = build_c2s_sig_input_v2(
                context,
                &self.role,
                &client_nonce,
                ts,
                &client_eph_x25519,
                &self.bundle_hash,
            );
            (Some(ts), input)
        } else {
            let input = build_c2s_sig_input_v1(
                context,
                &self.role,
                &client_nonce,
                &client_eph_x25519,
                &self.bundle_hash,
            );
            (None, input)
        };
        let client_sig = self.sign(&sig_input);

        let hello = RaClientHello {
            version,
            role: self.role.clone(),
            client_nonce_b64: BASE64.encode(&client_nonce),
            client_timestamp_unix,
            client_eph_x25519_b64: BASE64.encode(&client_eph_x25519),
            client_ed25519_pub_b64: BASE64.encode(&self.ed25519_pub),
            client_sig_b64: BASE64.encode(&client_sig),
            bundle: (*self.bundle).clone(),
        };
        let state = RaHandshakeState {
            context: context.to_string(),
            client_nonce,
            client_eph_priv: eph_priv,
            client_eph_pub: client_eph_x25519,
            client_bundle_hash: self.bundle_hash,
        };
        Ok((state, hello))
    }

    /// Processes a `RaClientHello` on the server, verifies the client's AMD SEV-SNP bundle
    /// and Ed25519 signature, derives forward-secret keys, and returns `(RaServerHello, RaSessionKeys)`.
    pub fn respond_server_handshake(
        &self,
        context: &str,
        hello: &RaClientHello,
        policy: &RaVerifyPolicy,
        psk: Option<&[u8]>,
    ) -> Result<(RaServerHello, RaSessionKeys), String> {
        let verified_v2_ts = match hello.version {
            2 => {
                let ts = hello.client_timestamp_unix.ok_or_else(|| {
                    "RA v2 client hello missing client_timestamp_unix".to_string()
                })?;
                let now_unix = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| "system clock before UNIX_EPOCH".to_string())?
                    .as_secs();
                if now_unix.abs_diff(ts) > CLIENT_HELLO_MAX_SKEW_SECS {
                    return Err(format!(
                        "RA client_timestamp_unix {ts} outside allowed +/-{CLIENT_HELLO_MAX_SKEW_SECS}s window"
                    ));
                }
                Some(ts)
            }
            1 => {
                if !policy.allow_legacy_v1_hello {
                    return Err(
                        "unsupported RA client hello version 1 (legacy v1 disabled)".to_string()
                    );
                }
                if hello.client_timestamp_unix.is_some() {
                    return Err("unexpected client_timestamp_unix in RA v1 client hello".to_string());
                }
                None
            }
            other => {
                return Err(format!("unsupported RA client hello version {other}"));
            }
        };
        let client_nonce: [u8; 32] = decode_b64_fixed(&hello.client_nonce_b64, "client_nonce")?;
        {
            let mut guard = self
                .seen_client_nonces
                .lock()
                .map_err(|_| "RA nonce cache lock poisoned".to_string())?;
            if guard.contains(&client_nonce) {
                return Err("replayed RA client_nonce".to_string());
            }
        }
        let client_eph_pub: [u8; 32] =
            decode_b64_fixed(&hello.client_eph_x25519_b64, "client_eph_x25519")?;
        let client_ed25519_pub: [u8; 32] =
            decode_b64_fixed(&hello.client_ed25519_pub_b64, "client_ed25519_pub")?;
        let client_sig: [u8; 64] = decode_b64_fixed(&hello.client_sig_b64, "client_sig")?;

        let client_bundle_hash = hello.bundle.sha256_digest();
        let sig_input = match verified_v2_ts {
            Some(ts) => build_c2s_sig_input_v2(
                context,
                &hello.role,
                &client_nonce,
                ts,
                &client_eph_pub,
                &client_bundle_hash,
            ),
            None => build_c2s_sig_input_v1(
                context,
                &hello.role,
                &client_nonce,
                &client_eph_pub,
                &client_bundle_hash,
            ),
        };
        verify_ed25519_sig(&client_ed25519_pub, &sig_input, &client_sig)
            .map_err(|_| "peer RA client Ed25519 signature invalid".to_string())?;

        let peer = self.verify_peer_bundle_cached(
            &hello.role,
            &client_ed25519_pub,
            &hello.bundle,
            policy,
        )?;

        {
            let mut guard = self
                .seen_client_nonces
                .lock()
                .map_err(|_| "RA nonce cache lock poisoned".to_string())?;
            guard
                .check_and_insert(client_nonce)
                .map_err(str::to_string)?;
        }

        let mut server_nonce = [0u8; 32];
        getrandom::fill(&mut server_nonce).map_err(|e| format!("CSPRNG failed: {e}"))?;

        let rng = SystemRandom::new();
        let server_eph_priv = EphemeralPrivateKey::generate(&X25519, &rng)
            .map_err(|_| "server ephemeral X25519 keygen failed".to_string())?;
        let server_eph_pub_bytes = server_eph_priv
            .compute_public_key()
            .map_err(|_| "server ephemeral X25519 pubkey failed".to_string())?;
        let mut server_eph_pub = [0u8; 32];
        server_eph_pub.copy_from_slice(server_eph_pub_bytes.as_ref());

        let s2c_sig_input = build_s2c_sig_input(
            context,
            &self.role,
            &client_nonce,
            &server_nonce,
            &client_eph_pub,
            &server_eph_pub,
            &client_bundle_hash,
            &self.bundle_hash,
        );
        let server_sig = self.sign(&s2c_sig_input);

        let keys = derive_ra_session_keys(
            server_eph_priv,
            &client_eph_pub,
            context,
            &client_nonce,
            &server_nonce,
            &client_eph_pub,
            &server_eph_pub,
            &client_bundle_hash,
            &self.bundle_hash,
            psk,
            peer,
        )?;

        let resp = RaServerHello {
            version: 1,
            role: self.role.clone(),
            server_nonce_b64: BASE64.encode(&server_nonce),
            server_eph_x25519_b64: BASE64.encode(&server_eph_pub),
            server_ed25519_pub_b64: BASE64.encode(&self.ed25519_pub),
            server_sig_b64: BASE64.encode(&server_sig),
            bundle: (*self.bundle).clone(),
        };
        Ok((resp, keys))
    }

    /// Completes the client side of a mutual SEV-SNP RA handshake by verifying the server's
    /// AMD SEV-SNP bundle + transcript-bound Ed25519 signature and deriving forward-secret keys.
    pub fn finish_client_handshake(
        &self,
        state: RaHandshakeState,
        server_hello: &RaServerHello,
        policy: &RaVerifyPolicy,
        psk: Option<&[u8]>,
    ) -> Result<RaSessionKeys, String> {
        if server_hello.version != 1 {
            return Err(format!(
                "unsupported RA server hello version {}",
                server_hello.version
            ));
        }
        let server_nonce: [u8; 32] =
            decode_b64_fixed(&server_hello.server_nonce_b64, "server_nonce")?;
        let server_eph_pub: [u8; 32] =
            decode_b64_fixed(&server_hello.server_eph_x25519_b64, "server_eph_x25519")?;
        let server_ed25519_pub: [u8; 32] =
            decode_b64_fixed(&server_hello.server_ed25519_pub_b64, "server_ed25519_pub")?;
        let server_sig: [u8; 64] = decode_b64_fixed(&server_hello.server_sig_b64, "server_sig")?;

        let server_bundle_hash = server_hello.bundle.sha256_digest();
        let s2c_sig_input = build_s2c_sig_input(
            &state.context,
            &server_hello.role,
            &state.client_nonce,
            &server_nonce,
            &state.client_eph_pub,
            &server_eph_pub,
            &state.client_bundle_hash,
            &server_bundle_hash,
        );
        verify_ed25519_sig(&server_ed25519_pub, &s2c_sig_input, &server_sig)
            .map_err(|_| "peer RA server Ed25519 signature invalid".to_string())?;

        let peer = self.verify_peer_bundle_cached(
            &server_hello.role,
            &server_ed25519_pub,
            &server_hello.bundle,
            policy,
        )?;

        derive_ra_session_keys(
            state.client_eph_priv,
            &server_eph_pub,
            &state.context,
            &state.client_nonce,
            &server_nonce,
            &state.client_eph_pub,
            &server_eph_pub,
            &state.client_bundle_hash,
            &server_bundle_hash,
            psk,
            peer,
        )
    }
}

pub struct RaHandshakeState {
    context: String,
    client_nonce: [u8; 32],
    client_eph_priv: EphemeralPrivateKey,
    client_eph_pub: [u8; 32],
    client_bundle_hash: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RaClientHello {
    pub version: u8,
    pub role: String,
    pub client_nonce_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_timestamp_unix: Option<u64>,
    pub client_eph_x25519_b64: String,
    pub client_ed25519_pub_b64: String,
    pub client_sig_b64: String,
    pub bundle: SevSnpAttestationBundle,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RaServerHello {
    pub version: u8,
    pub role: String,
    pub server_nonce_b64: String,
    pub server_eph_x25519_b64: String,
    pub server_ed25519_pub_b64: String,
    pub server_sig_b64: String,
    pub bundle: SevSnpAttestationBundle,
}

#[derive(Clone)]
pub struct RaSessionKeys {
    pub session_id: [u8; 32],
    pub c2s_aead_key: Zeroizing<[u8; 32]>,
    pub s2c_aead_key: Zeroizing<[u8; 32]>,
    pub session_mac_key: Zeroizing<[u8; 32]>,
    pub peer: VerifiedPeerIdentity,
}

impl RaSessionKeys {
    pub fn session_id_hex(&self) -> String {
        HEXLOWER.encode(&self.session_id)
    }
}

/// Per-frame ChaCha20-Poly1305 AEAD wrapper keyed from `RaSessionKeys`.
pub struct RaAeadCipher {
    send_key: LessSafeKey,
    recv_key: LessSafeKey,
    session_id: [u8; 32],
    send_dir_byte: u8,
    recv_dir_byte: u8,
}

impl RaAeadCipher {
    pub fn new(keys: &RaSessionKeys, is_client: bool) -> Result<Self, String> {
        let (sk_bytes, rk_bytes, send_dir_byte, recv_dir_byte) = if is_client {
            (&*keys.c2s_aead_key, &*keys.s2c_aead_key, 0x01u8, 0x02u8)
        } else {
            (&*keys.s2c_aead_key, &*keys.c2s_aead_key, 0x02u8, 0x01u8)
        };
        let send_key = LessSafeKey::new(
            UnboundKey::new(&CHACHA20_POLY1305, sk_bytes)
                .map_err(|_| "invalid RA send AEAD key".to_string())?,
        );
        let recv_key = LessSafeKey::new(
            UnboundKey::new(&CHACHA20_POLY1305, rk_bytes)
                .map_err(|_| "invalid RA recv AEAD key".to_string())?,
        );
        Ok(Self {
            send_key,
            recv_key,
            session_id: keys.session_id,
            send_dir_byte,
            recv_dir_byte,
        })
    }

    fn nonce_for(dir_byte: u8, seq: u64) -> Nonce {
        let mut n = [0u8; 12];
        n[0] = dir_byte;
        n[4..12].copy_from_slice(&seq.to_be_bytes());
        Nonce::assume_unique_for_key(n)
    }

    fn aad_for(&self, dir_byte: u8, seq: u64) -> [u8; 41] {
        let mut aad = [0u8; 41];
        aad[0..32].copy_from_slice(&self.session_id);
        aad[32] = dir_byte;
        aad[33..41].copy_from_slice(&seq.to_be_bytes());
        aad
    }

    pub fn seal(&self, seq: u64, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let mut buf = Vec::with_capacity(plaintext.len() + 16);
        buf.extend_from_slice(plaintext);
        let nonce = Self::nonce_for(self.send_dir_byte, seq);
        let aad = self.aad_for(self.send_dir_byte, seq);
        self.send_key
            .seal_in_place_append_tag(nonce, Aad::from(&aad[..]), &mut buf)
            .map_err(|_| "RA ChaCha20-Poly1305 seal failed".to_string())?;
        Ok(buf)
    }

    pub fn open(&self, seq: u64, ciphertext_and_tag: &[u8]) -> Result<Vec<u8>, String> {
        let mut buf = ciphertext_and_tag.to_vec();
        let nonce = Self::nonce_for(self.recv_dir_byte, seq);
        let aad = self.aad_for(self.recv_dir_byte, seq);
        let pt = self
            .recv_key
            .open_in_place(nonce, Aad::from(&aad[..]), &mut buf)
            .map_err(|_| "RA ChaCha20-Poly1305 open failed".to_string())?;
        Ok(pt.to_vec())
    }
}

/// Bounded in-memory store for attested HTTP RA sessions (used by Monarch `/api/v1/ra/handshake`
/// and `/api/v1/p256/*` verification).
pub struct RaSessionStore {
    ttl: Duration,
    inner: Mutex<RaSessionStoreInner>,
}

struct RaSessionStoreInner {
    sessions: HashMap<String, StoredRaSession>,
    order: VecDeque<String>,
    per_peer: HashMap<[u8; 64], VecDeque<String>>,
}

#[derive(Clone)]
pub struct StoredRaSession {
    pub session_mac_key: Zeroizing<[u8; 32]>,
    pub peer: VerifiedPeerIdentity,
    pub expires_at: Instant,
}

impl RaSessionStore {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            inner: Mutex::new(RaSessionStoreInner {
                sessions: HashMap::new(),
                order: VecDeque::new(),
                per_peer: HashMap::new(),
            }),
        }
    }

    pub fn insert(&self, keys: &RaSessionKeys) -> String {
        let id = keys.session_id_hex();
        let peer_chip = keys.peer.chip_id;
        let entry = StoredRaSession {
            session_mac_key: keys.session_mac_key.clone(),
            peer: keys.peer.clone(),
            expires_at: Instant::now() + self.ttl,
        };
        if let Ok(mut guard) = self.inner.lock() {
            let inner = &mut *guard;
            Self::prune_locked(inner);

            // Enforce per-peer session cap first so one attested peer can never evict
            // another peer's active sessions.
            if let Some(peer_q) = inner.per_peer.get_mut(&peer_chip) {
                while peer_q.len() >= MAX_RA_SESSIONS_PER_PEER {
                    if let Some(old_id) = peer_q.pop_front() {
                        inner.sessions.remove(&old_id);
                    } else {
                        break;
                    }
                }
            }
            let sessions = &inner.sessions;
            inner.order.retain(|sid| sessions.contains_key(sid));

            while guard.sessions.len() >= MAX_RA_HTTP_SESSIONS {
                if let Some(old) = guard.order.pop_front() {
                    if let Some(removed) = guard.sessions.remove(&old)
                        && let Some(pq) = guard.per_peer.get_mut(&removed.peer.chip_id)
                    {
                        pq.retain(|sid| sid != &old);
                        if pq.is_empty() {
                            guard.per_peer.remove(&removed.peer.chip_id);
                        }
                    }
                } else {
                    break;
                }
            }

            guard.sessions.insert(id.clone(), entry);
            guard.order.push_back(id.clone());
            guard
                .per_peer
                .entry(peer_chip)
                .or_default()
                .push_back(id.clone());
        }
        id
    }

    pub fn get(&self, session_id: &str) -> Option<StoredRaSession> {
        let mut guard = self.inner.lock().ok()?;
        let now = Instant::now();
        if let Some(entry) = guard.sessions.get(session_id) {
            if entry.expires_at > now {
                return Some(entry.clone());
            }
            let chip = entry.peer.chip_id;
            guard.sessions.remove(session_id);
            if let Some(pq) = guard.per_peer.get_mut(&chip) {
                pq.retain(|sid| sid != session_id);
                if pq.is_empty() {
                    guard.per_peer.remove(&chip);
                }
            }
        }
        None
    }

    pub fn active_count(&self) -> usize {
        let Ok(mut guard) = self.inner.lock() else {
            return 0;
        };
        Self::prune_locked(&mut guard);
        guard.sessions.len()
    }

    fn prune_locked(inner: &mut RaSessionStoreInner) {
        let now = Instant::now();
        inner.sessions.retain(|_, v| v.expires_at > now);
        inner.order.retain(|id| inner.sessions.contains_key(id));
        inner.per_peer.retain(|_, q| {
            q.retain(|id| inner.sessions.contains_key(id));
            !q.is_empty()
        });
    }
}

/// Computes `sha256=<hex>` HMAC over an HTTP request bound to an attested RA session key.
pub fn compute_ra_http_mac_hex(
    session_mac_key: &[u8; 32],
    session_id: &str,
    method: &str,
    raw_target: &str,
    timestamp: &str,
    nonce: &str,
    body: &[u8],
) -> String {
    let body_hash = HEXLOWER.encode(&Sha256::digest(body));
    let canonical =
        format!("elektrine-ra-http-v1\n{session_id}\n{method}\n{raw_target}\n{timestamp}\n{nonce}\n{body_hash}");
    let mac = hmac_sha256_slices(session_mac_key, &[canonical.as_bytes()]);
    HEXLOWER.encode(&mac)
}

#[allow(clippy::too_many_arguments)]
pub fn verify_ra_http_mac_hex(
    session_mac_key: &[u8; 32],
    session_id: &str,
    method: &str,
    raw_target: &str,
    timestamp: &str,
    nonce: &str,
    body: &[u8],
    header_value: &str,
) -> bool {
    let provided = header_value
        .trim()
        .strip_prefix("sha256=")
        .unwrap_or(header_value.trim());
    let Ok(provided_bytes) = HEXLOWER_PERMISSIVE.decode(provided.as_bytes()) else {
        return false;
    };
    if provided_bytes.len() != 32 {
        return false;
    }
    let expected_hex = compute_ra_http_mac_hex(
        session_mac_key,
        session_id,
        method,
        raw_target,
        timestamp,
        nonce,
        body,
    );
    let expected_bytes = HEXLOWER.decode(expected_hex.as_bytes()).unwrap_or_default();
    expected_bytes.len() == 32 && bool::from(provided_bytes.as_slice().ct_eq(&expected_bytes))
}

fn build_c2s_sig_input_v1(
    context: &str,
    client_role: &str,
    client_nonce: &[u8; 32],
    client_eph_pub: &[u8; 32],
    client_bundle_hash: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(160);
    out.extend_from_slice(b"elektrine-ra-c2s-v1\0");
    out.extend_from_slice(context.as_bytes());
    out.push(0);
    out.extend_from_slice(client_role.trim().to_ascii_lowercase().as_bytes());
    out.push(0);
    out.extend_from_slice(client_nonce);
    out.extend_from_slice(client_eph_pub);
    out.extend_from_slice(client_bundle_hash);
    out
}

fn build_c2s_sig_input_v2(
    context: &str,
    client_role: &str,
    client_nonce: &[u8; 32],
    client_timestamp_unix: u64,
    client_eph_pub: &[u8; 32],
    client_bundle_hash: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(168);
    out.extend_from_slice(b"elektrine-ra-c2s-v2\0");
    out.extend_from_slice(context.as_bytes());
    out.push(0);
    out.extend_from_slice(client_role.trim().to_ascii_lowercase().as_bytes());
    out.push(0);
    out.extend_from_slice(client_nonce);
    out.extend_from_slice(&client_timestamp_unix.to_be_bytes());
    out.extend_from_slice(client_eph_pub);
    out.extend_from_slice(client_bundle_hash);
    out
}

#[allow(clippy::too_many_arguments)]
fn build_s2c_sig_input(
    context: &str,
    server_role: &str,
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
    client_eph_pub: &[u8; 32],
    server_eph_pub: &[u8; 32],
    client_bundle_hash: &[u8; 32],
    server_bundle_hash: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(b"elektrine-ra-s2c-v1\0");
    out.extend_from_slice(context.as_bytes());
    out.push(0);
    out.extend_from_slice(server_role.trim().to_ascii_lowercase().as_bytes());
    out.push(0);
    out.extend_from_slice(client_nonce);
    out.extend_from_slice(server_nonce);
    out.extend_from_slice(client_eph_pub);
    out.extend_from_slice(server_eph_pub);
    out.extend_from_slice(client_bundle_hash);
    out.extend_from_slice(server_bundle_hash);
    out
}

#[allow(clippy::too_many_arguments)]
fn derive_ra_session_keys(
    my_eph_priv: EphemeralPrivateKey,
    peer_eph_pub: &[u8; 32],
    context: &str,
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
    client_eph_pub: &[u8; 32],
    server_eph_pub: &[u8; 32],
    client_bundle_hash: &[u8; 32],
    server_bundle_hash: &[u8; 32],
    psk: Option<&[u8]>,
    peer: VerifiedPeerIdentity,
) -> Result<RaSessionKeys, String> {
    let mut th = Sha256::new();
    th.update(b"elektrine-ra-transcript-v1\0");
    th.update(context.as_bytes());
    th.update([0u8]);
    th.update(client_nonce);
    th.update(server_nonce);
    th.update(client_eph_pub);
    th.update(server_eph_pub);
    th.update(client_bundle_hash);
    th.update(server_bundle_hash);
    let transcript_hash: [u8; 32] = th.finalize().into();

    let peer_pub = UnparsedPublicKey::new(&X25519, peer_eph_pub);
    let shared_secret = agreement::agree_ephemeral(my_eph_priv, &peer_pub, |ss| {
        if ss.iter().all(|&b| b == 0) {
            return Err("low-order X25519 shared secret".to_string());
        }
        let mut ikm = Zeroizing::new(Vec::with_capacity(ss.len() + psk.map_or(0, |p| p.len())));
        ikm.extend_from_slice(ss);
        if let Some(p) = psk {
            ikm.extend_from_slice(p);
        }
        Ok(ikm)
    })
    .map_err(|_| "X25519 key agreement failed".to_string())??;

    struct Len32;
    impl KeyType for Len32 {
        fn len(&self) -> usize {
            32
        }
    }

    let salt = Salt::new(HKDF_SHA256, &transcript_hash);
    let prk = salt.extract(&shared_secret);

    let expand32 = |label: &[u8]| -> Result<[u8; 32], String> {
        let info = [label];
        let okm = prk
            .expand(&info, Len32)
            .map_err(|_| "HKDF expand failed".to_string())?;
        let mut out = [0u8; 32];
        okm.fill(&mut out)
            .map_err(|_| "HKDF fill failed".to_string())?;
        Ok(out)
    };

    let session_id = expand32(b"elektrine-ra-session-id-v1")?;
    let c2s_aead_key = Zeroizing::new(expand32(b"elektrine-ra-c2s-aead-v1")?);
    let s2c_aead_key = Zeroizing::new(expand32(b"elektrine-ra-s2c-aead-v1")?);
    let session_mac_key = Zeroizing::new(expand32(b"elektrine-ra-http-mac-v1")?);

    Ok(RaSessionKeys {
        session_id,
        c2s_aead_key,
        s2c_aead_key,
        session_mac_key,
        peer,
    })
}

fn verify_ed25519_sig(pub_bytes: &[u8; 32], msg: &[u8], sig_bytes: &[u8; 64]) -> Result<(), String> {
    let vk =
        VerifyingKey::from_bytes(pub_bytes).map_err(|_| "invalid Ed25519 pubkey".to_string())?;
    let sig = Signature::from_bytes(sig_bytes);
    vk.verify_strict(msg, &sig)
        .map_err(|_| "Ed25519 signature verification failed".to_string())
}

fn decode_b64_fixed<const N: usize>(b64: &str, label: &str) -> Result<[u8; N], String> {
    let raw = BASE64
        .decode(b64.trim().as_bytes())
        .map_err(|_| format!("invalid base64 for {label}"))?;
    raw.try_into()
        .map_err(|_| format!("expected {N} bytes for {label}"))
}

/// Test helper that builds a cryptographically real RSA-2048 ARK -> ASK -> P-384 VCEK
/// certificate chain and signed 1184-byte AMD SEV-SNP report, exercising 100% of the
/// real X.509 DER, RSA-PSS-SHA384, VCEK OID, and ECDSA P-384 verification code paths.
#[cfg(any(test, feature = "test-fixtures"))]
pub mod test_fixtures {
    use super::*;
    use ring::signature::{
        ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair, RSA_PSS_SHA384, RsaKeyPair,
    };
    use rsa::PrivateKey;
    use rsa::pkcs1::{EncodeRsaPrivateKey, EncodeRsaPublicKey};
    use rsa::rand_core::UnwrapErr;

    struct GetRandomRng;
    impl rsa::rand_core::TryRng for GetRandomRng {
        type Error = getrandom::Error;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            let mut b = [0u8; 4];
            getrandom::fill(&mut b)?;
            Ok(u32::from_le_bytes(b))
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            let mut b = [0u8; 8];
            getrandom::fill(&mut b)?;
            Ok(u64::from_le_bytes(b))
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            getrandom::fill(dst)
        }
    }
    impl rsa::rand_core::TryCryptoRng for GetRandomRng {}

    fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(val.len() + 5);
        out.push(tag);
        let len = val.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xff {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xff) as u8);
        }
        out.extend_from_slice(val);
        out
    }

    fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut inner = Vec::new();
        for p in parts {
            inner.extend_from_slice(p);
        }
        der_tlv(0x30, &inner)
    }

    fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(bytes.len() + 1);
        v.push(0);
        v.extend_from_slice(bytes);
        der_tlv(0x03, &v)
    }

    fn der_oid(val: &[u8]) -> Vec<u8> {
        der_tlv(0x06, val)
    }

    fn der_int_u8(v: u8) -> Vec<u8> {
        if v >= 0x80 {
            der_tlv(0x02, &[0x00, v])
        } else {
            der_tlv(0x02, &[v])
        }
    }

    fn rsa_pss_alg_id() -> Vec<u8> {
        der_seq(&[der_oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a])])
    }

    fn rsa_spki(priv_key: &PrivateKey) -> Vec<u8> {
        let pub_der = priv_key.to_public_key().to_pkcs1_der().unwrap();
        let alg = der_seq(&[
            der_oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]),
            der_tlv(0x05, &[]),
        ]);
        der_seq(&[alg, der_bit_string(pub_der.as_bytes())])
    }

    fn p384_spki(uncompressed_pub: &[u8]) -> Vec<u8> {
        let alg = der_seq(&[
            der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
            der_oid(&[0x2b, 0x81, 0x04, 0x00, 0x22]),
        ]);
        der_seq(&[alg, der_bit_string(uncompressed_pub)])
    }

    fn amd_ext(oid: &[u8], val: Vec<u8>) -> Vec<u8> {
        der_seq(&[der_oid(oid), der_tlv(0x04, &val)])
    }

    fn der_name_cn(cn: &str) -> Vec<u8> {
        // SEQUENCE { SET { SEQUENCE { OID(2.5.4.3), UTF8String(cn) } } }
        let attr = der_seq(&[der_oid(&[0x55, 0x04, 0x03]), der_tlv(0x0c, cn.as_bytes())]);
        der_seq(&[der_tlv(0x31, &attr)])
    }

    fn der_validity_utc(not_before: &str, not_after: &str) -> Vec<u8> {
        der_seq(&[
            der_tlv(0x17, not_before.as_bytes()),
            der_tlv(0x17, not_after.as_bytes()),
        ])
    }

    fn basic_constraints_ext(is_ca: bool) -> Vec<u8> {
        let bc_val = if is_ca {
            der_seq(&[der_tlv(0x01, &[0xff])])
        } else {
            der_seq(&[])
        };
        der_seq(&[
            der_oid(&[0x55, 0x1d, 0x13]),
            der_tlv(0x01, &[0xff]), // critical = TRUE
            der_tlv(0x04, &bc_val),
        ])
    }

    fn build_signed_cert_with_meta(
        issuer_key: &RsaKeyPair,
        issuer_cn: &str,
        subject_cn: &str,
        not_before_utc: &str,
        not_after_utc: &str,
        spki: Vec<u8>,
        extensions: Option<Vec<Vec<u8>>>,
    ) -> Vec<u8> {
        let mut tbs_parts = vec![
            der_tlv(0xa0, &der_int_u8(2)), // v3
            der_int_u8(1),                 // serial
            rsa_pss_alg_id(),              // sig alg
            der_name_cn(issuer_cn),        // issuer
            der_validity_utc(not_before_utc, not_after_utc), // validity
            der_name_cn(subject_cn),       // subject
            spki,
        ];
        if let Some(exts) = extensions {
            tbs_parts.push(der_tlv(0xa3, &der_seq(&exts)));
        }
        let tbs = der_seq(&tbs_parts);
        let rng = SystemRandom::new();
        let mut sig = vec![0u8; issuer_key.public().modulus_len()];
        issuer_key.sign(&RSA_PSS_SHA384, &rng, &tbs, &mut sig).unwrap();
        der_seq(&[tbs, rsa_pss_alg_id(), der_bit_string(&sig)])
    }

    pub struct SyntheticAmdCa {
        pub ark_ring: RsaKeyPair,
        pub ask_ring: RsaKeyPair,
        pub ark_der: Vec<u8>,
        pub ask_der: Vec<u8>,
        pub ark_fp: String,
    }

    impl SyntheticAmdCa {
        pub fn generate() -> Self {
            let mut rng = UnwrapErr(GetRandomRng);
            let ark_key = PrivateKey::new(&mut rng, 2048).unwrap();
            let ask_key = PrivateKey::new(&mut rng, 2048).unwrap();
            let ark_ring = RsaKeyPair::from_der(ark_key.to_pkcs1_der().unwrap().as_bytes()).unwrap();
            let ask_ring = RsaKeyPair::from_der(ask_key.to_pkcs1_der().unwrap().as_bytes()).unwrap();
            let ark_der = build_signed_cert_with_meta(
                &ark_ring,
                "Synthetic-AMD-ARK",
                "Synthetic-AMD-ARK",
                "200101000000Z",
                "491231235959Z",
                rsa_spki(&ark_key),
                Some(vec![basic_constraints_ext(true)]),
            );
            let ask_der = build_signed_cert_with_meta(
                &ark_ring,
                "Synthetic-AMD-ARK",
                "Synthetic-AMD-ASK",
                "200101000000Z",
                "491231235959Z",
                rsa_spki(&ask_key),
                Some(vec![basic_constraints_ext(true)]),
            );
            let ark_fp = HEXLOWER.encode(&Sha256::digest(&ark_der));
            Self {
                ark_ring,
                ask_ring,
                ark_der,
                ask_der,
                ark_fp,
            }
        }

        #[cfg(test)]
        pub fn build_custom_cert(
            issuer_key: &RsaKeyPair,
            issuer_cn: &str,
            subject_cn: &str,
            not_before_utc: &str,
            not_after_utc: &str,
            is_ca: bool,
        ) -> Vec<u8> {
            let mut rng = UnwrapErr(GetRandomRng);
            let subj_key = PrivateKey::new(&mut rng, 2048).unwrap();
            build_signed_cert_with_meta(
                issuer_key,
                issuer_cn,
                subject_cn,
                not_before_utc,
                not_after_utc,
                rsa_spki(&subj_key),
                Some(vec![basic_constraints_ext(is_ca)]),
            )
        }

        pub fn verify_policy(&self, roles: &[&str], allowed_meas: Vec<[u8; 48]>) -> RaVerifyPolicy {
            let mut p = RaVerifyPolicy::for_roles(roles, allowed_meas);
            p.verify_opts
                .pinned_ark_fingerprints
                .insert(AmdGeneration::Milan, self.ark_fp.clone());
            p
        }

        pub fn issue_peer(
            &self,
            role: &str,
            measurement: [u8; 48],
            chip_id: [u8; 64],
            debug_enabled: bool,
            snp_spl: u8,
        ) -> LocalRaIdentity {
            let mut seed = Zeroizing::new([0u8; 32]);
            getrandom::fill(&mut *seed).unwrap();
            let sk = SigningKey::from_bytes(&seed);
            let ed_pub = sk.verifying_key().to_bytes();
            let report_data = expected_peer_report_data(role, &ed_pub);

            let rng = SystemRandom::new();
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng)
                .unwrap();
            let vcek_kp =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, pkcs8.as_ref(), &rng)
                    .unwrap();

            let exts = vec![
                basic_constraints_ext(false),
                amd_ext(
                    &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x9c, 0x78, 0x01, 0x03, 0x01],
                    der_int_u8(4),
                ),
                amd_ext(
                    &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x9c, 0x78, 0x01, 0x03, 0x02],
                    der_int_u8(0),
                ),
                amd_ext(
                    &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x9c, 0x78, 0x01, 0x03, 0x03],
                    der_int_u8(snp_spl),
                ),
                amd_ext(
                    &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x9c, 0x78, 0x01, 0x03, 0x08],
                    der_int_u8(222),
                ),
                amd_ext(
                    &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x9c, 0x78, 0x01, 0x04],
                    chip_id.to_vec(),
                ),
            ];
            let vcek_der = build_signed_cert_with_meta(
                &self.ask_ring,
                "Synthetic-AMD-ASK",
                "Synthetic-AMD-VCEK",
                "200101000000Z",
                "491231235959Z",
                p384_spki(vcek_kp.public_key().as_ref()),
                Some(exts),
            );

            let mut report = vec![0u8; 1184];
            report[0..4].copy_from_slice(&3u32.to_le_bytes()); // version = 3
            let policy: u64 = if debug_enabled { 1 << 19 } else { 0 };
            report[8..16].copy_from_slice(&policy.to_le_bytes());
            report[52..56].copy_from_slice(&1u32.to_le_bytes()); // ECDSA P-384 SHA-384
            let tcb_raw = [4u8, 0, 0, 0, 0, 0, snp_spl, 222];
            report[56..64].copy_from_slice(&tcb_raw); // current_tcb
            report[80..144].copy_from_slice(&report_data);
            report[144..192].copy_from_slice(&measurement);
            report[384..392].copy_from_slice(&tcb_raw); // reported_tcb
            report[416..480].copy_from_slice(&chip_id);
            report[480..488].copy_from_slice(&tcb_raw); // committed_tcb
            report[496..504].copy_from_slice(&tcb_raw); // launch_tcb

            let sig = vcek_kp.sign(&rng, &report[..672]).unwrap();
            let sig_be = sig.as_ref();
            for i in 0..48 {
                report[672 + i] = sig_be[47 - i];
                report[744 + i] = sig_be[95 - i];
            }

            let bundle = SevSnpAttestationBundle {
                generation: AmdGeneration::Milan,
                report_bytes: report,
                vcek_der,
                ask_der: self.ask_der.clone(),
                ark_der: self.ark_der.clone(),
            };
            LocalRaIdentity::from_parts(role.to_string(), seed, ed_pub, bundle)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_fixtures::SyntheticAmdCa;
    use super::*;

    #[test]
    fn mutual_sev_snp_handshake_derives_matching_aead_and_mac_keys() {
        let ca = SyntheticAmdCa::generate();
        let meas_mx1 = [0x11u8; 48];
        let meas_mx2 = [0x22u8; 48];
        let mx1 = ca.issue_peer("mx", meas_mx1, [0xA1u8; 64], false, 29);
        let mx2 = ca.issue_peer("mx", meas_mx2, [0xB2u8; 64], false, 29);

        let policy_for_mx2 = ca.verify_policy(&["mx"], vec![meas_mx2]);
        let policy_for_mx1 = ca.verify_policy(&["mx"], vec![meas_mx1]);

        let (state, c_hello) = mx1.begin_client_handshake("split-mx-v4").unwrap();
        let (s_hello, srv_keys) = mx2
            .respond_server_handshake("split-mx-v4", &c_hello, &policy_for_mx1, Some(b"psk"))
            .unwrap();
        let cli_keys = mx1
            .finish_client_handshake(state, &s_hello, &policy_for_mx2, Some(b"psk"))
            .unwrap();

        assert_eq!(cli_keys.session_id, srv_keys.session_id);
        assert_eq!(*cli_keys.c2s_aead_key, *srv_keys.c2s_aead_key);
        assert_eq!(*cli_keys.s2c_aead_key, *srv_keys.s2c_aead_key);
        assert_eq!(*cli_keys.session_mac_key, *srv_keys.session_mac_key);
        assert_eq!(cli_keys.peer.measurement, meas_mx2);
        assert_eq!(srv_keys.peer.measurement, meas_mx1);

        let cli_aead = RaAeadCipher::new(&cli_keys, true).unwrap();
        let srv_aead = RaAeadCipher::new(&srv_keys, false).unwrap();

        let ct = cli_aead.seal(0, b"hello split-mx").unwrap();
        assert_eq!(srv_aead.open(0, &ct).unwrap(), b"hello split-mx");
        // Replay at wrong sequence number must fail closed.
        assert!(srv_aead.open(1, &ct).is_err());

        // HTTP RA MAC round-trip.
        let store = RaSessionStore::new(Duration::from_secs(60));
        let sid = store.insert(&srv_keys);
        let mac = compute_ra_http_mac_hex(
            &cli_keys.session_mac_key,
            &sid,
            "POST",
            "/api/v1/p256/sign/r1",
            "1700000000",
            "nonce-1",
            b"{}",
        );
        let stored = store.get(&sid).unwrap();
        assert!(verify_ra_http_mac_hex(
            &stored.session_mac_key,
            &sid,
            "POST",
            "/api/v1/p256/sign/r1",
            "1700000000",
            "nonce-1",
            b"{}",
            &format!("sha256={mac}"),
        ));
        assert!(!verify_ra_http_mac_hex(
            &stored.session_mac_key,
            &sid,
            "POST",
            "/api/v1/p256/sign/r1",
            "1700000000",
            "nonce-1",
            b"{\"tampered\":true}",
            &format!("sha256={mac}"),
        ));
    }

    #[test]
    fn rejects_debug_guest_low_tcb_unpinned_measurement_wrong_role_and_tamper() {
        let ca = SyntheticAmdCa::generate();
        let meas_good = [0x33u8; 48];
        let meas_bad = [0x44u8; 48];
        let server = ca.issue_peer("monarch", meas_good, [0xC3u8; 64], false, 29);

        // 1. DEBUG=1 must fail closed.
        let dbg_client = ca.issue_peer("edge", meas_good, [0xD4u8; 64], true, 29);
        let (_, ch_dbg) = dbg_client.begin_client_handshake("edge-monarch-v1").unwrap();
        let pol = ca.verify_policy(&["edge"], vec![meas_good]);
        let err = server
            .respond_server_handshake("edge-monarch-v1", &ch_dbg, &pol, None)
            .err()
            .unwrap();
        assert!(err.contains("DEBUG"), "unexpected err: {err}");

        // 2. TCB below CVE-2024-56161 Milan floor (snp_spl=10 < 24) must fail closed.
        let low_tcb = ca.issue_peer("edge", meas_good, [0xD5u8; 64], false, 10);
        let (_, ch_low) = low_tcb.begin_client_handshake("edge-monarch-v1").unwrap();
        let err = server
            .respond_server_handshake("edge-monarch-v1", &ch_low, &pol, None)
            .err()
            .unwrap();
        assert!(err.contains("floor"), "unexpected err: {err}");

        // 3. Unpinned measurement must fail closed.
        let wrong_meas = ca.issue_peer("edge", meas_bad, [0xD6u8; 64], false, 29);
        let (_, ch_meas) = wrong_meas.begin_client_handshake("edge-monarch-v1").unwrap();
        let err = server
            .respond_server_handshake("edge-monarch-v1", &ch_meas, &pol, None)
            .err()
            .unwrap();
        assert!(err.contains("allowlist"), "unexpected err: {err}");

        // 4. Wrong role (mx trying to impersonate edge) must fail closed.
        let wrong_role = ca.issue_peer("mx", meas_good, [0xD7u8; 64], false, 29);
        let (_, ch_role) = wrong_role.begin_client_handshake("edge-monarch-v1").unwrap();
        let err = server
            .respond_server_handshake("edge-monarch-v1", &ch_role, &pol, None)
            .err()
            .unwrap();
        assert!(err.contains("role"), "unexpected err: {err}");

        // 5. Tampering with report byte invalidates P-384 signature.
        let good_client = ca.issue_peer("edge", meas_good, [0xD8u8; 64], false, 29);
        let (_, mut ch_tamper) = good_client.begin_client_handshake("edge-monarch-v1").unwrap();
        ch_tamper.bundle.report_bytes[160] ^= 0xff;
        assert!(
            server
                .respond_server_handshake("edge-monarch-v1", &ch_tamper, &pol, None)
                .is_err()
        );
    }

    #[test]
    fn fail_closed_on_empty_measurements_replay_nonce_session_partition_and_x509_constraints() {
        let ca = SyntheticAmdCa::generate();
        let meas_good = [0x55u8; 48];
        let server = ca.issue_peer("monarch", meas_good, [0xE1u8; 64], false, 29);
        let client_a = ca.issue_peer("edge", meas_good, [0xE2u8; 64], false, 29);
        let client_b = ca.issue_peer("edge", meas_good, [0xE3u8; 64], false, 29);

        // 1. Empty allowed_measurements MUST fail closed unless allow_unpinned_measurements == true.
        let empty_pol = ca.verify_policy(&["edge"], vec![]);
        let (_, ch_empty) = client_a.begin_client_handshake("edge-monarch-v1").unwrap();
        let err = server
            .respond_server_handshake("edge-monarch-v1", &ch_empty, &empty_pol, None)
            .err()
            .unwrap();
        assert!(err.contains("empty"), "unexpected err: {err}");

        let mut opt_in_pol = empty_pol.clone();
        opt_in_pol.verify_opts.allow_unpinned_measurements = true;
        assert!(
            server
                .respond_server_handshake("edge-monarch-v1", &ch_empty, &opt_in_pol, None)
                .is_ok()
        );

        // 2. Replaying the exact same RaClientHello client_nonce MUST fail closed!
        let replay_err = server
            .respond_server_handshake("edge-monarch-v1", &ch_empty, &opt_in_pol, None)
            .err()
            .unwrap();
        assert!(replay_err.contains("replayed"), "unexpected err: {replay_err}");

        // 3. Per-peer RaSessionStore partitioning: flooding from client_a caps at 4 and
        //    never evicts client_b's session.
        let store = RaSessionStore::new(Duration::from_secs(60));
        let pol = ca.verify_policy(&["edge"], vec![meas_good]);
        let (_, ch_b) = client_b.begin_client_handshake("edge-monarch-v1").unwrap();
        let (_, keys_b) = server
            .respond_server_handshake("edge-monarch-v1", &ch_b, &pol, None)
            .unwrap();
        let sid_b = store.insert(&keys_b);

        for _ in 0..10 {
            let (_, ch_a) = client_a.begin_client_handshake("edge-monarch-v1").unwrap();
            let (_, keys_a) = server
                .respond_server_handshake("edge-monarch-v1", &ch_a, &pol, None)
                .unwrap();
            store.insert(&keys_a);
        }
        assert!(store.get(&sid_b).is_some(), "peer B session must survive peer A flood");
        assert_eq!(store.active_count(), MAX_RA_SESSIONS_PER_PEER + 1);

        // 4. X.509 constraints: expired cert, wrong issuer DN, and non-CA issuer MUST fail.
        let ark = crate::x509::parse_x509_der(&ca.ark_der).unwrap();
        let expired_der = SyntheticAmdCa::build_custom_cert(
            &ca.ark_ring,
            "Synthetic-AMD-ARK",
            "Expired-ASK",
            "200101000000Z",
            "210101000000Z",
            true,
        );
        let expired = crate::x509::parse_x509_der(&expired_der).unwrap();
        assert!(crate::x509::verify_cert_signed_by(&expired, &ark).is_err());

        let wrong_dn_der = SyntheticAmdCa::build_custom_cert(
            &ca.ark_ring,
            "Wrong-Issuer-DN",
            "Child-ASK",
            "200101000000Z",
            "491231235959Z",
            true,
        );
        let wrong_dn = crate::x509::parse_x509_der(&wrong_dn_der).unwrap();
        assert!(crate::x509::verify_cert_signed_by(&wrong_dn, &ark).is_err());

        let non_ca_der = SyntheticAmdCa::build_custom_cert(
            &ca.ark_ring,
            "Synthetic-AMD-ARK",
            "Leaf-Not-CA",
            "200101000000Z",
            "491231235959Z",
            false,
        );
        let non_ca = crate::x509::parse_x509_der(&non_ca_der).unwrap();
        assert!(!non_ca.is_ca);
        assert!(crate::x509::verify_cert_signed_by(&wrong_dn, &non_ca).is_err());

        // 5. uki_measurements.json parser loads active measurements by profile and ignores retired.
        let sample_json = format!(
            r#"{{
                "version": 1,
                "measurements": [
                    {{"measurement": "{}", "profile": "edge"}},
                    {{"measurement": "{}", "profile": "mx"}}
                ],
                "retired_measurements": [
                    {{"measurement": "{}", "profile": "edge"}}
                ]
            }}"#,
            "aa".repeat(48),
            "bb".repeat(48),
            "cc".repeat(48),
        );
        let edge_only = parse_uki_measurements_json(sample_json.as_bytes(), &["edge"]);
        assert_eq!(edge_only, vec![[0xaau8; 48]]);
        let mx_only = parse_uki_measurements_json(sample_json.as_bytes(), &["mx"]);
        assert_eq!(mx_only, vec![[0xbbu8; 48]]);
    }

    #[test]
    fn m06_enforces_signed_client_timestamp_window_and_poisoned_nonce_cache_fails_closed() {
        let ca = SyntheticAmdCa::generate();
        let meas = [0x66u8; 48];
        let server = ca.issue_peer("monarch", meas, [0xF1u8; 64], false, 29);
        let client = ca.issue_peer("edge", meas, [0xF2u8; 64], false, 29);
        let pol = ca.verify_policy(&["edge"], vec![meas]);

        // 1. Tampering or omitting client_timestamp_unix on v2 breaks handshake.
        let (_, mut ch_tamper_ts) = client.begin_client_handshake("edge-monarch-v1").unwrap();
        assert_eq!(ch_tamper_ts.version, 2);
        ch_tamper_ts.client_timestamp_unix =
            ch_tamper_ts.client_timestamp_unix.map(|t| t.saturating_sub(1));
        let sig_err = server
            .respond_server_handshake("edge-monarch-v1", &ch_tamper_ts, &pol, None)
            .err()
            .unwrap();
        assert!(sig_err.contains("signature invalid"), "unexpected err: {sig_err}");

        let (_, mut ch_missing_ts) = client.begin_client_handshake("edge-monarch-v1").unwrap();
        ch_missing_ts.client_timestamp_unix = None;
        let missing_err = server
            .respond_server_handshake("edge-monarch-v1", &ch_missing_ts, &pol, None)
            .err()
            .unwrap();
        assert!(
            missing_err.contains("missing client_timestamp_unix"),
            "unexpected err: {missing_err}"
        );

        // 2. Stale (> 60s old) and future (> 60s ahead) timestamps fail closed.
        let (_, mut ch_stale) = client.begin_client_handshake("edge-monarch-v1").unwrap();
        ch_stale.client_timestamp_unix = ch_stale.client_timestamp_unix.map(|t| t.saturating_sub(61));
        let stale_err = server
            .respond_server_handshake("edge-monarch-v1", &ch_stale, &pol, None)
            .err()
            .unwrap();
        assert!(stale_err.contains("client_timestamp_unix"), "unexpected err: {stale_err}");

        let (_, mut ch_future) = client.begin_client_handshake("edge-monarch-v1").unwrap();
        ch_future.client_timestamp_unix =
            ch_future.client_timestamp_unix.map(|t| t.saturating_add(61));
        let future_err = server
            .respond_server_handshake("edge-monarch-v1", &ch_future, &pol, None)
            .err()
            .unwrap();
        assert!(future_err.contains("client_timestamp_unix"), "unexpected err: {future_err}");

        // 2b. Legacy v1 rolling-upgrade compatibility: succeeds when allowed (still enforces
        //     nonce replay cache), and fails closed when allow_legacy_v1_hello is false.
        let (st_v1, ch_v1) = client.begin_client_handshake_v1("edge-monarch-v1").unwrap();
        assert_eq!(ch_v1.version, 1);
        assert!(ch_v1.client_timestamp_unix.is_none());
        let (sh_v1, srv_keys_v1) = server
            .respond_server_handshake("edge-monarch-v1", &ch_v1, &pol, None)
            .unwrap();
        let cli_keys_v1 = client
            .finish_client_handshake(st_v1, &sh_v1, &ca.verify_policy(&["monarch"], vec![meas]), None)
            .unwrap();
        assert_eq!(srv_keys_v1.session_id, cli_keys_v1.session_id);
        assert!(
            server
                .respond_server_handshake("edge-monarch-v1", &ch_v1, &pol, None)
                .is_err(),
            "replayed v1 client_nonce must fail closed"
        );
        let mut strict_pol = pol.clone();
        strict_pol.allow_legacy_v1_hello = false;
        let (_, ch_v1_strict) = client.begin_client_handshake_v1("edge-monarch-v1").unwrap();
        let v1_disabled_err = server
            .respond_server_handshake("edge-monarch-v1", &ch_v1_strict, &strict_pol, None)
            .err()
            .unwrap();
        assert!(
            v1_disabled_err.contains("legacy v1 disabled"),
            "unexpected err: {v1_disabled_err}"
        );

        // 3. Poisoned seen_client_nonces mutex MUST fail closed rather than bypassing replay check.
        let cache_clone = Arc::clone(&server.seen_client_nonces);
        let _ = std::thread::spawn(move || {
            let _guard = cache_clone.lock().unwrap();
            panic!("intentional test panic to poison mutex");
        })
        .join();
        assert!(server.seen_client_nonces.is_poisoned());

        let (_, ch_fresh) = client.begin_client_handshake("edge-monarch-v1").unwrap();
        let poison_err = server
            .respond_server_handshake("edge-monarch-v1", &ch_fresh, &pol, None)
            .err()
            .unwrap();
        assert!(
            poison_err.contains("RA nonce cache lock poisoned"),
            "unexpected err: {poison_err}"
        );
    }
}
