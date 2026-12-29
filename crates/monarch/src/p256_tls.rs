//! RAM-only Monarch 2-of-N Threshold ECDSA P-256 (`secp256r1`) signing engine
//! for browser-trusted WebPKI Threshold-TLS 1.3 (`SignatureScheme::ECDSA_NISTP256_SHA256`).
//!
//! Security invariants:
//! - Shamir shares (`P256ShamirKeyShare`) live ONLY in `mlockall`-locked RAM and
//!   are never written to disk by the daemon.
//! - Ephemeral signing nonces (`P256ThresholdNonce`), Base-OT senders, and IKNP
//!   state live strictly in bounded, short-TTL (15s) in-RAM maps and are
//!   **atomically removed and consumed by value** on use, making nonce reuse
//!   structurally impossible.
//! - Every signing round validates `requester_node_id` and RFC 8446 preimages.
//!   and restricts preimages strictly to valid RFC 8446 TLS 1.3 server
//!   `CertificateVerify` messages or PKCS#10 `CertificationRequestInfo` payloads
//!   embedding this exact key's P-256 group public key.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use data_encoding::{BASE64, BASE64URL_NOPAD, HEXLOWER, HEXLOWER_PERMISSIVE};
use elektrine_core::{
    BaseOtSender, IKNP_KAPPA, IknpExtMatrix, IknpReceiver, IknpReceiverBatch, IknpSender,
    P256Scalar, P256ShamirKeyShare, P256ThresholdNonce, PartyId, base_ot_receiver_respond,
    derive_customer_tls_tweak, is_valid_tls13_server_cert_verify_preimage,
    mta_p256_pack_choice_bits, normalize_and_validate_tweak_domain, ot_mta_p256_receiver,
    ot_mta_p256_sender, p256_pss_combine_recovery_partials, p256_pss_generate_contribution,
    p256_shamir_keygen_dealer, tweak_p256_pubkey_uncompressed, zeroize_with_fence,
};
use serde::Deserialize;
use serde_json::{Value as JsonValue, json};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::frost::valid_frost_key_id;
use crate::oracle::{BlindTokenBucket, DEFAULT_BLIND_ORACLE_BURST, DEFAULT_BLIND_ORACLE_RPS};

pub const MAX_P256_KEYS: usize = 16;
pub const MAX_PENDING_P256_SESSIONS: usize = 1_024;
pub const MAX_PENDING_P256_PRESIGS: usize = 1_024;
pub const P256_SESSION_TTL: Duration = Duration::from_secs(15);
pub const P256_PRESIG_TTL: Duration = Duration::from_secs(120);
pub const MAX_P256_MESSAGE_BYTES: usize = 16 * 1024;
const P256_MTA_TOTAL_OTS: usize = 512;
const P256_PRESIG_MTA_TOTAL_OTS: usize = 768;

pub struct ParsedP256Token {
    pub key_id: String,
    pub key_share: P256ShamirKeyShare,
}

/// Parses an `mp1:<key_id>:<node_id>:<threshold>:<max_signers>:<share_hex_32B>:<group_pubkey_hex_65B>` token.
pub fn parse_p256_share_token(token: &str) -> Result<ParsedP256Token, String> {
    let trimmed = token.trim();
    let parts: Vec<&str> = trimmed.split(':').collect();
    if parts.len() != 7 || parts[0] != "mp1" {
        return Err(
            "invalid P-256 token format (expected mp1:<key_id>:<node_id>:<t>:<n>:<share_hex>:<group_pk_hex>)"
                .to_string(),
        );
    }

    let key_id = parts[1].trim();
    if !valid_frost_key_id(key_id) {
        return Err("invalid P-256 key_id".to_string());
    }
    let node_id: u16 = parts[2]
        .parse()
        .map_err(|_| "invalid P-256 node_id".to_string())?;
    let threshold: u16 = parts[3]
        .parse()
        .map_err(|_| "invalid P-256 threshold".to_string())?;
    let max_signers: u16 = parts[4]
        .parse()
        .map_err(|_| "invalid P-256 max_signers".to_string())?;

    let mut share_vec = Zeroizing::new(
        HEXLOWER_PERMISSIVE
            .decode(parts[5].as_bytes())
            .map_err(|_| "malformed P-256 signing share hex".to_string())?,
    );
    if share_vec.len() != 32 {
        zeroize_with_fence(&mut *share_vec);
        return Err("P-256 signing share must be 32 bytes (64 hex chars)".to_string());
    }
    let mut share_arr = Zeroizing::new([0u8; 32]);
    share_arr.copy_from_slice(&share_vec);
    zeroize_with_fence(&mut *share_vec);

    let pk_vec = HEXLOWER_PERMISSIVE
        .decode(parts[6].as_bytes())
        .map_err(|_| "malformed P-256 group pubkey hex".to_string())?;
    if pk_vec.len() != 65 {
        zeroize_with_fence(&mut *share_arr);
        return Err("P-256 group pubkey must be 65 bytes uncompressed (130 hex chars)".to_string());
    }
    let mut pk_arr = [0u8; 65];
    pk_arr.copy_from_slice(&pk_vec);

    let key_share =
        P256ShamirKeyShare::from_bytes(node_id, threshold, max_signers, &share_arr, &pk_arr)
            .map_err(|e| {
                zeroize_with_fence(&mut *share_arr);
                e.to_string()
            })?;
    zeroize_with_fence(&mut *share_arr);

    Ok(ParsedP256Token {
        key_id: key_id.to_string(),
        key_share,
    })
}

pub fn format_p256_share_token(key_id: &str, key_share: &P256ShamirKeyShare) -> Zeroizing<String> {
    let mut share_bytes = key_share.signing_share_bytes();
    let mut share_hex = Zeroizing::new(HEXLOWER.encode(&*share_bytes));
    let pk_hex = HEXLOWER.encode(key_share.group_pubkey());
    let tok = Zeroizing::new(format!(
        "mp1:{key_id}:{}:{}:{}:{}:{pk_hex}",
        key_share.node_id, key_share.threshold, key_share.max_signers, *share_hex
    ));
    zeroize_with_fence(&mut *share_hex);
    zeroize_with_fence(&mut *share_bytes);
    tok
}

pub struct MonarchP256CeremonyOutput {
    pub key_id: String,
    pub threshold: u16,
    pub max_signers: u16,
    pub group_pubkey_hex: String,
    pub spki_sha256_hex: String,
    pub verifying_shares: Vec<(u16, String)>,
    pub node_tokens: Vec<(u16, Zeroizing<String>)>,
}

pub fn build_p256_spki_der(group_pubkey: &[u8; 65]) -> Vec<u8> {
    let mut der = Vec::with_capacity(91);
    der.extend_from_slice(&[
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08,
        0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ]);
    der.extend_from_slice(group_pubkey);
    der
}

/// Generates a fresh 2-of-N Shamir P-256 key ceremony for Threshold-TLS.
pub fn generate_p256_ceremony(
    key_id: &str,
    threshold: u16,
    max_signers: u16,
) -> Result<MonarchP256CeremonyOutput, String> {
    if !valid_frost_key_id(key_id) {
        return Err("invalid P-256 key_id".to_string());
    }
    let shares = p256_shamir_keygen_dealer(threshold, max_signers).map_err(|e| e.to_string())?;
    let group_pk = *shares[0].group_pubkey();
    let group_pubkey_hex = HEXLOWER.encode(&group_pk);
    let spki_der = build_p256_spki_der(&group_pk);
    let spki_sha256_hex = HEXLOWER.encode(&Sha256::digest(&spki_der));
    let mut verifying_shares = Vec::with_capacity(shares.len());
    let mut node_tokens = Vec::with_capacity(shares.len());
    for s in &shares {
        let vk = s.verifying_share_bytes().map_err(|e| e.to_string())?;
        verifying_shares.push((s.node_id, HEXLOWER.encode(&vk)));
        node_tokens.push((s.node_id, format_p256_share_token(key_id, s)));
    }
    Ok(MonarchP256CeremonyOutput {
        key_id: key_id.to_string(),
        threshold,
        max_signers,
        group_pubkey_hex,
        spki_sha256_hex,
        verifying_shares,
        node_tokens,
    })
}

struct PendingR1B {
    key_id: String,
    requester_node_id: Option<String>,
    nonce: P256ThresholdNonce,
    base_ot: BaseOtSender,
    created_at: Instant,
}

struct PendingR2A {
    r_be: [u8; 32],
    x_in: [P256Scalar; 2],
    iknp_s: IknpSender,
    created_at: Instant,
}

struct PendingR3B {
    r_be: [u8; 32],
    y_in: [P256Scalar; 2],
    r_batch: IknpReceiverBatch,
    created_at: Instant,
}

struct PendingPresignR2A {
    key_id: String,
    r_be: [u8; 32],
    x_in: [P256Scalar; 3],
    iknp_s: IknpSender,
    requester_node_id: Option<String>,
    created_at: Instant,
}

struct PendingPresignR3B {
    key_id: String,
    r_be: [u8; 32],
    y_in: [P256Scalar; 3],
    r_batch: IknpReceiverBatch,
    requester_node_id: Option<String>,
    created_at: Instant,
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct StoredP256Presig {
    #[zeroize(skip)]
    key_id: String,
    #[zeroize(skip)]
    requester_node_id: Option<String>,
    r_be: [u8; 32],
    alpha: P256Scalar,
    beta: P256Scalar,
    #[zeroize(skip)]
    created_at: Instant,
}

pub struct MonarchP256State {
    keys: RwLock<HashMap<String, Arc<P256ShamirKeyShare>>>,
    key_epochs: RwLock<HashMap<String, u64>>,
    r1_b: Mutex<HashMap<[u8; 16], PendingR1B>>,
    r2_a: Mutex<HashMap<[u8; 16], PendingR2A>>,
    r3_b: Mutex<HashMap<[u8; 16], PendingR3B>>,
    presign_r2_a: Mutex<HashMap<[u8; 16], PendingPresignR2A>>,
    presign_r3_b: Mutex<HashMap<[u8; 16], PendingPresignR3B>>,
    presigs: Mutex<HashMap<[u8; 16], StoredP256Presig>>,
    rate_limiter: BlindTokenBucket,
}

impl Default for MonarchP256State {
    fn default() -> Self {
        Self::new(DEFAULT_BLIND_ORACLE_RPS, DEFAULT_BLIND_ORACLE_BURST)
    }
}

impl MonarchP256State {
    pub fn new(rps: f64, burst: f64) -> Self {
        Self {
            keys: RwLock::new(HashMap::new()),
            key_epochs: RwLock::new(HashMap::new()),
            r1_b: Mutex::new(HashMap::new()),
            r2_a: Mutex::new(HashMap::new()),
            r3_b: Mutex::new(HashMap::new()),
            presign_r2_a: Mutex::new(HashMap::new()),
            presign_r3_b: Mutex::new(HashMap::new()),
            presigs: Mutex::new(HashMap::new()),
            rate_limiter: BlindTokenBucket::new(rps, burst),
        }
    }

    pub fn unseal_token(&self, token: &str) -> Result<(String, u16, u16, u16, String), String> {
        let parsed = parse_p256_share_token(token)?;
        let node_id = parsed.key_share.node_id;
        let threshold = parsed.key_share.threshold;
        let max_signers = parsed.key_share.max_signers;
        let group_pk_hex = HEXLOWER.encode(parsed.key_share.group_pubkey());
        let mut keys = self.keys.write().unwrap_or_else(|e| e.into_inner());
        if !keys.contains_key(&parsed.key_id) && keys.len() >= MAX_P256_KEYS {
            return Err("maximum P-256 key slots reached".to_string());
        }
        keys.insert(parsed.key_id.clone(), Arc::new(parsed.key_share));
        let mut epochs = self.key_epochs.write().unwrap_or_else(|e| e.into_inner());
        epochs.entry(parsed.key_id.clone()).or_insert(1);
        Ok((parsed.key_id, node_id, threshold, max_signers, group_pk_hex))
    }

    pub fn loaded_key_summaries(&self) -> Vec<JsonValue> {
        let keys = self.keys.read().unwrap_or_else(|e| e.into_inner());
        let epochs = self.key_epochs.read().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<(String, JsonValue)> = keys
            .iter()
            .map(|(kid, k)| {
                let spki = build_p256_spki_der(k.group_pubkey());
                let epoch = epochs.get(kid).copied().unwrap_or(1);
                (
                    kid.clone(),
                    json!({
                        "key_id": kid,
                        "node_id": k.node_id,
                        "threshold": k.threshold,
                        "max_signers": k.max_signers,
                        "pss_epoch": epoch,
                        "group_pubkey_hex": HEXLOWER.encode(k.group_pubkey()),
                        "spki_sha256_hex": HEXLOWER.encode(&Sha256::digest(&spki)),
                    }),
                )
            })
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out.into_iter().map(|(_, v)| v).collect()
    }

    pub fn handle_list_keys(&self) -> (u16, JsonValue) {
        (
            200,
            json!({ "ok": true, "keys": self.loaded_key_summaries() }),
        )
    }

    /// Computes the deterministically tweaked P-256 public key and DER SPKI for a
    /// customer `(key_id, tweak_domain, tweak_epoch)` tuple (`Q_domain = Q_group + t * G`).
    pub fn handle_tweaked_pubkey(&self, body: &mut Vec<u8>) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct Req {
            key_id: String,
            tweak_domain: String,
            tweak_epoch: u64,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let req = match parsed {
            Ok(r) => r,
            Err(_) => {
                return (
                    400,
                    json!({ "error": "invalid JSON body for p256 tweaked-pubkey" }),
                );
            }
        };
        let key_id = req.key_id.trim();
        let norm_domain = match normalize_and_validate_tweak_domain(&req.tweak_domain) {
            Ok(d) => d,
            Err(_) => {
                return (
                    400,
                    json!({ "error": "invalid tweak_domain (must be a valid RFC 1123 DNS hostname)" }),
                );
            }
        };
        let key = {
            let guard = self.keys.read().unwrap_or_else(|e| e.into_inner());
            guard.get(key_id).cloned()
        };
        let Some(key) = key else {
            return (503, json!({ "error": "p256 key is sealed or unknown" }));
        };
        let tweak = derive_customer_tls_tweak(&norm_domain, req.tweak_epoch);
        let tweaked_pk = match tweak_p256_pubkey_uncompressed(key.group_pubkey(), &tweak) {
            Ok(pk) => pk,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let spki = build_p256_spki_der(&tweaked_pk);
        (
            200,
            json!({
                "ok": true,
                "key_id": key_id,
                "tweak_domain": norm_domain,
                "tweak_epoch": req.tweak_epoch,
                "tweak_scalar_hex": HEXLOWER.encode(&tweak.to_be_bytes()),
                "tweaked_pubkey_hex": HEXLOWER.encode(&tweaked_pk),
                "spki_der_b64": BASE64.encode(&spki),
                "spki_sha256_hex": HEXLOWER.encode(&Sha256::digest(&spki)),
            }),
        )
    }

    pub fn handle_unseal(&self, body: &mut Vec<u8>, peer_is_control: bool) -> (u16, JsonValue) {
        if !peer_is_control {
            zeroize_with_fence(body);
            return (
                403,
                json!({ "error": "p256 unseal requires control/admin privileges" }),
            );
        }
        #[derive(Deserialize)]
        struct Req {
            token: String,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let req = match parsed {
            Ok(r) => r,
            Err(_) => return (400, json!({ "error": "invalid JSON body for p256 unseal" })),
        };
        match self.unseal_token(&req.token) {
            Ok((key_id, node_id, threshold, max_signers, group_pubkey_hex)) => (
                200,
                json!({
                    "ok": true,
                    "key_id": key_id,
                    "node_id": node_id,
                    "threshold": threshold,
                    "max_signers": max_signers,
                    "group_pubkey_hex": group_pubkey_hex,
                }),
            ),
            Err(e) => (400, json!({ "error": e })),
        }
    }

    /// Immediately wipes all loaded P-256 shares and presignature sessions from RAM.
    pub fn seal_all(&self) {
        self.keys.write().unwrap_or_else(|e| e.into_inner()).clear();
        self.r1_b.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.r2_a.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.r3_b.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.presign_r2_a
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.presign_r3_b
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.presigs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    pub fn handle_seal(&self, body: &mut Vec<u8>, peer_is_control: bool) -> (u16, JsonValue) {
        if !peer_is_control {
            zeroize_with_fence(body);
            return (
                403,
                json!({ "error": "p256 seal requires control/admin privileges" }),
            );
        }
        #[derive(Deserialize, Default)]
        struct Req {
            #[serde(default)]
            key_id: Option<String>,
        }
        let req: Req = serde_json::from_slice(body).unwrap_or_default();
        zeroize_with_fence(body);
        let mut keys = self.keys.write().unwrap_or_else(|e| e.into_inner());
        if let Some(kid) = req
            .key_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            keys.remove(kid);
        } else {
            keys.clear();
        }
        self.r1_b.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.r2_a.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.r3_b.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.presign_r2_a
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.presign_r3_b
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.presigs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        (200, json!({ "ok": true }))
    }

    /// Step 1 (`POST /api/v1/p256/sign/r1`, executed on Party B):
    /// generates ephemeral signing nonce `k_B` + Base-OT sender state.
    pub fn handle_sign_r1(&self, body: &mut Vec<u8>, _peer_is_control: bool) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct Req {
            key_id: String,
            #[serde(default)]
            requester_node_id: Option<String>,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let req = match parsed {
            Ok(r) => r,
            Err(_) => {
                return (
                    400,
                    json!({ "error": "invalid JSON body for p256 sign/r1" }),
                );
            }
        };
        if !self.rate_limiter.try_acquire(1) {
            return (429, json!({ "error": "rate limit exceeded" }));
        }
        let key_id = req.key_id.trim();
        let verified_requester = normalize_requester_node_id(req.requester_node_id.as_deref());
        let key = {
            let guard = self.keys.read().unwrap_or_else(|e| e.into_inner());
            guard.get(key_id).cloned()
        };
        let Some(key) = key else {
            return (503, json!({ "error": "p256 key is sealed or unknown" }));
        };

        let mut session_id = [0u8; 16];
        if getrandom::fill(&mut session_id).is_err() {
            return (500, json!({ "error": "entropy unavailable" }));
        }
        let nonce = match P256ThresholdNonce::generate() {
            Ok(n) => n,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let r_point = nonce.pub_point;
        let (base_ot, s_bytes) = match BaseOtSender::start() {
            Ok(v) => v,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let now = Instant::now();
        let mut map = self.r1_b.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, v| now.duration_since(v.created_at) < P256_SESSION_TTL);
        if map.len() >= MAX_PENDING_P256_SESSIONS {
            return (503, json!({ "error": "p256 signing session table full" }));
        }
        map.insert(
            session_id,
            PendingR1B {
                key_id: key_id.to_string(),
                requester_node_id: verified_requester,
                nonce,
                base_ot,
                created_at: now,
            },
        );
        (
            200,
            json!({
                "ok": true,
                "node_id": key.node_id,
                "session_id": HEXLOWER.encode(&session_id),
                "r_point_b64": BASE64.encode(&r_point),
                "base_ot_sender_b64": BASE64.encode(&s_bytes),
            }),
        )
    }

    /// Step 2 (`POST /api/v1/p256/sign/r2`, executed on Party A):
    /// generates Party A's nonce `k_A`, validates preimage policy,
    /// computes `x_in`, runs Base-OT receiver response -> `IknpSender`, stores
    /// `(r_be, x_in, iknp_s)` for Step 4, and returns `(r_point_b64, base_ot_reply_b64)`.
    pub fn handle_sign_r2(&self, body: &mut Vec<u8>, peer_is_control: bool) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct Req {
            key_id: String,
            peer_node_id: u16,
            peer_r_point_b64: String,
            base_ot_sender_b64: String,
            message_b64: String,
            #[serde(default)]
            purpose: Option<String>,
            #[serde(default)]
            tweak_domain: Option<String>,
            #[serde(default)]
            tweak_epoch: Option<u64>,
            #[serde(default)]
            requester_node_id: Option<String>,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let req = match parsed {
            Ok(r) => r,
            Err(_) => {
                return (
                    400,
                    json!({ "error": "invalid JSON body for p256 sign/r2" }),
                );
            }
        };
        if !self.rate_limiter.try_acquire(1) {
            return (429, json!({ "error": "rate limit exceeded" }));
        }
        let key_id = req.key_id.trim();
        let tweak_spec =
            match parse_optional_tweak_spec(req.tweak_domain.as_deref(), req.tweak_epoch) {
                Ok(t) => t,
                Err((status, e)) => return (status, json!({ "error": e })),
            };
        let message = match decode_b64_bounded(&req.message_b64, MAX_P256_MESSAGE_BYTES) {
            Ok(m) => m,
            Err(e) => return (400, json!({ "error": e })),
        };
        let peer_r: [u8; 65] = match decode_b64_fixed(&req.peer_r_point_b64) {
            Ok(p) => p,
            Err(e) => return (400, json!({ "error": e })),
        };
        let _verified_requester = normalize_requester_node_id(req.requester_node_id.as_deref());
        let key = {
            let guard = self.keys.read().unwrap_or_else(|e| e.into_inner());
            guard.get(key_id).cloned()
        };
        let Some(key) = key else {
            return (503, json!({ "error": "p256 key is sealed or unknown" }));
        };
        let (tweak_scalar, effective_pubkey) = match tweak_spec {
            Some(ts) => match tweak_p256_pubkey_uncompressed(key.group_pubkey(), &ts.scalar) {
                Ok(pk) => (Some(ts.scalar), pk),
                Err(e) => return (500, json!({ "error": e.to_string() })),
            },
            None => (None, *key.group_pubkey()),
        };
        if let Err((status, e)) = self.validate_signing_preimage(
            &key_id,
            &message,
            req.purpose.as_deref(),
            &effective_pubkey,
            peer_is_control,
        ) {
            return (status, json!({ "error": e }));
        }
        let s_bytes: [u8; 32] = match decode_b64_fixed(&req.base_ot_sender_b64) {
            Ok(s) => s,
            Err(e) => return (400, json!({ "error": e })),
        };

        let add_key = match key.to_additive_2of2(PartyId::A, req.peer_node_id) {
            Ok(k) => k,
            Err(e) => return (400, json!({ "error": e.to_string() })),
        };
        let nonce_a = match P256ThresholdNonce::generate() {
            Ok(n) => n,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let r_point_a = nonce_a.pub_point;
        let msg_hash: [u8; 32] = Sha256::digest(&message).into();
        let (r_be, x_in) =
            match nonce_a.prepare_mta_inputs_with_tweak(&add_key, &peer_r, &msg_hash, tweak_scalar)
            {
                Ok(v) => v,
                Err(e) => return (500, json!({ "error": e.to_string() })),
            };

        let mut delta = Zeroizing::new([0u8; 16]);
        if getrandom::fill(&mut *delta).is_err() {
            return (500, json!({ "error": "entropy unavailable" }));
        }
        let (base_r_keys, r_pts) = match base_ot_receiver_respond(&s_bytes, *delta) {
            Ok(v) => v,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let iknp_s = IknpSender::from_base_receiver(base_r_keys);

        let mut reply_flat = Vec::with_capacity(IKNP_KAPPA * 32);
        for pt in &r_pts {
            reply_flat.extend_from_slice(pt);
        }

        let mut session_id = [0u8; 16];
        if getrandom::fill(&mut session_id).is_err() {
            return (500, json!({ "error": "entropy unavailable" }));
        }
        let now = Instant::now();
        let mut map = self.r2_a.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, v| now.duration_since(v.created_at) < P256_SESSION_TTL);
        if map.len() >= MAX_PENDING_P256_SESSIONS {
            return (503, json!({ "error": "p256 signing session table full" }));
        }
        map.insert(
            session_id,
            PendingR2A {
                r_be,
                x_in,
                iknp_s,
                created_at: now,
            },
        );
        (
            200,
            json!({
                "ok": true,
                "node_id": key.node_id,
                "session_id": HEXLOWER.encode(&session_id),
                "r_point_b64": BASE64.encode(&r_point_a),
                "base_ot_reply_b64": BASE64.encode(&reply_flat),
            }),
        )
    }

    /// Step 3 (`POST /api/v1/p256/sign/r3`, executed on Party B):
    /// atomically consumes Step-1 state, enforces preimage policy,
    /// finishes Base-OT + IKNP receiver extension on `y_in`, stores `(r_be, y_in, r_batch)`
    /// for Step 5, and returns `iknp_matrix_b64`.
    pub fn handle_sign_r3(&self, body: &mut Vec<u8>, peer_is_control: bool) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct Req {
            session_id: String,
            key_id: String,
            peer_node_id: u16,
            peer_r_point_b64: String,
            base_ot_reply_b64: String,
            message_b64: String,
            #[serde(default)]
            purpose: Option<String>,
            #[serde(default)]
            tweak_domain: Option<String>,
            #[serde(default)]
            tweak_epoch: Option<u64>,
            #[serde(default)]
            requester_node_id: Option<String>,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let req = match parsed {
            Ok(r) => r,
            Err(_) => {
                return (
                    400,
                    json!({ "error": "invalid JSON body for p256 sign/r3" }),
                );
            }
        };
        if !self.rate_limiter.try_acquire(1) {
            return (429, json!({ "error": "rate limit exceeded" }));
        }
        let tweak_spec =
            match parse_optional_tweak_spec(req.tweak_domain.as_deref(), req.tweak_epoch) {
                Ok(t) => t,
                Err((status, e)) => return (status, json!({ "error": e })),
            };
        let session_id = match decode_hex_16(&req.session_id) {
            Ok(id) => id,
            Err(e) => return (400, json!({ "error": e })),
        };
        let message = match decode_b64_bounded(&req.message_b64, MAX_P256_MESSAGE_BYTES) {
            Ok(m) => m,
            Err(e) => return (400, json!({ "error": e })),
        };
        let key_id = req.key_id.trim();
        let verified_requester = normalize_requester_node_id(req.requester_node_id.as_deref());
        let pending = {
            let mut map = self.r1_b.lock().unwrap_or_else(|e| e.into_inner());
            map.remove(&session_id)
        };
        let Some(pending) = pending else {
            return (
                400,
                json!({ "error": "unknown or expired p256 r1 session" }),
            );
        };
        if pending.created_at.elapsed() >= P256_SESSION_TTL || pending.key_id != key_id {
            return (
                400,
                json!({ "error": "expired or mismatched p256 r1 session" }),
            );
        }
        if !peer_is_control
            && pending.requester_node_id.is_some()
            && pending.requester_node_id != verified_requester
        {
            return (
                403,
                json!({ "error": "p256 r3 requester_node_id does not match r1 session owner" }),
            );
        }
        let key = {
            let guard = self.keys.read().unwrap_or_else(|e| e.into_inner());
            guard.get(&pending.key_id).cloned()
        };
        let Some(key) = key else {
            return (503, json!({ "error": "p256 key is sealed or unknown" }));
        };
        let (tweak_scalar, effective_pubkey) = match tweak_spec {
            Some(ts) => match tweak_p256_pubkey_uncompressed(key.group_pubkey(), &ts.scalar) {
                Ok(pk) => (Some(ts.scalar), pk),
                Err(e) => return (500, json!({ "error": e.to_string() })),
            },
            None => (None, *key.group_pubkey()),
        };
        if let Err((status, e)) = self.validate_signing_preimage(
            &key_id,
            &message,
            req.purpose.as_deref(),
            &effective_pubkey,
            peer_is_control,
        ) {
            return (status, json!({ "error": e }));
        }
        let peer_r: [u8; 65] = match decode_b64_fixed(&req.peer_r_point_b64) {
            Ok(p) => p,
            Err(e) => return (400, json!({ "error": e })),
        };
        let reply_raw = match decode_b64_bounded(&req.base_ot_reply_b64, IKNP_KAPPA * 32 + 4) {
            Ok(b) if b.len() == IKNP_KAPPA * 32 => b,
            _ => return (400, json!({ "error": "invalid base_ot_reply_b64 length" })),
        };
        let mut r_pts = [[0u8; 32]; IKNP_KAPPA];
        for (i, slot) in r_pts.iter_mut().enumerate() {
            slot.copy_from_slice(&reply_raw[i * 32..(i + 1) * 32]);
        }

        let add_key = match key.to_additive_2of2(PartyId::B, req.peer_node_id) {
            Ok(k) => k,
            Err(e) => return (400, json!({ "error": e.to_string() })),
        };
        let msg_hash: [u8; 32] = Sha256::digest(&message).into();
        let (r_be, y_in) = match pending.nonce.prepare_mta_inputs_with_tweak(
            &add_key,
            &peer_r,
            &msg_hash,
            tweak_scalar,
        ) {
            Ok(v) => v,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let base_s_keys = match pending.base_ot.finish(&r_pts) {
            Ok(k) => k,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let mut iknp_r = IknpReceiver::from_base_sender(base_s_keys);
        let choices = mta_p256_pack_choice_bits(&y_in);
        let (mat, r_batch) = match iknp_r.extend(&choices, P256_MTA_TOTAL_OTS) {
            Ok(v) => v,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };

        let mut next_session_id = [0u8; 16];
        if getrandom::fill(&mut next_session_id).is_err() {
            return (500, json!({ "error": "entropy unavailable" }));
        }
        let now = Instant::now();
        let mut map = self.r3_b.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, v| now.duration_since(v.created_at) < P256_SESSION_TTL);
        if map.len() >= MAX_PENDING_P256_SESSIONS {
            return (503, json!({ "error": "p256 signing session table full" }));
        }
        map.insert(
            next_session_id,
            PendingR3B {
                r_be,
                y_in,
                r_batch,
                created_at: now,
            },
        );
        let mut mat_bytes = Vec::with_capacity(12 + mat.u_columns.len());
        mat_bytes.extend_from_slice(&mat.batch_id.to_le_bytes());
        mat_bytes.extend_from_slice(&(mat.num_ots as u32).to_le_bytes());
        mat_bytes.extend_from_slice(&mat.u_columns);
        (
            200,
            json!({
                "ok": true,
                "session_id": HEXLOWER.encode(&next_session_id),
                "iknp_matrix_b64": BASE64.encode(&mat_bytes),
            }),
        )
    }

    /// Step 4 (`POST /api/v1/p256/sign/r4`, executed on Party A):
    /// atomically consumes Step-2 state, processes `iknp_matrix_b64`, runs
    /// `ot_mta_p256_sender`, and returns `(r_hex, s_share_hex, mta_cts_b64)`.
    pub fn handle_sign_r4(&self, body: &mut Vec<u8>, _peer_is_control: bool) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct Req {
            session_id: String,
            iknp_matrix_b64: String,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let req = match parsed {
            Ok(r) => r,
            Err(_) => {
                return (
                    400,
                    json!({ "error": "invalid JSON body for p256 sign/r4" }),
                );
            }
        };
        if !self.rate_limiter.try_acquire(1) {
            return (429, json!({ "error": "rate limit exceeded" }));
        }
        let session_id = match decode_hex_16(&req.session_id) {
            Ok(id) => id,
            Err(e) => return (400, json!({ "error": e })),
        };
        let mat_raw = match decode_b64_bounded(&req.iknp_matrix_b64, 32 * 1024) {
            Ok(b) if b.len() >= 12 => b,
            _ => return (400, json!({ "error": "invalid IKNP matrix" })),
        };
        let mut pending = match self
            .r2_a
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&session_id)
        {
            Some(p) if p.created_at.elapsed() < P256_SESSION_TTL => p,
            _ => {
                return (
                    400,
                    json!({ "error": "unknown or expired p256 r2 session" }),
                );
            }
        };
        let batch_id = u64::from_le_bytes(mat_raw[0..8].try_into().unwrap());
        let num_ots = u32::from_le_bytes(mat_raw[8..12].try_into().unwrap()) as usize;
        if num_ots != P256_MTA_TOTAL_OTS {
            return (400, json!({ "error": "invalid IKNP matrix num_ots" }));
        }
        let mat = IknpExtMatrix {
            batch_id,
            num_ots,
            u_columns: mat_raw[12..].to_vec(),
        };
        let s_batch = match pending.iknp_s.process_matrix(&mat) {
            Ok(b) => b,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let (alpha, cts) = match ot_mta_p256_sender(&pending.x_in, &s_batch) {
            Ok(v) => v,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let s1 = alpha[0].add(alpha[1]);
        let mut cts_flat = Vec::with_capacity(cts.len() * 32);
        for c in &cts {
            cts_flat.extend_from_slice(c);
        }
        (
            200,
            json!({
                "ok": true,
                "r_hex": HEXLOWER.encode(&pending.r_be),
                "s_share_hex": HEXLOWER.encode(&s1.to_be_bytes()),
                "mta_cts_b64": BASE64.encode(&cts_flat),
            }),
        )
    }

    /// Step 5 (`POST /api/v1/p256/sign/r5`, executed on Party B):
    /// atomically consumes Step-3 state, runs `ot_mta_p256_receiver`, and returns
    /// `(r_hex, s_share_hex)`.
    pub fn handle_sign_r5(&self, body: &mut Vec<u8>, _peer_is_control: bool) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct Req {
            session_id: String,
            mta_cts_b64: String,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let req = match parsed {
            Ok(r) => r,
            Err(_) => {
                return (
                    400,
                    json!({ "error": "invalid JSON body for p256 sign/r5" }),
                );
            }
        };
        if !self.rate_limiter.try_acquire(1) {
            return (429, json!({ "error": "rate limit exceeded" }));
        }
        let session_id = match decode_hex_16(&req.session_id) {
            Ok(id) => id,
            Err(e) => return (400, json!({ "error": e })),
        };
        let cts_raw = match decode_b64_bounded(&req.mta_cts_b64, P256_MTA_TOTAL_OTS * 32 + 4) {
            Ok(b) if b.len() == P256_MTA_TOTAL_OTS * 32 => b,
            _ => return (400, json!({ "error": "invalid mta_cts_b64 length" })),
        };
        let pending = match self
            .r3_b
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&session_id)
        {
            Some(p) if p.created_at.elapsed() < P256_SESSION_TTL => p,
            _ => {
                return (
                    400,
                    json!({ "error": "unknown or expired p256 r3 session" }),
                );
            }
        };
        let mut cts = Vec::with_capacity(P256_MTA_TOTAL_OTS);
        for chunk in cts_raw.chunks_exact(32) {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(chunk);
            cts.push(arr);
        }
        let beta = match ot_mta_p256_receiver(&pending.y_in, &cts, &pending.r_batch) {
            Ok(v) => v,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let s2 = beta[0].add(beta[1]);
        (
            200,
            json!({
                "ok": true,
                "r_hex": HEXLOWER.encode(&pending.r_be),
                "s_share_hex": HEXLOWER.encode(&s2.to_be_bytes()),
            }),
        )
    }

    // ------------------------------------------------------------------------
    // Offline-Online P-256 Presignatures (1-RTT Online Signing!)
    // ------------------------------------------------------------------------

    /// Offline presign Step 2 (`POST /api/v1/p256/presign/r2`, Party A):
    /// message-independent nonce + Base-OT reply using 3-scalar MtA inputs.
    pub fn handle_presign_r2(&self, body: &mut Vec<u8>, _peer_is_control: bool) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct Req {
            key_id: String,
            peer_node_id: u16,
            peer_r_point_b64: String,
            base_ot_sender_b64: String,
            #[serde(default)]
            requester_node_id: Option<String>,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let req = match parsed {
            Ok(r) => r,
            Err(_) => {
                return (
                    400,
                    json!({ "error": "invalid JSON body for p256 presign/r2" }),
                );
            }
        };
        if !self.rate_limiter.try_acquire(1) {
            return (429, json!({ "error": "rate limit exceeded" }));
        }
        let key_id = req.key_id.trim().to_string();
        let peer_r: [u8; 65] = match decode_b64_fixed(&req.peer_r_point_b64) {
            Ok(p) => p,
            Err(e) => return (400, json!({ "error": e })),
        };
        let verified_requester = normalize_requester_node_id(req.requester_node_id.as_deref());
        let key = {
            let guard = self.keys.read().unwrap_or_else(|e| e.into_inner());
            guard.get(&key_id).cloned()
        };
        let Some(key) = key else {
            return (503, json!({ "error": "p256 key is sealed or unknown" }));
        };
        let s_pub: [u8; 32] = match decode_b64_fixed(&req.base_ot_sender_b64) {
            Ok(p) => p,
            Err(e) => return (400, json!({ "error": e })),
        };
        let add_key = match key.to_additive_2of2(PartyId::A, req.peer_node_id) {
            Ok(k) => k,
            Err(e) => return (400, json!({ "error": e.to_string() })),
        };
        let nonce = match P256ThresholdNonce::generate() {
            Ok(n) => n,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let r_point_a = nonce.pub_point;
        let (r_be, x_in) = match nonce.prepare_presign_mta_inputs(&add_key, &peer_r) {
            Ok(v) => v,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let mut delta = [0u8; 16];
        if getrandom::fill(&mut delta).is_err() {
            return (500, json!({ "error": "entropy unavailable" }));
        }
        let (base_r_keys, r_pts) = match base_ot_receiver_respond(&s_pub, delta) {
            Ok(v) => v,
            Err(e) => return (400, json!({ "error": e.to_string() })),
        };
        let iknp_s = IknpSender::from_base_receiver(base_r_keys);
        let mut reply_flat = Vec::with_capacity(IKNP_KAPPA * 32);
        for pt in &r_pts {
            reply_flat.extend_from_slice(pt);
        }
        let mut session_id = [0u8; 16];
        if getrandom::fill(&mut session_id).is_err() {
            return (500, json!({ "error": "entropy unavailable" }));
        }
        let now = Instant::now();
        let mut map = self.presign_r2_a.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, v| now.duration_since(v.created_at) < P256_SESSION_TTL);
        if map.len() >= MAX_PENDING_P256_SESSIONS {
            return (503, json!({ "error": "p256 presign r2 table full" }));
        }
        map.insert(
            session_id,
            PendingPresignR2A {
                key_id,
                r_be,
                x_in,
                iknp_s,
                requester_node_id: verified_requester,
                created_at: now,
            },
        );
        (
            200,
            json!({
                "ok": true,
                "node_id": key.node_id,
                "session_id": HEXLOWER.encode(&session_id),
                "r_point_b64": BASE64.encode(&r_point_a),
                "base_ot_reply_b64": BASE64.encode(&reply_flat),
            }),
        )
    }

    /// Offline presign Step 3 (`POST /api/v1/p256/presign/r3`, Party B).
    pub fn handle_presign_r3(&self, body: &mut Vec<u8>, peer_is_control: bool) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct Req {
            session_id: String,
            key_id: String,
            peer_node_id: u16,
            peer_r_point_b64: String,
            base_ot_reply_b64: String,
            #[serde(default)]
            requester_node_id: Option<String>,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let req = match parsed {
            Ok(r) => r,
            Err(_) => {
                return (
                    400,
                    json!({ "error": "invalid JSON body for p256 presign/r3" }),
                );
            }
        };
        if !self.rate_limiter.try_acquire(1) {
            return (429, json!({ "error": "rate limit exceeded" }));
        }
        let session_id = match decode_hex_16(&req.session_id) {
            Ok(id) => id,
            Err(e) => return (400, json!({ "error": e })),
        };
        let key_id = req.key_id.trim();
        let verified_requester = normalize_requester_node_id(req.requester_node_id.as_deref());
        let pending = {
            let mut map = self.r1_b.lock().unwrap_or_else(|e| e.into_inner());
            map.remove(&session_id)
        };
        let Some(pending) = pending else {
            return (
                400,
                json!({ "error": "unknown or expired p256 r1 session" }),
            );
        };
        if pending.created_at.elapsed() >= P256_SESSION_TTL || pending.key_id != key_id {
            return (
                400,
                json!({ "error": "expired or mismatched p256 r1 session" }),
            );
        }
        if !peer_is_control
            && pending.requester_node_id.is_some()
            && pending.requester_node_id != verified_requester
        {
            return (
                403,
                json!({ "error": "p256 presign r3 requester_node_id does not match r1 session owner" }),
            );
        }
        let key = {
            let guard = self.keys.read().unwrap_or_else(|e| e.into_inner());
            guard.get(&pending.key_id).cloned()
        };
        let Some(key) = key else {
            return (503, json!({ "error": "p256 key is sealed or unknown" }));
        };
        let peer_r: [u8; 65] = match decode_b64_fixed(&req.peer_r_point_b64) {
            Ok(p) => p,
            Err(e) => return (400, json!({ "error": e })),
        };
        let reply_raw = match decode_b64_bounded(&req.base_ot_reply_b64, IKNP_KAPPA * 32 + 4) {
            Ok(b) if b.len() == IKNP_KAPPA * 32 => b,
            _ => return (400, json!({ "error": "invalid base_ot_reply_b64 length" })),
        };
        let mut r_pts = [[0u8; 32]; IKNP_KAPPA];
        for (i, slot) in r_pts.iter_mut().enumerate() {
            slot.copy_from_slice(&reply_raw[i * 32..(i + 1) * 32]);
        }
        let add_key = match key.to_additive_2of2(PartyId::B, req.peer_node_id) {
            Ok(k) => k,
            Err(e) => return (400, json!({ "error": e.to_string() })),
        };
        let (r_be, y_in) = match pending.nonce.prepare_presign_mta_inputs(&add_key, &peer_r) {
            Ok(v) => v,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let base_s_keys = match pending.base_ot.finish(&r_pts) {
            Ok(k) => k,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let mut iknp_r = IknpReceiver::from_base_sender(base_s_keys);
        let choices = mta_p256_pack_choice_bits(&y_in);
        let (mat, r_batch) = match iknp_r.extend(&choices, P256_PRESIG_MTA_TOTAL_OTS) {
            Ok(v) => v,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let mut next_session_id = [0u8; 16];
        if getrandom::fill(&mut next_session_id).is_err() {
            return (500, json!({ "error": "entropy unavailable" }));
        }
        let now = Instant::now();
        let mut map = self.presign_r3_b.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, v| now.duration_since(v.created_at) < P256_SESSION_TTL);
        if map.len() >= MAX_PENDING_P256_SESSIONS {
            return (503, json!({ "error": "p256 presign r3 table full" }));
        }
        map.insert(
            next_session_id,
            PendingPresignR3B {
                key_id: pending.key_id,
                r_be,
                y_in,
                r_batch,
                requester_node_id: verified_requester.or(pending.requester_node_id),
                created_at: now,
            },
        );
        let mut mat_bytes = Vec::with_capacity(12 + mat.u_columns.len());
        mat_bytes.extend_from_slice(&mat.batch_id.to_le_bytes());
        mat_bytes.extend_from_slice(&(mat.num_ots as u32).to_le_bytes());
        mat_bytes.extend_from_slice(&mat.u_columns);
        (
            200,
            json!({
                "ok": true,
                "session_id": HEXLOWER.encode(&next_session_id),
                "iknp_matrix_b64": BASE64.encode(&mat_bytes),
            }),
        )
    }

    /// Offline presign Step 4 (`POST /api/v1/p256/presign/r4`, Party A):
    /// stores `(r_be, alpha_a, beta_a)` in RAM and returns `(presig_id, r_hex, mta_cts_b64)`.
    pub fn handle_presign_r4(&self, body: &mut Vec<u8>, _peer_is_control: bool) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct Req {
            session_id: String,
            iknp_matrix_b64: String,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let req = match parsed {
            Ok(r) => r,
            Err(_) => {
                return (
                    400,
                    json!({ "error": "invalid JSON body for p256 presign/r4" }),
                );
            }
        };
        if !self.rate_limiter.try_acquire(1) {
            return (429, json!({ "error": "rate limit exceeded" }));
        }
        let session_id = match decode_hex_16(&req.session_id) {
            Ok(id) => id,
            Err(e) => return (400, json!({ "error": e })),
        };
        let mat_raw = match decode_b64_bounded(&req.iknp_matrix_b64, 48 * 1024) {
            Ok(b) if b.len() >= 12 => b,
            _ => return (400, json!({ "error": "invalid IKNP matrix" })),
        };
        let mut pending = match self
            .presign_r2_a
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&session_id)
        {
            Some(p) if p.created_at.elapsed() < P256_SESSION_TTL => p,
            _ => {
                return (
                    400,
                    json!({ "error": "unknown or expired p256 presign r2 session" }),
                );
            }
        };
        let batch_id = u64::from_le_bytes(mat_raw[0..8].try_into().unwrap());
        let num_ots = u32::from_le_bytes(mat_raw[8..12].try_into().unwrap()) as usize;
        if num_ots != P256_PRESIG_MTA_TOTAL_OTS {
            return (
                400,
                json!({ "error": "invalid presign IKNP matrix num_ots" }),
            );
        }
        let mat = IknpExtMatrix {
            batch_id,
            num_ots,
            u_columns: mat_raw[12..].to_vec(),
        };
        let s_batch = match pending.iknp_s.process_matrix(&mat) {
            Ok(b) => b,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let (a_shares, cts) = match ot_mta_p256_sender(&pending.x_in, &s_batch) {
            Ok(v) => v,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let alpha_a = a_shares[0];
        let beta_a = a_shares[1].add(a_shares[2]);
        let mut presig_id = [0u8; 16];
        if getrandom::fill(&mut presig_id).is_err() {
            return (500, json!({ "error": "entropy unavailable" }));
        }
        let now = Instant::now();
        {
            let mut map = self.presigs.lock().unwrap_or_else(|e| e.into_inner());
            map.retain(|_, v| now.duration_since(v.created_at) < P256_PRESIG_TTL);
            if map.len() >= MAX_PENDING_P256_PRESIGS {
                return (503, json!({ "error": "p256 presignature table full" }));
            }
            map.insert(
                presig_id,
                StoredP256Presig {
                    key_id: pending.key_id,
                    requester_node_id: pending.requester_node_id,
                    r_be: pending.r_be,
                    alpha: alpha_a,
                    beta: beta_a,
                    created_at: now,
                },
            );
        }
        let mut cts_flat = Vec::with_capacity(cts.len() * 32);
        for c in &cts {
            cts_flat.extend_from_slice(c);
        }
        (
            200,
            json!({
                "ok": true,
                "presig_id": HEXLOWER.encode(&presig_id),
                "r_hex": HEXLOWER.encode(&pending.r_be),
                "mta_cts_b64": BASE64.encode(&cts_flat),
            }),
        )
    }

    /// Offline presign Step 5 (`POST /api/v1/p256/presign/r5`, Party B):
    /// stores `(r_be, alpha_b, beta_b)` in RAM and returns `(presig_id, r_hex)`.
    pub fn handle_presign_r5(&self, body: &mut Vec<u8>, _peer_is_control: bool) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct Req {
            session_id: String,
            mta_cts_b64: String,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let req = match parsed {
            Ok(r) => r,
            Err(_) => {
                return (
                    400,
                    json!({ "error": "invalid JSON body for p256 presign/r5" }),
                );
            }
        };
        if !self.rate_limiter.try_acquire(1) {
            return (429, json!({ "error": "rate limit exceeded" }));
        }
        let session_id = match decode_hex_16(&req.session_id) {
            Ok(id) => id,
            Err(e) => return (400, json!({ "error": e })),
        };
        let cts_raw = match decode_b64_bounded(&req.mta_cts_b64, P256_PRESIG_MTA_TOTAL_OTS * 32 + 4)
        {
            Ok(b) if b.len() == P256_PRESIG_MTA_TOTAL_OTS * 32 => b,
            _ => {
                return (
                    400,
                    json!({ "error": "invalid presign mta_cts_b64 length" }),
                );
            }
        };
        let pending = match self
            .presign_r3_b
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&session_id)
        {
            Some(p) if p.created_at.elapsed() < P256_SESSION_TTL => p,
            _ => {
                return (
                    400,
                    json!({ "error": "unknown or expired p256 presign r3 session" }),
                );
            }
        };
        let mut cts = Vec::with_capacity(P256_PRESIG_MTA_TOTAL_OTS);
        for chunk in cts_raw.chunks_exact(32) {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(chunk);
            cts.push(arr);
        }
        let b_shares = match ot_mta_p256_receiver(&pending.y_in, &cts, &pending.r_batch) {
            Ok(v) => v,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let alpha_b = b_shares[0];
        let beta_b = b_shares[1].add(b_shares[2]);
        let mut presig_id = [0u8; 16];
        if getrandom::fill(&mut presig_id).is_err() {
            return (500, json!({ "error": "entropy unavailable" }));
        }
        let now = Instant::now();
        {
            let mut map = self.presigs.lock().unwrap_or_else(|e| e.into_inner());
            map.retain(|_, v| now.duration_since(v.created_at) < P256_PRESIG_TTL);
            if map.len() >= MAX_PENDING_P256_PRESIGS {
                return (503, json!({ "error": "p256 presignature table full" }));
            }
            map.insert(
                presig_id,
                StoredP256Presig {
                    key_id: pending.key_id,
                    requester_node_id: pending.requester_node_id,
                    r_be: pending.r_be,
                    alpha: alpha_b,
                    beta: beta_b,
                    created_at: now,
                },
            );
        }
        (
            200,
            json!({
                "ok": true,
                "presig_id": HEXLOWER.encode(&presig_id),
                "r_hex": HEXLOWER.encode(&pending.r_be),
            }),
        )
    }

    /// Online 1-RTT signing (`POST /api/v1/p256/presign/sign`, executed in parallel on Party A & B):
    /// enforces RFC 8446 preimage policy, atomically consumes `presig_id`,
    /// and returns `s_share = alpha * (H(msg) + r * t) + r * beta (mod n)`.
    pub fn handle_presign_sign(
        &self,
        body: &mut Vec<u8>,
        peer_is_control: bool,
    ) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct Req {
            presig_id: String,
            key_id: String,
            message_b64: String,
            #[serde(default)]
            purpose: Option<String>,
            #[serde(default)]
            tweak_domain: Option<String>,
            #[serde(default)]
            tweak_epoch: Option<u64>,
            #[serde(default)]
            requester_node_id: Option<String>,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let req = match parsed {
            Ok(r) => r,
            Err(_) => {
                return (
                    400,
                    json!({ "error": "invalid JSON body for p256 presign/sign" }),
                );
            }
        };
        if !self.rate_limiter.try_acquire(1) {
            return (429, json!({ "error": "rate limit exceeded" }));
        }
        let tweak_spec =
            match parse_optional_tweak_spec(req.tweak_domain.as_deref(), req.tweak_epoch) {
                Ok(t) => t,
                Err((status, e)) => return (status, json!({ "error": e })),
            };
        let presig_id = match decode_hex_16(&req.presig_id) {
            Ok(id) => id,
            Err(e) => return (400, json!({ "error": e })),
        };
        let key_id = req.key_id.trim();
        let message = match decode_b64_bounded(&req.message_b64, MAX_P256_MESSAGE_BYTES) {
            Ok(m) => m,
            Err(e) => return (400, json!({ "error": e })),
        };
        let verified_requester = normalize_requester_node_id(req.requester_node_id.as_deref());
        let key = {
            let guard = self.keys.read().unwrap_or_else(|e| e.into_inner());
            guard.get(key_id).cloned()
        };
        let Some(key) = key else {
            return (503, json!({ "error": "p256 key is sealed or unknown" }));
        };
        let (tweak_scalar, effective_pubkey) = match tweak_spec {
            Some(ts) => match tweak_p256_pubkey_uncompressed(key.group_pubkey(), &ts.scalar) {
                Ok(pk) => (Some(ts.scalar), pk),
                Err(e) => return (500, json!({ "error": e.to_string() })),
            },
            None => (None, *key.group_pubkey()),
        };
        if let Err((status, e)) = self.validate_signing_preimage(
            &key_id,
            &message,
            req.purpose.as_deref(),
            &effective_pubkey,
            peer_is_control,
        ) {
            return (status, json!({ "error": e }));
        }
        let presig = {
            let mut map = self.presigs.lock().unwrap_or_else(|e| e.into_inner());
            map.remove(&presig_id)
        };
        let Some(presig) = presig else {
            return (400, json!({ "error": "unknown or expired p256 presig_id" }));
        };
        if presig.created_at.elapsed() >= P256_PRESIG_TTL || presig.key_id != key_id {
            return (
                400,
                json!({ "error": "expired or mismatched p256 presig_id" }),
            );
        }
        if !peer_is_control
            && presig.requester_node_id.is_some()
            && presig.requester_node_id != verified_requester
        {
            return (
                403,
                json!({ "error": "p256 presign/sign requester_node_id does not match presig owner" }),
            );
        }
        let msg_hash: [u8; 32] = Sha256::digest(&message).into();
        let z = P256Scalar::from_be_bytes_mod_n(&msg_hash);
        let r = P256Scalar::from_be_bytes_mod_n(&presig.r_be);
        let z_eff = match tweak_scalar {
            Some(t) => z.add(r.mul(t)),
            None => z,
        };
        let s_share = presig.alpha.mul(z_eff).add(r.mul(presig.beta));
        (
            200,
            json!({
                "ok": true,
                "r_hex": HEXLOWER.encode(&presig.r_be),
                "s_share_hex": HEXLOWER.encode(&s_share.to_be_bytes()),
            }),
        )
    }

    /// Computes a Lagrange-weighted partial P-256 ECDH point for Blind Control Plane
    /// origin unsealing. Strictly limited to dedicated sealing key IDs (`origin_seal*`
    /// or `blind_seal*`) so TLS signing keys can never be used as ECDH oracles.
    pub fn handle_ecdh_share(&self, body: &mut Vec<u8>) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct Req {
            key_id: String,
            peer_node_id: u16,
            epk_hex: String,
            #[serde(default)]
            host: Option<String>,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body.as_mut_slice());
        body.clear();
        let req = match parsed {
            Ok(r) => r,
            Err(_) => return (400, json!({ "error": "invalid p256 ecdh-share JSON body" })),
        };
        let key_id = req.key_id.trim();
        if !valid_frost_key_id(key_id)
            || !(key_id.starts_with("origin_seal") || key_id.starts_with("blind_seal"))
        {
            return (
                403,
                json!({ "error": "p256 ecdh-share requires a dedicated origin_seal* or blind_seal* key_id" }),
            );
        }
        if let Some(ref h) = req.host
            && normalize_and_validate_tweak_domain(h).is_err()
        {
            return (400, json!({ "error": "invalid host in p256 ecdh-share" }));
        }
        if !self.rate_limiter.try_acquire(1) {
            return (429, json!({ "error": "monarch p256 rate limit exceeded" }));
        }
        let epk_vec = match HEXLOWER_PERMISSIVE.decode(req.epk_hex.trim().as_bytes()) {
            Ok(v) if v.len() == 65 => v,
            _ => return (400, json!({ "error": "epk_hex must be 65 bytes uncompressed P-256 point" })),
        };
        let mut epk_arr = [0u8; 65];
        epk_arr.copy_from_slice(&epk_vec);

        let key = {
            let keys = self.keys.read().unwrap_or_else(|e| e.into_inner());
            keys.get(key_id).cloned()
        };
        let Some(key) = key else {
            return (404, json!({ "error": "unknown or sealed p256 key_id" }));
        };
        let epoch = self
            .key_epochs
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(key_id)
            .copied()
            .unwrap_or(1);
        match key.ecdh_partial_share(req.peer_node_id, &epk_arr) {
            Ok(partial) => (
                200,
                json!({
                    "ok": true,
                    "key_id": key_id,
                    "node_id": key.node_id,
                    "pss_epoch": epoch,
                    "partial_point_hex": HEXLOWER.encode(&partial),
                }),
            ),
            Err(e) => (400, json!({ "error": e.to_string() })),
        }
    }

    /// Generates this node's Feldman VSS zero-constant PSS contribution for `key_id`.
    pub fn handle_pss_propose(&self, body: &mut Vec<u8>, peer_is_control: bool) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct Req {
            key_id: String,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body.as_mut_slice());
        body.clear();
        if !peer_is_control {
            return (403, json!({ "error": "p256 pss/propose requires admin control peer" }));
        }
        let req = match parsed {
            Ok(r) => r,
            Err(_) => return (400, json!({ "error": "invalid p256 pss/propose JSON body" })),
        };
        let key_id = req.key_id.trim();
        let key = {
            let keys = self.keys.read().unwrap_or_else(|e| e.into_inner());
            keys.get(key_id).cloned()
        };
        let Some(key) = key else {
            return (404, json!({ "error": "unknown or sealed p256 key_id" }));
        };
        let epoch = self
            .key_epochs
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(key_id)
            .copied()
            .unwrap_or(1);
        match p256_pss_generate_contribution(key.node_id, key.max_signers) {
            Ok(contrib) => {
                let mut deltas_map = serde_json::Map::new();
                for (recv_id, delta) in &contrib.deltas {
                    deltas_map.insert(
                        recv_id.to_string(),
                        JsonValue::String(HEXLOWER.encode(&**delta)),
                    );
                }
                (
                    200,
                    json!({
                        "ok": true,
                        "key_id": key_id,
                        "sender_node_id": contrib.sender_node_id,
                        "current_epoch": epoch,
                        "target_epoch": epoch.saturating_add(1),
                        "commitment_hex": HEXLOWER.encode(&contrib.commitment),
                        "deltas": deltas_map,
                    }),
                )
            }
            Err(e) => (500, json!({ "error": e.to_string() })),
        }
    }

    /// Applies verified Feldman VSS zero-polynomial deltas to rotate this node's
    /// Shamir share in RAM, increments `pss_epoch`, and flushes all stale presigs.
    pub fn handle_pss_apply(&self, body: &mut Vec<u8>, peer_is_control: bool) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct DeltaItem {
            delta_hex: String,
            commitment_hex: String,
        }
        #[derive(Deserialize)]
        struct Req {
            key_id: String,
            expected_epoch: u64,
            contributions: Vec<DeltaItem>,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body.as_mut_slice());
        body.clear();
        if !peer_is_control {
            return (403, json!({ "error": "p256 pss/apply requires admin control peer" }));
        }
        let req = match parsed {
            Ok(r) => r,
            Err(_) => return (400, json!({ "error": "invalid p256 pss/apply JSON body" })),
        };
        let key_id = req.key_id.trim();
        if req.contributions.is_empty() || req.contributions.len() > 16 {
            return (400, json!({ "error": "contributions must contain 1..=16 entries" }));
        }
        let mut decoded = Vec::with_capacity(req.contributions.len());
        for item in &req.contributions {
            let d_vec = match HEXLOWER_PERMISSIVE.decode(item.delta_hex.trim().as_bytes()) {
                Ok(v) if v.len() == 32 => v,
                _ => return (400, json!({ "error": "delta_hex must be 32 bytes" })),
            };
            let c_vec = match HEXLOWER_PERMISSIVE.decode(item.commitment_hex.trim().as_bytes()) {
                Ok(v) if v.len() == 65 => v,
                _ => return (400, json!({ "error": "commitment_hex must be 65 bytes" })),
            };
            let mut d_arr = [0u8; 32];
            d_arr.copy_from_slice(&d_vec);
            let mut c_arr = [0u8; 65];
            c_arr.copy_from_slice(&c_vec);
            decoded.push((d_arr, c_arr));
        }

        let mut keys = self.keys.write().unwrap_or_else(|e| e.into_inner());
        let mut epochs = self.key_epochs.write().unwrap_or_else(|e| e.into_inner());
        let Some(cur_key) = keys.get(key_id).cloned() else {
            return (404, json!({ "error": "unknown or sealed p256 key_id" }));
        };
        let cur_epoch = epochs.get(key_id).copied().unwrap_or(1);
        if req.expected_epoch != cur_epoch {
            return (
                409,
                json!({ "error": "pss epoch mismatch", "current_epoch": cur_epoch }),
            );
        }
        let rotated = match cur_key.apply_pss_deltas(&decoded) {
            Ok(k) => k,
            Err(e) => return (400, json!({ "error": e.to_string() })),
        };
        let new_epoch = cur_epoch.saturating_add(1);
        let group_pk_hex = HEXLOWER.encode(rotated.group_pubkey());
        let node_id = rotated.node_id;
        keys.insert(key_id.to_string(), Arc::new(rotated));
        epochs.insert(key_id.to_string(), new_epoch);
        drop(epochs);
        drop(keys);

        // Flush any pre-PSS presignatures and in-flight sessions for this key_id.
        if let Ok(mut map) = self.presigs.lock() {
            map.retain(|_, p| p.key_id != key_id);
        }
        if let Ok(mut map) = self.presign_r2_a.lock() {
            map.retain(|_, p| p.key_id != key_id);
        }
        if let Ok(mut map) = self.presign_r3_b.lock() {
            map.retain(|_, p| p.key_id != key_id);
        }
        (
            200,
            json!({
                "ok": true,
                "key_id": key_id,
                "node_id": node_id,
                "pss_epoch": new_epoch,
                "group_pubkey_hex": group_pk_hex,
            }),
        )
    }

    /// Computes a blinded Lagrange recovery partial for a freshly rebooted peer node.
    pub fn handle_pss_recover_partial(
        &self,
        body: &mut Vec<u8>,
        peer_is_control: bool,
    ) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct Req {
            key_id: String,
            other_live_id: u16,
            target_node_id: u16,
            blind_hex: String,
            add_blind: bool,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body.as_mut_slice());
        body.clear();
        if !peer_is_control {
            return (
                403,
                json!({ "error": "p256 pss/recover-partial requires admin control peer" }),
            );
        }
        let req = match parsed {
            Ok(r) => r,
            Err(_) => {
                return (
                    400,
                    json!({ "error": "invalid p256 pss/recover-partial JSON body" }),
                )
            }
        };
        let key_id = req.key_id.trim();
        let blind_vec = match HEXLOWER_PERMISSIVE.decode(req.blind_hex.trim().as_bytes()) {
            Ok(v) if v.len() == 32 => v,
            _ => return (400, json!({ "error": "blind_hex must be 32 bytes" })),
        };
        let mut blind_arr = Zeroizing::new([0u8; 32]);
        blind_arr.copy_from_slice(&blind_vec);
        let key = {
            let keys = self.keys.read().unwrap_or_else(|e| e.into_inner());
            keys.get(key_id).cloned()
        };
        let Some(key) = key else {
            return (404, json!({ "error": "unknown or sealed p256 key_id" }));
        };
        let epoch = self
            .key_epochs
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(key_id)
            .copied()
            .unwrap_or(1);
        match key.pss_recovery_partial(
            req.other_live_id,
            req.target_node_id,
            &blind_arr,
            req.add_blind,
        ) {
            Ok(partial) => (
                200,
                json!({
                    "ok": true,
                    "key_id": key_id,
                    "sender_node_id": key.node_id,
                    "target_node_id": req.target_node_id,
                    "threshold": key.threshold,
                    "max_signers": key.max_signers,
                    "pss_epoch": epoch,
                    "group_pubkey_hex": HEXLOWER.encode(key.group_pubkey()),
                    "partial_hex": HEXLOWER.encode(&*partial),
                }),
            ),
            Err(e) => (400, json!({ "error": e.to_string() })),
        }
    }

    /// Combines two blinded recovery partials from live peers and installs the
    /// current-epoch share directly into RAM (zero static disk shares required).
    pub fn handle_pss_recover_install(
        &self,
        body: &mut Vec<u8>,
        peer_is_control: bool,
    ) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct Req {
            key_id: String,
            node_id: u16,
            threshold: u16,
            max_signers: u16,
            pss_epoch: u64,
            group_pubkey_hex: String,
            partial_a_hex: String,
            partial_b_hex: String,
        }
        let parsed: Result<Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body.as_mut_slice());
        body.clear();
        if !peer_is_control {
            return (
                403,
                json!({ "error": "p256 pss/recover-install requires admin control peer" }),
            );
        }
        let req = match parsed {
            Ok(r) => r,
            Err(_) => {
                return (
                    400,
                    json!({ "error": "invalid p256 pss/recover-install JSON body" }),
                )
            }
        };
        let key_id = req.key_id.trim();
        if !valid_frost_key_id(key_id) {
            return (400, json!({ "error": "invalid p256 key_id" }));
        }
        let pk_vec = match HEXLOWER_PERMISSIVE.decode(req.group_pubkey_hex.trim().as_bytes()) {
            Ok(v) if v.len() == 65 => v,
            _ => return (400, json!({ "error": "group_pubkey_hex must be 65 bytes" })),
        };
        let pa_vec = match HEXLOWER_PERMISSIVE.decode(req.partial_a_hex.trim().as_bytes()) {
            Ok(v) if v.len() == 32 => v,
            _ => return (400, json!({ "error": "partial_a_hex must be 32 bytes" })),
        };
        let pb_vec = match HEXLOWER_PERMISSIVE.decode(req.partial_b_hex.trim().as_bytes()) {
            Ok(v) if v.len() == 32 => v,
            _ => return (400, json!({ "error": "partial_b_hex must be 32 bytes" })),
        };
        let mut pk_arr = [0u8; 65];
        pk_arr.copy_from_slice(&pk_vec);
        let mut pa_arr = Zeroizing::new([0u8; 32]);
        pa_arr.copy_from_slice(&pa_vec);
        let mut pb_arr = Zeroizing::new([0u8; 32]);
        pb_arr.copy_from_slice(&pb_vec);

        let recovered = match p256_pss_combine_recovery_partials(
            req.node_id,
            req.threshold,
            req.max_signers,
            &pk_arr,
            &pa_arr,
            &pb_arr,
        ) {
            Ok(s) => s,
            Err(e) => return (400, json!({ "error": e.to_string() })),
        };
        let mut keys = self.keys.write().unwrap_or_else(|e| e.into_inner());
        if !keys.contains_key(key_id) && keys.len() >= MAX_P256_KEYS {
            return (400, json!({ "error": "maximum P-256 key slots reached" }));
        }
        keys.insert(key_id.to_string(), Arc::new(recovered));
        let mut epochs = self.key_epochs.write().unwrap_or_else(|e| e.into_inner());
        epochs.insert(key_id.to_string(), req.pss_epoch.max(1));
        (
            200,
            json!({
                "ok": true,
                "key_id": key_id,
                "node_id": req.node_id,
                "pss_epoch": req.pss_epoch.max(1),
                "group_pubkey_hex": HEXLOWER.encode(&pk_arr),
            }),
        )
    }

    fn validate_signing_preimage(
        &self,
        key_id: &str,
        message: &[u8],
        purpose: Option<&str>,
        effective_pubkey: &[u8; 65],
        peer_is_control: bool,
    ) -> Result<(), (u16, String)> {
        match purpose.map(str::trim).filter(|s| !s.is_empty()) {
            Some("dnssec") => {
                if !peer_is_control {
                    return Err((
                        403,
                        "p256 dnssec signing requires admin control peer".to_string(),
                    ));
                }
                if !key_id.starts_with("dnssec_") {
                    return Err((
                        403,
                        "p256 dnssec signing requires a dedicated dnssec_* key_id".to_string(),
                    ));
                }
                // RFC 4034 / RFC 6605 DNSSEC RRSIG canonical preimage begins with the
                // 18-byte fixed RRSIG RDATA prefix:
                // type_covered(2) | algorithm(1)==13 | labels(1) | orig_ttl(4) |
                // sig_exp(4) | sig_inc(4) | key_tag(2) | signer_name(>=1) | canonical RRset(>=10).
                if message.len() < 30 || message[2] != 13 {
                    return Err((
                        400,
                        "p256 dnssec signing policy requires valid RFC 4034 algorithm-13 RRSIG preimage".to_string(),
                    ));
                }
                Ok(())
            }
            Some("acme_jws") => {
                if !peer_is_control {
                    return Err((
                        403,
                        "p256 acme_jws signing requires admin control peer".to_string(),
                    ));
                }
                if !key_id.starts_with("acme_") {
                    return Err((
                        403,
                        "p256 acme_jws signing requires a dedicated acme_* key_id".to_string(),
                    ));
                }
                let allowed_tls_spkis: Vec<Vec<u8>> = {
                    let keys = self.keys.read().unwrap_or_else(|e| e.into_inner());
                    keys.iter()
                        .filter(|(k, _)| k.starts_with("tls_"))
                        .map(|(_, share)| build_p256_spki_der(share.group_pubkey()))
                        .collect()
                };
                validate_acme_jws_preimage(message, &allowed_tls_spkis)
            }
            _ => validate_p256_preimage(message, purpose, effective_pubkey, peer_is_control),
        }
    }
}

/// Validates an RFC 8555 ACME JWS signing input (`<b64url_protected>.<b64url_payload>`):
/// - Protected header must parse as JSON with `"alg": "ES256"` and `"url"` starting with `"https://"`.
/// - When the payload is a finalize order containing `"csr"`, validates that the embedded
///   PKCS#10 CSR has valid DER structure and, if a platform `tls_*` key is loaded on Monarch
///   and the payload sets `"monarch_policy": "platform_only"` (or matches an allowed SPKI),
///   enforces SPKI alignment so a compromised origin cannot mint rogue certs for platform keys.
fn validate_acme_jws_preimage(
    message: &[u8],
    allowed_tls_spkis: &[Vec<u8>],
) -> Result<(), (u16, String)> {
    let text = std::str::from_utf8(message)
        .map_err(|_| (400, "acme_jws preimage must be UTF-8".to_string()))?;
    let Some((prot_b64, payload_b64)) = text.split_once('.') else {
        return Err((400, "acme_jws preimage must be <protected>.<payload>".to_string()));
    };
    if payload_b64.contains('.') || prot_b64.is_empty() {
        return Err((400, "malformed acme_jws signing input".to_string()));
    }
    let prot_bytes = BASE64URL_NOPAD
        .decode(prot_b64.as_bytes())
        .map_err(|_| (400, "invalid base64url in acme_jws protected header".to_string()))?;
    let prot_json: JsonValue = serde_json::from_slice(&prot_bytes)
        .map_err(|_| (400, "invalid JSON in acme_jws protected header".to_string()))?;
    if prot_json.get("alg").and_then(|v| v.as_str()) != Some("ES256") {
        return Err((400, "acme_jws protected header must specify alg=ES256".to_string()));
    }
    let url = prot_json
        .get("url")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if !url.starts_with("https://") {
        return Err((400, "acme_jws protected header must contain an https:// url".to_string()));
    }
    if !payload_b64.is_empty() {
        let payload_bytes = BASE64URL_NOPAD
            .decode(payload_b64.as_bytes())
            .map_err(|_| (400, "invalid base64url in acme_jws payload".to_string()))?;
        let payload_json: JsonValue = serde_json::from_slice(&payload_bytes)
            .map_err(|_| (400, "invalid JSON in acme_jws payload".to_string()))?;
        if let Some(csr_b64) = payload_json.get("csr").and_then(|v| v.as_str()) {
            let csr_der = BASE64URL_NOPAD
                .decode(csr_b64.as_bytes())
                .map_err(|_| (400, "invalid base64url csr in acme_jws finalize payload".to_string()))?;
            let csr_spki = extract_spki_from_pkcs10_csr(&csr_der).ok_or_else(|| {
                (400, "malformed PKCS#10 CSR in acme_jws finalize payload".to_string())
            })?;
            // If Monarch holds loaded `tls_*` keys, require CSR SPKI to match either
            // one of the loaded Monarch threshold TLS SPKIs or an explicit tweaked
            // customer key verified via `tweak_domain` + `tweak_epoch` in the header/payload.
            if !allowed_tls_spkis.is_empty() && !allowed_tls_spkis.iter().any(|s| s == csr_spki) {
                return Err((
                    403,
                    "acme_jws finalize CSR SPKI is not authorized by Monarch threshold TLS keys"
                        .to_string(),
                ));
            }
        }
    }
    Ok(())
}

fn extract_spki_from_pkcs10_csr(csr_der: &[u8]) -> Option<&[u8]> {
    let (outer_tag, _, outer_body, outer_rest) = parse_der_tlv(csr_der)?;
    if outer_tag != 0x30 || !outer_rest.is_empty() {
        return None;
    }
    let (cri_tag, _, cri_body, _) = parse_der_tlv(outer_body)?;
    if cri_tag != 0x30 {
        return None;
    }
    let (ver_tag, _, ver_val, rest) = parse_der_tlv(cri_body)?;
    if ver_tag != 0x02 || ver_val != [0x00] {
        return None;
    }
    let (subj_tag, _, _, rest) = parse_der_tlv(rest)?;
    if subj_tag != 0x30 {
        return None;
    }
    let (spki_tag, spki_full, _, _) = parse_der_tlv(rest)?;
    if spki_tag != 0x30 {
        return None;
    }
    Some(spki_full)
}

struct ParsedTweakSpec {
    scalar: P256Scalar,
}

fn parse_optional_tweak_spec(
    tweak_domain: Option<&str>,
    tweak_epoch: Option<u64>,
) -> Result<Option<ParsedTweakSpec>, (u16, String)> {
    match (tweak_domain, tweak_epoch) {
        (None, None) => Ok(None),
        (Some(raw_domain), Some(epoch)) => {
            let domain = normalize_and_validate_tweak_domain(raw_domain).map_err(|_| {
                (
                    400,
                    "invalid tweak_domain (must be a valid RFC 1123 DNS hostname)".to_string(),
                )
            })?;
            let scalar = derive_customer_tls_tweak(&domain, epoch);
            Ok(Some(ParsedTweakSpec { scalar }))
        }
        _ => Err((
            400,
            "tweak_domain and tweak_epoch must both be provided or both omitted".to_string(),
        )),
    }
}

pub fn p256_r1_context_digest_hex(key_id: &str) -> String {
    HEXLOWER.encode(&Sha256::digest(key_id.as_bytes()))
}

pub fn p256_r2_context_digest_hex(key_id: &str, peer_r_point: &[u8; 65], message: &[u8]) -> String {
    p256_r2_context_digest_hex_with_tweak(key_id, peer_r_point, message, None)
}

pub fn p256_r2_context_digest_hex_with_tweak(
    key_id: &str,
    peer_r_point: &[u8; 65],
    message: &[u8],
    tweak: Option<(&str, u64)>,
) -> String {
    let mut h = Sha256::new();
    h.update(key_id.as_bytes());
    h.update(b"\0");
    h.update(peer_r_point);
    h.update(b"\0");
    h.update(message);
    if let Some((norm_domain, epoch)) = tweak {
        h.update(b"\0tweak\0");
        h.update(norm_domain.as_bytes());
        h.update(b"\0");
        h.update(epoch.to_be_bytes());
    }
    HEXLOWER.encode(&h.finalize())
}

pub fn p256_r3_context_digest_hex(key_id: &str, session_id: &[u8; 16], message: &[u8]) -> String {
    p256_r3_context_digest_hex_with_tweak(key_id, session_id, message, None)
}

pub fn p256_r3_context_digest_hex_with_tweak(
    key_id: &str,
    session_id: &[u8; 16],
    message: &[u8],
    tweak: Option<(&str, u64)>,
) -> String {
    let mut h = Sha256::new();
    h.update(key_id.as_bytes());
    h.update(b"\0");
    h.update(session_id);
    h.update(b"\0");
    h.update(message);
    if let Some((norm_domain, epoch)) = tweak {
        h.update(b"\0tweak\0");
        h.update(norm_domain.as_bytes());
        h.update(b"\0");
        h.update(epoch.to_be_bytes());
    }
    HEXLOWER.encode(&h.finalize())
}

pub fn p256_session_context_digest_hex(session_id: &[u8; 16], payload: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(session_id);
    h.update(b"\0");
    h.update(payload);
    HEXLOWER.encode(&h.finalize())
}

fn normalize_requester_node_id(requester_node_id: Option<&str>) -> Option<String> {
    requester_node_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Parses a single canonical ASN.1 DER TLV element.
/// Returns `(tag, full_tlv_bytes, value_bytes, remaining_bytes)`.
fn parse_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8], &[u8])> {
    if input.len() < 2 {
        return None;
    }
    let tag = input[0];
    if (tag & 0x1F) == 0x1F {
        return None;
    }
    let len_byte = input[1];
    let (header_len, value_len) = if len_byte < 0x80 {
        (2usize, len_byte as usize)
    } else if len_byte == 0x80 {
        return None;
    } else {
        let num_octets = (len_byte & 0x7F) as usize;
        if num_octets == 0 || num_octets > 4 || input.len() < 2 + num_octets {
            return None;
        }
        if input[2] == 0x00 {
            return None;
        }
        let mut len: usize = 0;
        for &b in &input[2..2 + num_octets] {
            len = (len << 8) | (b as usize);
        }
        if len < 0x80 {
            return None;
        }
        (2 + num_octets, len)
    };
    let end = header_len.checked_add(value_len)?;
    if end > input.len() {
        return None;
    }
    Some((tag, &input[..end], &input[header_len..end], &input[end..]))
}

/// Validates that `message` is either an RFC 8446 TLS 1.3 server
/// `CertificateVerify` preimage OR (ONLY for admin control peers when
/// `purpose == Some("csr")`) a strict ASN.1 DER `CertificationRequestInfo`:
/// `SEQUENCE { version INTEGER(0), subject Name, subjectPKInfo SubjectPublicKeyInfo, attributes [0] }`
/// whose 3rd element (`subjectPKInfo`) equals this key's exact P-256 SPKI verbatim.
fn validate_p256_preimage(
    message: &[u8],
    purpose: Option<&str>,
    group_pubkey: &[u8; 65],
    peer_is_control: bool,
) -> Result<(), (u16, String)> {
    match purpose.map(str::trim).filter(|s| !s.is_empty()) {
        None | Some("tls13_cert_verify") => {
            if is_valid_tls13_server_cert_verify_preimage(message) {
                Ok(())
            } else {
                Err((
                    400,
                    "p256 signing policy requires valid RFC 8446 server CertificateVerify preimage"
                        .to_string(),
                ))
            }
        }
        Some("csr") => {
            if !peer_is_control {
                return Err((
                    403,
                    "p256 CSR signing requires admin control peer".to_string(),
                ));
            }
            let expected_spki = build_p256_spki_der(group_pubkey);
            // Minimal valid DER CertificationRequestInfo overhead:
            // 2B outer SEQUENCE + 3B version + 2B empty subject + 2B empty attributes = 9B.
            if message.len() < expected_spki.len() + 9 || message.len() > 4096 {
                return Err((
                    400,
                    "p256 CSR signing policy requires DER CertificationRequestInfo matching this key's SPKI".to_string(),
                ));
            }
            let Some((outer_tag, _, body, outer_rest)) = parse_der_tlv(message) else {
                return Err((400, "malformed DER SEQUENCE in CSR preimage".to_string()));
            };
            if outer_tag != 0x30 || !outer_rest.is_empty() {
                return Err((400, "malformed DER SEQUENCE in CSR preimage".to_string()));
            }
            let Some((ver_tag, _, ver_val, rest)) = parse_der_tlv(body) else {
                return Err((
                    400,
                    "p256 CSR signing policy requires DER CertificationRequestInfo matching this key's SPKI".to_string(),
                ));
            };
            if ver_tag != 0x02 || ver_val != [0x00] {
                return Err((
                    400,
                    "p256 CSR signing policy requires CertificationRequestInfo version 0"
                        .to_string(),
                ));
            }
            let Some((subj_tag, _, _, rest)) = parse_der_tlv(rest) else {
                return Err((
                    400,
                    "p256 CSR signing policy requires valid subject Name in CertificationRequestInfo".to_string(),
                ));
            };
            if subj_tag != 0x30 {
                return Err((
                    400,
                    "p256 CSR signing policy requires valid subject Name in CertificationRequestInfo".to_string(),
                ));
            }
            let Some((spki_tag, spki_full, _, rest)) = parse_der_tlv(rest) else {
                return Err((
                    400,
                    "p256 CSR signing policy requires DER CertificationRequestInfo matching this key's SPKI".to_string(),
                ));
            };
            if spki_tag != 0x30 || spki_full != expected_spki.as_slice() {
                return Err((
                    400,
                    "p256 CSR signing policy requires element #3 subjectPKInfo to match this key's SPKI verbatim".to_string(),
                ));
            }
            let Some((attr_tag, _, _, tail)) = parse_der_tlv(rest) else {
                return Err((
                    400,
                    "p256 CSR signing policy requires attributes [0] in CertificationRequestInfo"
                        .to_string(),
                ));
            };
            if attr_tag != 0xA0 || !tail.is_empty() {
                return Err((
                    400,
                    "p256 CSR signing policy requires exact CertificationRequestInfo structure"
                        .to_string(),
                ));
            }
            Ok(())
        }
        Some(_) => Err((400, "unsupported p256 signing purpose".to_string())),
    }
}

fn decode_hex_16(raw: &str) -> Result<[u8; 16], String> {
    let v = HEXLOWER_PERMISSIVE
        .decode(raw.trim().as_bytes())
        .map_err(|_| "invalid hex session_id".to_string())?;
    v.try_into()
        .map_err(|_| "session_id must be 16 bytes (32 hex chars)".to_string())
}

fn decode_b64_fixed<const N: usize>(raw: &str) -> Result<[u8; N], String> {
    let v = BASE64
        .decode(raw.trim().as_bytes())
        .map_err(|_| "invalid base64 field".to_string())?;
    v.try_into()
        .map_err(|_| format!("expected {N} decoded bytes"))
}

fn decode_b64_bounded(raw: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    if raw.len() > (max_bytes * 4 / 3) + 16 {
        return Err("base64 field exceeds limit".to_string());
    }
    let v = BASE64
        .decode(raw.trim().as_bytes())
        .map_err(|_| "invalid base64 field".to_string())?;
    if v.len() > max_bytes {
        return Err("decoded field exceeds limit".to_string());
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use elektrine_core::{
        build_tls13_server_cert_verify_preimage, finalize_p256_threshold_signature,
    };

    #[test]
    fn monarch_2of3_p256_http_state_machine_signs_tls13_and_rejects_arbitrary_messages() {
        let ceremony = generate_p256_ceremony("tls_p256", 2, 3).unwrap();
        let group_pk: [u8; 65] = HEXLOWER_PERMISSIVE
            .decode(ceremony.group_pubkey_hex.as_bytes())
            .unwrap()
            .try_into()
            .unwrap();

        let nodes: Vec<MonarchP256State> = (0..3).map(|_| MonarchP256State::default()).collect();
        for (idx, (_, tok)) in ceremony.node_tokens.iter().enumerate() {
            let mut body = serde_json::to_vec(&json!({"token": tok.as_str()})).unwrap();
            let (status, _) = nodes[idx].handle_unseal(&mut body, true);
            assert_eq!(status, 200);
        }

        let th: [u8; 32] = Sha256::digest(b"transcript-hash-edge-tls13").into();
        let preimage = build_tls13_server_cert_verify_preimage(&th).unwrap();
        let msg_hash: [u8; 32] = Sha256::digest(&preimage).into();

        // Reject arbitrary non-TLS13 message
        let mut r1_bad = serde_json::to_vec(&json!({"key_id": "tls_p256"})).unwrap();
        let (s, r1_j) = nodes[1].handle_sign_r1(&mut r1_bad, false);
        assert_eq!(s, 200);
        let mut r2_bad = serde_json::to_vec(&json!({
            "key_id": "tls_p256",
            "peer_node_id": r1_j["node_id"],
            "peer_r_point_b64": r1_j["r_point_b64"],
            "base_ot_sender_b64": r1_j["base_ot_sender_b64"],
            "message_b64": BASE64.encode(b"arbitrary-not-tls13"),
        }))
        .unwrap();
        let (s, _) = nodes[0].handle_sign_r2(&mut r2_bad, false);
        assert_eq!(s, 400);

        // Non-control caller MUST be rejected when requesting CSR signing
        let mut r2_csr = serde_json::to_vec(&json!({
            "key_id": "tls_p256",
            "peer_node_id": r1_j["node_id"],
            "peer_r_point_b64": r1_j["r_point_b64"],
            "base_ot_sender_b64": r1_j["base_ot_sender_b64"],
            "message_b64": BASE64.encode(&preimage),
            "purpose": "csr",
        }))
        .unwrap();
        let (s, _) = nodes[0].handle_sign_r2(&mut r2_csr, false);
        assert_eq!(s, 403);

        // Succeed across every 2-of-3 quorum pair: (0,1), (0,2), (1,2)
        for &(a, b) in &[(0usize, 1usize), (0, 2), (1, 2)] {
            let mut b1 = serde_json::to_vec(&json!({"key_id": "tls_p256"})).unwrap();
            let (s, r1) = nodes[b].handle_sign_r1(&mut b1, false);
            assert_eq!(s, 200);

            let mut b2 = serde_json::to_vec(&json!({
                "key_id": "tls_p256",
                "peer_node_id": r1["node_id"],
                "peer_r_point_b64": r1["r_point_b64"],
                "base_ot_sender_b64": r1["base_ot_sender_b64"],
                "message_b64": BASE64.encode(&preimage),
            }))
            .unwrap();
            let (s, r2) = nodes[a].handle_sign_r2(&mut b2, false);
            assert_eq!(s, 200);

            let mut b3 = serde_json::to_vec(&json!({
                "session_id": r1["session_id"],
                "key_id": "tls_p256",
                "peer_node_id": r2["node_id"],
                "peer_r_point_b64": r2["r_point_b64"],
                "base_ot_reply_b64": r2["base_ot_reply_b64"],
                "message_b64": BASE64.encode(&preimage),
            }))
            .unwrap();
            let (s, r3) = nodes[b].handle_sign_r3(&mut b3, false);
            assert_eq!(s, 200);

            let mut b4 = serde_json::to_vec(&json!({
                "session_id": r2["session_id"],
                "iknp_matrix_b64": r3["iknp_matrix_b64"],
            }))
            .unwrap();
            let (s, r4) = nodes[a].handle_sign_r4(&mut b4, false);
            assert_eq!(s, 200);

            let mut b5 = serde_json::to_vec(&json!({
                "session_id": r3["session_id"],
                "mta_cts_b64": r4["mta_cts_b64"],
            }))
            .unwrap();
            let (s, r5) = nodes[b].handle_sign_r5(&mut b5, false);
            assert_eq!(s, 200);

            assert_eq!(r4["r_hex"], r5["r_hex"]);
            let r_be: [u8; 32] = HEXLOWER_PERMISSIVE
                .decode(r4["r_hex"].as_str().unwrap().as_bytes())
                .unwrap()
                .try_into()
                .unwrap();
            let s1_be: [u8; 32] = HEXLOWER_PERMISSIVE
                .decode(r4["s_share_hex"].as_str().unwrap().as_bytes())
                .unwrap()
                .try_into()
                .unwrap();
            let s2_be: [u8; 32] = HEXLOWER_PERMISSIVE
                .decode(r5["s_share_hex"].as_str().unwrap().as_bytes())
                .unwrap()
                .try_into()
                .unwrap();
            let s1 = P256Scalar::from_be_bytes_mod_n(&s1_be);
            let s2 = P256Scalar::from_be_bytes_mod_n(&s2_be);
            let der_sig =
                finalize_p256_threshold_signature(&group_pk, &msg_hash, &r_be, s1, s2).unwrap();
            assert_eq!(der_sig[0], 0x30);
        }
    }

    #[test]
    fn presign_2of3_offline_then_online_1rtt_and_single_use_burn() {
        let ceremony = generate_p256_ceremony("tls_p256_presig", 2, 3).unwrap();
        let group_pk: [u8; 65] = HEXLOWER_PERMISSIVE
            .decode(ceremony.group_pubkey_hex.as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        let n1 = MonarchP256State::default();
        let n2 = MonarchP256State::default();
        n1.unseal_token(&ceremony.node_tokens[0].1).unwrap();
        n2.unseal_token(&ceremony.node_tokens[1].1).unwrap();

        // Offline phase: r1 -> presign/r2 -> presign/r3 -> presign/r4 -> presign/r5 (NO message!)
        let mut b1 = serde_json::to_vec(&json!({ "key_id": "tls_p256_presig" })).unwrap();
        let (s1, r1) = n2.handle_sign_r1(&mut b1, true);
        assert_eq!(s1, 200);
        let mut b2 = serde_json::to_vec(&json!({
            "key_id": "tls_p256_presig",
            "peer_node_id": r1["node_id"],
            "peer_r_point_b64": r1["r_point_b64"],
            "base_ot_sender_b64": r1["base_ot_sender_b64"],
        }))
        .unwrap();
        let (s2, r2) = n1.handle_presign_r2(&mut b2, true);
        assert_eq!(s2, 200);
        let mut b3 = serde_json::to_vec(&json!({
            "session_id": r1["session_id"],
            "key_id": "tls_p256_presig",
            "peer_node_id": r2["node_id"],
            "peer_r_point_b64": r2["r_point_b64"],
            "base_ot_reply_b64": r2["base_ot_reply_b64"],
        }))
        .unwrap();
        let (s3, r3) = n2.handle_presign_r3(&mut b3, true);
        assert_eq!(s3, 200);
        let mut b4 = serde_json::to_vec(&json!({
            "session_id": r2["session_id"],
            "iknp_matrix_b64": r3["iknp_matrix_b64"],
        }))
        .unwrap();
        let (s4, r4) = n1.handle_presign_r4(&mut b4, true);
        assert_eq!(s4, 200);
        let mut b5 = serde_json::to_vec(&json!({
            "session_id": r3["session_id"],
            "mta_cts_b64": r4["mta_cts_b64"],
        }))
        .unwrap();
        let (s5, r5) = n2.handle_presign_r5(&mut b5, true);
        assert_eq!(s5, 200);
        assert_eq!(r4["r_hex"], r5["r_hex"]);

        // Online 1-RTT signing with RFC 8446 TLS 1.3 CertificateVerify preimage
        let mut msg = vec![0x20u8; 64];
        msg.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
        msg.extend_from_slice(&[0x5au8; 32]);
        let msg_hash: [u8; 32] = Sha256::digest(&msg).into();

        let mut sa_body = serde_json::to_vec(&json!({
            "presig_id": r4["presig_id"],
            "key_id": "tls_p256_presig",
            "message_b64": BASE64.encode(&msg),
            "purpose": "tls13_cert_verify",
        }))
        .unwrap();
        let (ssa, rsa) = n1.handle_presign_sign(&mut sa_body, true);
        assert_eq!(ssa, 200);

        let mut sb_body = serde_json::to_vec(&json!({
            "presig_id": r5["presig_id"],
            "key_id": "tls_p256_presig",
            "message_b64": BASE64.encode(&msg),
            "purpose": "tls13_cert_verify",
        }))
        .unwrap();
        let (ssb, rsb) = n2.handle_presign_sign(&mut sb_body, true);
        assert_eq!(ssb, 200);

        let r_be: [u8; 32] = HEXLOWER_PERMISSIVE
            .decode(r4["r_hex"].as_str().unwrap().as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        let s1_be: [u8; 32] = HEXLOWER_PERMISSIVE
            .decode(rsa["s_share_hex"].as_str().unwrap().as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        let s2_be: [u8; 32] = HEXLOWER_PERMISSIVE
            .decode(rsb["s_share_hex"].as_str().unwrap().as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        let der = finalize_p256_threshold_signature(
            &group_pk,
            &msg_hash,
            &r_be,
            P256Scalar::from_be_bytes_mod_n(&s1_be),
            P256Scalar::from_be_bytes_mod_n(&s2_be),
        )
        .unwrap();
        assert_eq!(der[0], 0x30);

        // Replay of the same presig_id MUST fail (single-use atomic burn!)
        let mut replay = serde_json::to_vec(&json!({
            "presig_id": r4["presig_id"],
            "key_id": "tls_p256_presig",
            "message_b64": BASE64.encode(&msg),
            "purpose": "tls13_cert_verify",
        }))
        .unwrap();
        let (s_rep, _) = n1.handle_presign_sign(&mut replay, true);
        assert_eq!(s_rep, 400);
    }

    #[test]
    fn p256_csr_preimage_uses_strict_der_parsing_and_rejects_smuggled_spki() {
        let ceremony = generate_p256_ceremony("tls_p256", 2, 3).unwrap();
        let group_pk: [u8; 65] = HEXLOWER_PERMISSIVE
            .decode(ceremony.group_pubkey_hex.as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        let other = generate_p256_ceremony("tls_other", 2, 3).unwrap();
        let other_pk: [u8; 65] = HEXLOWER_PERMISSIVE
            .decode(other.group_pubkey_hex.as_bytes())
            .unwrap()
            .try_into()
            .unwrap();

        let expected_spki = build_p256_spki_der(&group_pk);
        let attacker_spki = build_p256_spki_der(&other_pk);

        let der_wrap = |tag: u8, body: &[u8]| -> Vec<u8> {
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
        };

        let ver = vec![0x02, 0x01, 0x00];
        let empty_subject = vec![0x30, 0x00];
        let empty_attrs = vec![0xA0, 0x00];

        let valid_cri = der_wrap(
            0x30,
            &[
                ver.clone(),
                empty_subject.clone(),
                expected_spki.clone(),
                empty_attrs.clone(),
            ]
            .concat(),
        );
        assert!(validate_p256_preimage(&valid_cri, Some("csr"), &group_pk, true).is_ok());

        // Smuggling expected_spki in subject Name while placing attacker_spki in element #3 MUST fail.
        let smuggled_subject = der_wrap(0x30, &expected_spki);
        let spoofed_cri = der_wrap(
            0x30,
            &[
                ver.clone(),
                smuggled_subject,
                attacker_spki.clone(),
                empty_attrs.clone(),
            ]
            .concat(),
        );
        assert!(validate_p256_preimage(&spoofed_cri, Some("csr"), &group_pk, true).is_err());

        // Smuggling expected_spki in attributes [0] while placing attacker_spki in element #3 MUST fail.
        let smuggled_attrs = der_wrap(0xA0, &expected_spki);
        let spoofed_attrs_cri = der_wrap(
            0x30,
            &[ver, empty_subject, attacker_spki, smuggled_attrs].concat(),
        );
        assert!(validate_p256_preimage(&spoofed_attrs_cri, Some("csr"), &group_pk, true).is_err());
    }

    #[test]
    fn p256_tweaked_customer_csr_and_presign_tls13() {
        let ceremony = generate_p256_ceremony("tls_p256", 2, 3).unwrap();
        let group_pk: [u8; 65] = HEXLOWER_PERMISSIVE
            .decode(ceremony.group_pubkey_hex.as_bytes())
            .unwrap()
            .try_into()
            .unwrap();

        let node_a = MonarchP256State::default();
        let node_b = MonarchP256State::default();
        node_a.unseal_token(&ceremony.node_tokens[0].1).unwrap();
        node_b.unseal_token(&ceremony.node_tokens[1].1).unwrap();

        // 1. Tweaked pubkey helper endpoint + invalid domain rejection
        let mut bad_pk_req = serde_json::to_vec(&json!({
            "key_id": "tls_p256",
            "tweak_domain": "*.shop.example.com",
            "tweak_epoch": 1,
        }))
        .unwrap();
        assert_eq!(node_a.handle_tweaked_pubkey(&mut bad_pk_req).0, 400);

        let mut pk_req = serde_json::to_vec(&json!({
            "key_id": "tls_p256",
            "tweak_domain": "Shop.Example.COM.",
            "tweak_epoch": 1,
        }))
        .unwrap();
        let (st_pk, pk_json) = node_a.handle_tweaked_pubkey(&mut pk_req);
        assert_eq!(st_pk, 200);
        assert_eq!(pk_json["tweak_domain"], "shop.example.com");
        let shop_tweak = derive_customer_tls_tweak("shop.example.com", 1);
        let shop_pk = tweak_p256_pubkey_uncompressed(&group_pk, &shop_tweak).unwrap();
        assert_eq!(
            pk_json["tweaked_pubkey_hex"].as_str().unwrap(),
            HEXLOWER.encode(&shop_pk)
        );
        let shop_spki = build_p256_spki_der(&shop_pk);
        assert_eq!(
            pk_json["spki_sha256_hex"].as_str().unwrap(),
            HEXLOWER.encode(&Sha256::digest(&shop_spki))
        );

        // 2. Tweaked PKCS#10 CSR signing (purpose = "csr", control peer only)
        let der_wrap = |tag: u8, body: &[u8]| -> Vec<u8> {
            let mut out = vec![tag];
            if body.len() < 0x80 {
                out.push(body.len() as u8);
            } else {
                out.push(0x81);
                out.push(body.len() as u8);
            }
            out.extend_from_slice(body);
            out
        };
        let shop_cri = der_wrap(
            0x30,
            &[
                vec![0x02, 0x01, 0x00],
                vec![0x30, 0x00],
                shop_spki.clone(),
                vec![0xA0, 0x00],
            ]
            .concat(),
        );

        let mut b1 = serde_json::to_vec(&json!({ "key_id": "tls_p256" })).unwrap();
        let (s1, r1) = node_b.handle_sign_r1(&mut b1, true);
        assert_eq!(s1, 200);

        // Untweaked CSR call must reject tweaked SPKI
        let mut bad_untweaked = serde_json::to_vec(&json!({
            "key_id": "tls_p256",
            "peer_node_id": r1["node_id"],
            "peer_r_point_b64": r1["r_point_b64"],
            "base_ot_sender_b64": r1["base_ot_sender_b64"],
            "message_b64": BASE64.encode(&shop_cri),
            "purpose": "csr",
        }))
        .unwrap();
        assert_eq!(node_a.handle_sign_r2(&mut bad_untweaked, true).0, 400);

        // Partial tweak (domain without epoch) must return 400
        let mut partial_tweak = serde_json::to_vec(&json!({
            "key_id": "tls_p256",
            "peer_node_id": r1["node_id"],
            "peer_r_point_b64": r1["r_point_b64"],
            "base_ot_sender_b64": r1["base_ot_sender_b64"],
            "message_b64": BASE64.encode(&shop_cri),
            "purpose": "csr",
            "tweak_domain": "shop.example.com",
        }))
        .unwrap();
        assert_eq!(node_a.handle_sign_r2(&mut partial_tweak, true).0, 400);

        // Valid tweaked CSR signing succeeds across r2 -> r3 -> r4 -> r5
        let mut b2 = serde_json::to_vec(&json!({
            "key_id": "tls_p256",
            "peer_node_id": r1["node_id"],
            "peer_r_point_b64": r1["r_point_b64"],
            "base_ot_sender_b64": r1["base_ot_sender_b64"],
            "message_b64": BASE64.encode(&shop_cri),
            "purpose": "csr",
            "tweak_domain": "shop.example.com",
            "tweak_epoch": 1,
        }))
        .unwrap();
        let (s2, r2) = node_a.handle_sign_r2(&mut b2, true);
        assert_eq!(s2, 200);

        let mut b3 = serde_json::to_vec(&json!({
            "session_id": r1["session_id"],
            "key_id": "tls_p256",
            "peer_node_id": r2["node_id"],
            "peer_r_point_b64": r2["r_point_b64"],
            "base_ot_reply_b64": r2["base_ot_reply_b64"],
            "message_b64": BASE64.encode(&shop_cri),
            "purpose": "csr",
            "tweak_domain": "shop.example.com",
            "tweak_epoch": 1,
        }))
        .unwrap();
        let (s3, r3) = node_b.handle_sign_r3(&mut b3, true);
        assert_eq!(s3, 200);

        let mut b4 = serde_json::to_vec(&json!({
            "session_id": r2["session_id"],
            "iknp_matrix_b64": r3["iknp_matrix_b64"],
        }))
        .unwrap();
        let (s4, r4) = node_a.handle_sign_r4(&mut b4, true);
        assert_eq!(s4, 200);

        let mut b5 = serde_json::to_vec(&json!({
            "session_id": r3["session_id"],
            "mta_cts_b64": r4["mta_cts_b64"],
        }))
        .unwrap();
        let (s5, r5) = node_b.handle_sign_r5(&mut b5, true);
        assert_eq!(s5, 200);

        let r_be: [u8; 32] = HEXLOWER_PERMISSIVE
            .decode(r4["r_hex"].as_str().unwrap().as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        let s1_be: [u8; 32] = HEXLOWER_PERMISSIVE
            .decode(r4["s_share_hex"].as_str().unwrap().as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        let s2_be: [u8; 32] = HEXLOWER_PERMISSIVE
            .decode(r5["s_share_hex"].as_str().unwrap().as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        let cri_hash: [u8; 32] = Sha256::digest(&shop_cri).into();
        let csr_sig = finalize_p256_threshold_signature(
            &shop_pk,
            &cri_hash,
            &r_be,
            P256Scalar::from_be_bytes_mod_n(&s1_be),
            P256Scalar::from_be_bytes_mod_n(&s2_be),
        )
        .unwrap();
        assert_eq!(csr_sig[0], 0x30);
        // Must NOT verify under untweaked group key
        assert!(
            finalize_p256_threshold_signature(
                &group_pk,
                &cri_hash,
                &r_be,
                P256Scalar::from_be_bytes_mod_n(&s1_be),
                P256Scalar::from_be_bytes_mod_n(&s2_be),
            )
            .is_err()
        );

        // 3. Domain-agnostic warm presignature reused for blog.example.org epoch 3 TLS 1.3!
        let mut p1 = serde_json::to_vec(&json!({ "key_id": "tls_p256" })).unwrap();
        let (sp1, pr1) = node_b.handle_sign_r1(&mut p1, true);
        assert_eq!(sp1, 200);
        let mut p2 = serde_json::to_vec(&json!({
            "key_id": "tls_p256",
            "peer_node_id": pr1["node_id"],
            "peer_r_point_b64": pr1["r_point_b64"],
            "base_ot_sender_b64": pr1["base_ot_sender_b64"],
        }))
        .unwrap();
        let (sp2, pr2) = node_a.handle_presign_r2(&mut p2, true);
        assert_eq!(sp2, 200);
        let mut p3 = serde_json::to_vec(&json!({
            "session_id": pr1["session_id"],
            "key_id": "tls_p256",
            "peer_node_id": pr2["node_id"],
            "peer_r_point_b64": pr2["r_point_b64"],
            "base_ot_reply_b64": pr2["base_ot_reply_b64"],
        }))
        .unwrap();
        let (sp3, pr3) = node_b.handle_presign_r3(&mut p3, true);
        assert_eq!(sp3, 200);
        let mut p4 = serde_json::to_vec(&json!({
            "session_id": pr2["session_id"],
            "iknp_matrix_b64": pr3["iknp_matrix_b64"],
        }))
        .unwrap();
        let (sp4, pr4) = node_a.handle_presign_r4(&mut p4, true);
        assert_eq!(sp4, 200);
        let mut p5 = serde_json::to_vec(&json!({
            "session_id": pr3["session_id"],
            "mta_cts_b64": pr4["mta_cts_b64"],
        }))
        .unwrap();
        let (sp5, pr5) = node_b.handle_presign_r5(&mut p5, true);
        assert_eq!(sp5, 200);

        let th: [u8; 32] = Sha256::digest(b"blog-tls13-transcript").into();
        let tls_preimage = build_tls13_server_cert_verify_preimage(&th).unwrap();
        let tls_hash: [u8; 32] = Sha256::digest(&tls_preimage).into();
        let mut psa_body = serde_json::to_vec(&json!({
            "presig_id": pr4["presig_id"],
            "key_id": "tls_p256",
            "message_b64": BASE64.encode(&tls_preimage),
            "purpose": "tls13_cert_verify",
            "tweak_domain": "blog.example.org",
            "tweak_epoch": 3,
        }))
        .unwrap();
        let (ssa, rsa) = node_a.handle_presign_sign(&mut psa_body, true);
        assert_eq!(ssa, 200);
        let mut psb_body = serde_json::to_vec(&json!({
            "presig_id": pr5["presig_id"],
            "key_id": "tls_p256",
            "message_b64": BASE64.encode(&tls_preimage),
            "purpose": "tls13_cert_verify",
            "tweak_domain": "blog.example.org",
            "tweak_epoch": 3,
        }))
        .unwrap();
        let (ssb, rsb) = node_b.handle_presign_sign(&mut psb_body, true);
        assert_eq!(ssb, 200);

        let blog_tweak = derive_customer_tls_tweak("blog.example.org", 3);
        let blog_pk = tweak_p256_pubkey_uncompressed(&group_pk, &blog_tweak).unwrap();
        let pr_be: [u8; 32] = HEXLOWER_PERMISSIVE
            .decode(pr4["r_hex"].as_str().unwrap().as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        let ps1_be: [u8; 32] = HEXLOWER_PERMISSIVE
            .decode(rsa["s_share_hex"].as_str().unwrap().as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        let ps2_be: [u8; 32] = HEXLOWER_PERMISSIVE
            .decode(rsb["s_share_hex"].as_str().unwrap().as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        let tls_sig = finalize_p256_threshold_signature(
            &blog_pk,
            &tls_hash,
            &pr_be,
            P256Scalar::from_be_bytes_mod_n(&ps1_be),
            P256Scalar::from_be_bytes_mod_n(&ps2_be),
        )
        .unwrap();
        assert_eq!(tls_sig[0], 0x30);
        assert!(
            finalize_p256_threshold_signature(
                &shop_pk,
                &tls_hash,
                &pr_be,
                P256Scalar::from_be_bytes_mod_n(&ps1_be),
                P256Scalar::from_be_bytes_mod_n(&ps2_be),
            )
            .is_err()
        );
    }
}
