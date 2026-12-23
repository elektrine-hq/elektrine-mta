//! RAM-only Monarch FROST(Ed25519, SHA-512) threshold signing state, anti-rollback
//! ephemeral nonce vault, and ceremony/refresh helpers.
//!
//! Security invariants:
//! - Key shares (`FrostKeyShare`) live ONLY in `mlockall`-locked RAM and are never
//!   persisted to disk by the daemon.
//! - Ephemeral Round-1 signing nonces (`FrostSigningNonces`) live strictly in a
//!   bounded, short-TTL (30s) in-RAM map and are **atomically removed and consumed
//!   by value** on Round 2, making nonce reuse structurally impossible even under
//!   concurrent requests or hypervisor disk-snapshot rollbacks.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use data_encoding::{BASE64, HEXLOWER, HEXLOWER_PERMISSIVE};
use elektrine_core::{
    FROST_ELEMENT_LEN, FROST_MAX_SIGNERS, FROST_SCALAR_LEN, FrostDkgRound1Package,
    FrostDkgRound1Secret, FrostDkgRound2Share, FrostKeyShare, FrostSigningCommitment,
    FrostSigningNonces, frost_commit, frost_dkg_finalize, frost_dkg_round1,
    frost_dkg_round2_shares, frost_keygen_dealer, frost_refresh_finalize, frost_refresh_round1,
    frost_sign_share, zeroize_with_fence,
};
use serde::Deserialize;
use serde_json::{Value as JsonValue, json};
use zeroize::Zeroizing;

use crate::oracle::{BlindTokenBucket, DEFAULT_BLIND_ORACLE_BURST, DEFAULT_BLIND_ORACLE_RPS};

pub const MAX_FROST_KEYS: usize = 32;
pub const MAX_PENDING_FROST_NONCES: usize = 2_048;
pub const FROST_NONCE_TTL: Duration = Duration::from_secs(30);
pub const MAX_PENDING_DKG_SESSIONS: usize = 16;
pub const FROST_DKG_TTL: Duration = Duration::from_secs(60);
pub const MAX_FROST_MESSAGE_BYTES: usize = 64 * 1024;

pub fn valid_frost_key_id(key_id: &str) -> bool {
    !key_id.is_empty()
        && key_id.len() <= 48
        && key_id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

pub struct ParsedFrostToken {
    pub key_id: String,
    pub key_share: FrostKeyShare,
}

/// Parses an `mf1:<key_id>:<node_id>:<threshold>:<max_signers>:<share_hex>:<group_pubkey_hex>` token.
pub fn parse_frost_share_token(token: &str) -> Result<ParsedFrostToken, String> {
    let trimmed = token.trim();
    let parts: Vec<&str> = trimmed.split(':').collect();
    if parts.len() != 7 || parts[0] != "mf1" {
        return Err(
            "invalid FROST token format (expected mf1:<key_id>:<node_id>:<t>:<n>:<share_hex>:<group_pk_hex>)"
                .to_string(),
        );
    }

    let key_id = parts[1].trim();
    if !valid_frost_key_id(key_id) {
        return Err("invalid FROST key_id (allowed: lowercase a-z, 0-9, _, -, max 48)".to_string());
    }

    let node_id: u16 = parts[2]
        .parse()
        .map_err(|_| "invalid FROST node_id".to_string())?;
    let threshold: u16 = parts[3]
        .parse()
        .map_err(|_| "invalid FROST threshold".to_string())?;
    let max_signers: u16 = parts[4]
        .parse()
        .map_err(|_| "invalid FROST max_signers".to_string())?;

    let mut share_vec = Zeroizing::new(
        HEXLOWER_PERMISSIVE
            .decode(parts[5].as_bytes())
            .map_err(|_| "malformed FROST signing_share hex".to_string())?,
    );
    if share_vec.len() != FROST_SCALAR_LEN {
        zeroize_with_fence(&mut *share_vec);
        return Err("FROST signing_share must be 32 bytes (64 hex chars)".to_string());
    }
    let mut share_arr = Zeroizing::new([0u8; FROST_SCALAR_LEN]);
    share_arr.copy_from_slice(&share_vec);
    zeroize_with_fence(&mut *share_vec);

    let pk_vec = HEXLOWER_PERMISSIVE
        .decode(parts[6].as_bytes())
        .map_err(|_| "malformed FROST group_pubkey hex".to_string())?;
    if pk_vec.len() != FROST_ELEMENT_LEN {
        zeroize_with_fence(&mut *share_arr);
        return Err("FROST group_pubkey must be 32 bytes (64 hex chars)".to_string());
    }
    let mut pk_arr = [0u8; FROST_ELEMENT_LEN];
    pk_arr.copy_from_slice(&pk_vec);

    let key_share = FrostKeyShare::from_bytes(node_id, threshold, max_signers, &share_arr, &pk_arr)
        .map_err(|e| {
            zeroize_with_fence(&mut *share_arr);
            e.to_string()
        })?;
    zeroize_with_fence(&mut *share_arr);

    Ok(ParsedFrostToken {
        key_id: key_id.to_string(),
        key_share,
    })
}

pub fn format_frost_share_token(key_id: &str, key_share: &FrostKeyShare) -> Zeroizing<String> {
    let mut share_bytes = key_share.signing_share_bytes();
    let mut share_hex = Zeroizing::new(HEXLOWER.encode(&*share_bytes));
    let pk_hex = HEXLOWER.encode(&key_share.group_public_key_bytes());
    let tok = Zeroizing::new(format!(
        "mf1:{key_id}:{}:{}:{}:{}:{pk_hex}",
        key_share.node_id, key_share.threshold, key_share.max_signers, *share_hex
    ));
    zeroize_with_fence(&mut *share_hex);
    zeroize_with_fence(&mut *share_bytes);
    tok
}

pub struct MonarchFrostCeremonyOutput {
    pub key_id: String,
    pub threshold: u16,
    pub max_signers: u16,
    pub group_pubkey_hex: String,
    pub verifying_shares: Vec<(u16, String)>,
    pub node_tokens: Vec<(u16, Zeroizing<String>)>,
}

/// Generates a fresh `threshold`-of-`max_signers` FROST(Ed25519, SHA-512) ceremony.
pub fn generate_frost_ceremony(
    key_id: &str,
    threshold: u16,
    max_signers: u16,
) -> Result<MonarchFrostCeremonyOutput, String> {
    if !valid_frost_key_id(key_id) {
        return Err("invalid FROST key_id (allowed: lowercase a-z, 0-9, _, -, max 48)".to_string());
    }
    if max_signers == 0 || max_signers > FROST_MAX_SIGNERS || threshold == 0 || threshold > max_signers {
        return Err("require 1 <= threshold <= nodes <= 16".to_string());
    }

    let ceremony = frost_keygen_dealer(threshold, max_signers).map_err(|e| e.to_string())?;
    let group_pubkey_hex = HEXLOWER.encode(&ceremony.group_public_key);
    let verifying_shares = ceremony
        .verifying_shares
        .iter()
        .map(|(nid, pk)| (*nid, HEXLOWER.encode(pk)))
        .collect();
    let node_tokens = ceremony
        .key_shares
        .iter()
        .map(|ks| (ks.node_id, format_frost_share_token(key_id, ks)))
        .collect();

    Ok(MonarchFrostCeremonyOutput {
        key_id: key_id.to_string(),
        threshold,
        max_signers,
        group_pubkey_hex,
        verifying_shares,
        node_tokens,
    })
}

/// Runs a zero-secret Proactive Share Refresh across all `max_signers` existing
/// `mf1:...` tokens, emitting brand-new shares for the **exact same** group public
/// key so any previously compromised single-host share becomes useless.
pub fn refresh_frost_tokens(tokens: &[String]) -> Result<MonarchFrostCeremonyOutput, String> {
    if tokens.is_empty() {
        return Err("at least one mf1 token is required".to_string());
    }
    let mut parsed: Vec<ParsedFrostToken> = Vec::with_capacity(tokens.len());
    for raw in tokens {
        parsed.push(parse_frost_share_token(raw)?);
    }
    parsed.sort_by_key(|p| p.key_share.node_id);

    let key_id = parsed[0].key_id.clone();
    let threshold = parsed[0].key_share.threshold;
    let max_signers = parsed[0].key_share.max_signers;
    let group_pk = parsed[0].key_share.group_public_key_bytes();

    if parsed.len() != max_signers as usize {
        return Err(format!(
            "proactive share refresh requires all {max_signers} node tokens (got {})",
            parsed.len()
        ));
    }
    for (idx, p) in parsed.iter().enumerate() {
        let expected_id = (idx + 1) as u16;
        if p.key_id != key_id
            || p.key_share.node_id != expected_id
            || p.key_share.threshold != threshold
            || p.key_share.max_signers != max_signers
            || p.key_share.group_public_key_bytes() != group_pk
        {
            return Err("all tokens must belong to the same key_id, quorum, and group_pubkey".to_string());
        }
    }

    let mut r1_secrets = Vec::with_capacity(max_signers as usize);
    let mut r1_pkgs = Vec::with_capacity(max_signers as usize);
    for id in 1..=max_signers {
        let (sec, pkg) = frost_refresh_round1(id, threshold, max_signers).map_err(|e| e.to_string())?;
        r1_secrets.push(sec);
        r1_pkgs.push(pkg);
    }

    let mut all_r2 = Vec::new();
    for sec in &r1_secrets {
        all_r2.extend(frost_dkg_round2_shares(sec).map_err(|e| e.to_string())?);
    }

    let mut verifying_shares = Vec::with_capacity(max_signers as usize);
    let mut node_tokens = Vec::with_capacity(max_signers as usize);

    for (p, sec) in parsed.iter().zip(r1_secrets.into_iter()) {
        let mine: Vec<_> = all_r2
            .iter()
            .filter(|s| s.recipient_id == p.key_share.node_id)
            .map(|s| elektrine_core::FrostDkgRound2Share {
                sender_id: s.sender_id,
                recipient_id: s.recipient_id,
                share: s.share,
            })
            .collect();
        let (refreshed, _) = frost_refresh_finalize(&p.key_share, sec, &r1_pkgs, &mine)
            .map_err(|e| e.to_string())?;
        verifying_shares.push((
            refreshed.node_id,
            HEXLOWER.encode(&refreshed.verifying_share_bytes()),
        ));
        node_tokens.push((refreshed.node_id, format_frost_share_token(&key_id, &refreshed)));
    }

    Ok(MonarchFrostCeremonyOutput {
        key_id,
        threshold,
        max_signers,
        group_pubkey_hex: HEXLOWER.encode(&group_pk),
        verifying_shares,
        node_tokens,
    })
}

struct EphemeralFrostNonce {
    key_id: String,
    created_at: Instant,
    nonces: FrostSigningNonces,
}

struct EphemeralDkgSession {
    key_id: String,
    created_at: Instant,
    round2_emitted: bool,
    secret: FrostDkgRound1Secret,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct KtMonotonicState {
    last_tree_size: u64,
    last_root_hash: [u8; 32],
}

pub struct MonarchFrostState {
    keys: RwLock<BTreeMap<String, Arc<FrostKeyShare>>>,
    nonces: Mutex<HashMap<[u8; 16], EphemeralFrostNonce>>,
    dkg_sessions: Mutex<HashMap<[u8; 16], EphemeralDkgSession>>,
    kt_state: Mutex<Option<KtMonotonicState>>,
    rate_limiter: BlindTokenBucket,
}

impl Default for MonarchFrostState {
    fn default() -> Self {
        Self::new(DEFAULT_BLIND_ORACLE_RPS, DEFAULT_BLIND_ORACLE_BURST)
    }
}

impl MonarchFrostState {
    pub fn new(rps: f64, burst: f64) -> Self {
        Self {
            keys: RwLock::new(BTreeMap::new()),
            nonces: Mutex::new(HashMap::new()),
            dkg_sessions: Mutex::new(HashMap::new()),
            kt_state: Mutex::new(None),
            rate_limiter: BlindTokenBucket::new(rps, burst),
        }
    }

    /// Loads an `mf1:...` token directly into RAM (used by tests & optional RAM-file boot).
    pub fn unseal_token(&self, token: &str, require_same_group_pubkey: bool) -> Result<JsonValue, String> {
        let parsed = parse_frost_share_token(token)?;
        let mut keys = self.keys.write().unwrap_or_else(|e| e.into_inner());

        if let Some(existing) = keys.get(&parsed.key_id) {
            if require_same_group_pubkey
                && existing.group_public_key_bytes() != parsed.key_share.group_public_key_bytes()
            {
                return Err(
                    "refresh rejected: group_pubkey_hex does not match active FROST key".to_string(),
                );
            }
        } else if keys.len() >= MAX_FROST_KEYS {
            return Err("maximum number of loaded FROST keys reached".to_string());
        }

        let resp = json!({
            "ok": true,
            "key_id": parsed.key_id,
            "node_id": parsed.key_share.node_id,
            "threshold": parsed.key_share.threshold,
            "max_signers": parsed.key_share.max_signers,
            "group_pubkey_hex": HEXLOWER.encode(&parsed.key_share.group_public_key_bytes()),
            "verifying_share_hex": HEXLOWER.encode(&parsed.key_share.verifying_share_bytes()),
        });

        let key_id_for_purge = parsed.key_id.clone();
        keys.insert(parsed.key_id, Arc::new(parsed.key_share));
        drop(keys);

        // Invalidate any in-flight nonces from the prior share epoch.
        let mut nonces = self.nonces.lock().unwrap_or_else(|e| e.into_inner());
        nonces.retain(|_, entry| entry.key_id != key_id_for_purge);

        Ok(resp)
    }

    pub fn populate_status_fields(&self, status_obj: &mut JsonValue) {
        let keys = self.keys.read().unwrap_or_else(|e| e.into_inner());
        let key_ids: Vec<String> = keys.keys().cloned().collect();
        let kt_hwm = self
            .kt_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .map(|s| s.last_tree_size);
        if let Some(map) = status_obj.as_object_mut() {
            map.insert("frost_keys_loaded".to_string(), json!(key_ids.len()));
            map.insert("frost_key_ids".to_string(), json!(key_ids));
            if let Some(sz) = kt_hwm {
                map.insert("kt_log_high_water_tree_size".to_string(), json!(sz));
            }
        }
    }

    pub fn handle_list_keys(&self) -> (u16, JsonValue) {
        let keys = self.keys.read().unwrap_or_else(|e| e.into_inner());
        let list: Vec<JsonValue> = keys
            .iter()
            .map(|(key_id, ks)| {
                json!({
                    "key_id": key_id,
                    "node_id": ks.node_id,
                    "threshold": ks.threshold,
                    "max_signers": ks.max_signers,
                    "group_pubkey_hex": HEXLOWER.encode(&ks.group_public_key_bytes()),
                    "verifying_share_hex": HEXLOWER.encode(&ks.verifying_share_bytes()),
                })
            })
            .collect();
        (200, json!({ "ok": true, "keys": list }))
    }

    pub fn handle_unseal(&self, body: &mut Vec<u8>, peer_is_control: bool) -> (u16, JsonValue) {
        if !peer_is_control {
            zeroize_with_fence(body);
            return (403, json!({ "error": "control endpoint requires admin peer" }));
        }
        #[derive(Deserialize)]
        struct UnsealReq {
            token: String,
            #[serde(default)]
            refresh: bool,
        }
        let parsed: Result<UnsealReq, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let mut req = match parsed {
            Ok(r) => r,
            Err(_) => return (400, json!({ "error": "invalid JSON body for frost unseal" })),
        };

        let result = self.unseal_token(&req.token, req.refresh);
        zeroize_with_fence(&mut req.token);
        match result {
            Ok(resp) => (200, resp),
            Err(msg) => (400, json!({ "error": msg })),
        }
    }

    pub fn handle_seal(&self, body: &mut Vec<u8>, peer_is_control: bool) -> (u16, JsonValue) {
        if !peer_is_control {
            zeroize_with_fence(body);
            return (403, json!({ "error": "control endpoint requires admin peer" }));
        }
        #[derive(Deserialize, Default)]
        struct SealReq {
            #[serde(default)]
            key_id: Option<String>,
        }
        let req: SealReq = if body.is_empty() {
            SealReq::default()
        } else {
            serde_json::from_slice(body).unwrap_or_default()
        };
        zeroize_with_fence(body);

        let mut keys = self.keys.write().unwrap_or_else(|e| e.into_inner());
        let mut nonces = self.nonces.lock().unwrap_or_else(|e| e.into_inner());

        match req.key_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(kid) => {
                let removed = keys.remove(kid).is_some();
                nonces.retain(|_, entry| entry.key_id != kid);
                if kid == "kt_log" {
                    *self.kt_state.lock().unwrap_or_else(|e| e.into_inner()) = None;
                }
                (200, json!({ "ok": true, "sealed": kid, "removed": removed }))
            }
            None => {
                let count = keys.len();
                keys.clear();
                nonces.clear();
                let mut dkg = self.dkg_sessions.lock().unwrap_or_else(|e| e.into_inner());
                dkg.clear();
                *self.kt_state.lock().unwrap_or_else(|e| e.into_inner()) = None;
                (200, json!({ "ok": true, "sealed_all": true, "removed_count": count }))
            }
        }
    }

    /// Zero-Dealer Pedersen DKG / Live Proactive Refresh Round 1 (admin-only).
    /// Generates this node's polynomial strictly inside SEV-SNP RAM so no single
    /// host or operator laptop ever sees the group private key.
    pub fn handle_dkg_round1(&self, body: &mut Vec<u8>, peer_is_control: bool) -> (u16, JsonValue) {
        if !peer_is_control {
            zeroize_with_fence(body);
            return (403, json!({ "error": "control endpoint requires admin peer" }));
        }
        #[derive(Deserialize)]
        struct DkgR1Req {
            key_id: String,
            node_id: u16,
            threshold: u16,
            max_signers: u16,
            #[serde(default)]
            refresh: bool,
        }
        let parsed: Result<DkgR1Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let req = match parsed {
            Ok(r) => r,
            Err(_) => return (400, json!({ "error": "invalid JSON body for frost dkg round1" })),
        };
        let key_id = req.key_id.trim();
        if !valid_frost_key_id(key_id) {
            return (400, json!({ "error": "invalid FROST key_id" }));
        }

        if req.refresh {
            let keys = self.keys.read().unwrap_or_else(|e| e.into_inner());
            let Some(existing) = keys.get(key_id) else {
                return (404, json!({ "error": "cannot refresh: FROST key_id not currently unsealed" }));
            };
            if existing.node_id != req.node_id
                || existing.threshold != req.threshold
                || existing.max_signers != req.max_signers
            {
                return (400, json!({ "error": "refresh parameters do not match active FROST key" }));
            }
        }

        let r1_res = if req.refresh {
            frost_refresh_round1(req.node_id, req.threshold, req.max_signers)
        } else {
            frost_dkg_round1(req.node_id, req.threshold, req.max_signers)
        };
        let (secret, pkg) = match r1_res {
            Ok(pair) => pair,
            Err(e) => return (400, json!({ "error": e.to_string() })),
        };

        let mut session_id = [0u8; 16];
        if getrandom::fill(&mut session_id).is_err() {
            return (500, json!({ "error": "OS entropy unavailable" }));
        }

        let now = Instant::now();
        {
            let mut sessions = self.dkg_sessions.lock().unwrap_or_else(|e| e.into_inner());
            sessions.retain(|_, s| now.duration_since(s.created_at) <= FROST_DKG_TTL);
            if sessions.len() >= MAX_PENDING_DKG_SESSIONS {
                return (503, json!({ "error": "too many concurrent DKG sessions" }));
            }
            sessions.insert(
                session_id,
                EphemeralDkgSession {
                    key_id: key_id.to_string(),
                    created_at: now,
                    round2_emitted: false,
                    secret,
                },
            );
        }

        let commitments_hex: Vec<String> = pkg
            .commitments
            .iter()
            .map(|c| HEXLOWER.encode(c))
            .collect();

        (
            200,
            json!({
                "ok": true,
                "session_id": HEXLOWER.encode(&session_id),
                "key_id": key_id,
                "node_id": pkg.node_id,
                "refresh": req.refresh,
                "round1_package": {
                    "node_id": pkg.node_id,
                    "commitments_hex": commitments_hex,
                    "pok_r_hex": HEXLOWER.encode(&pkg.pok_r),
                    "pok_mu_hex": HEXLOWER.encode(&pkg.pok_mu),
                }
            }),
        )
    }

    /// Zero-Dealer Pedersen DKG / Live Refresh Round 2 (admin-only): emits one-time
    /// peer polynomial evaluations `f_i(1..n)` to be delivered over WireGuard to each peer.
    pub fn handle_dkg_round2(&self, body: &mut Vec<u8>, peer_is_control: bool) -> (u16, JsonValue) {
        if !peer_is_control {
            zeroize_with_fence(body);
            return (403, json!({ "error": "control endpoint requires admin peer" }));
        }
        #[derive(Deserialize)]
        struct DkgR2Req {
            session_id: String,
        }
        let parsed: Result<DkgR2Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let req = match parsed {
            Ok(r) => r,
            Err(_) => return (400, json!({ "error": "invalid JSON body for frost dkg round2" })),
        };
        let Ok(sid) = decode_16_hex(&req.session_id) else {
            return (400, json!({ "error": "invalid session_id" }));
        };

        let mut sessions = self.dkg_sessions.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        sessions.retain(|_, s| now.duration_since(s.created_at) <= FROST_DKG_TTL);
        let Some(sess) = sessions.get_mut(&sid) else {
            return (410, json!({ "error": "DKG session unknown or expired" }));
        };
        if sess.round2_emitted {
            return (409, json!({ "error": "DKG round2 shares already emitted for this session" }));
        }
        sess.round2_emitted = true;

        let shares = match frost_dkg_round2_shares(&sess.secret) {
            Ok(s) => s,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let shares_json: Vec<JsonValue> = shares
            .iter()
            .map(|s| {
                json!({
                    "sender_id": s.sender_id,
                    "recipient_id": s.recipient_id,
                    "share_hex": HEXLOWER.encode(&s.share),
                })
            })
            .collect();

        (
            200,
            json!({
                "ok": true,
                "session_id": HEXLOWER.encode(&sid),
                "key_id": sess.key_id,
                "node_id": sess.secret.node_id,
                "shares": shares_json,
            }),
        )
    }

    /// Zero-Dealer Pedersen DKG / Live Refresh Finalize (admin-only): verifies all
    /// peers' Schnorr PoKs + Feldman VSS shares, installs the resulting `FrostKeyShare`
    /// directly into locked RAM, and destroys the ephemeral DKG polynomial.
    pub fn handle_dkg_finalize(
        &self,
        body: &mut Vec<u8>,
        peer_is_control: bool,
    ) -> (u16, JsonValue) {
        if !peer_is_control {
            zeroize_with_fence(body);
            return (403, json!({ "error": "control endpoint requires admin peer" }));
        }
        #[derive(Deserialize)]
        struct R1PkgWire {
            node_id: u16,
            commitments_hex: Vec<String>,
            pok_r_hex: String,
            pok_mu_hex: String,
        }
        #[derive(Deserialize)]
        struct R2ShareWire {
            sender_id: u16,
            recipient_id: u16,
            share_hex: String,
        }
        #[derive(Deserialize)]
        struct DkgFinReq {
            session_id: String,
            round1_packages: Vec<R1PkgWire>,
            received_shares: Vec<R2ShareWire>,
        }
        let parsed: Result<DkgFinReq, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let req = match parsed {
            Ok(r) => r,
            Err(_) => return (400, json!({ "error": "invalid JSON body for frost dkg finalize" })),
        };
        let Ok(sid) = decode_16_hex(&req.session_id) else {
            return (400, json!({ "error": "invalid session_id" }));
        };

        let mut r1_packages = Vec::with_capacity(req.round1_packages.len());
        for p in &req.round1_packages {
            let mut commitments = Vec::with_capacity(p.commitments_hex.len());
            for c_hex in &p.commitments_hex {
                let Ok(c) = decode_32_hex(c_hex) else {
                    return (400, json!({ "error": "invalid commitment hex in DKG round1_packages" }));
                };
                commitments.push(c);
            }
            let Ok(pok_r) = decode_32_hex(&p.pok_r_hex) else {
                return (400, json!({ "error": "invalid pok_r_hex" }));
            };
            let Ok(pok_mu) = decode_32_hex(&p.pok_mu_hex) else {
                return (400, json!({ "error": "invalid pok_mu_hex" }));
            };
            r1_packages.push(FrostDkgRound1Package {
                node_id: p.node_id,
                commitments,
                pok_r,
                pok_mu,
            });
        }

        let mut received_shares = Vec::with_capacity(req.received_shares.len());
        for s in &req.received_shares {
            let Ok(share) = decode_32_hex(&s.share_hex) else {
                return (400, json!({ "error": "invalid share_hex in DKG received_shares" }));
            };
            received_shares.push(FrostDkgRound2Share {
                sender_id: s.sender_id,
                recipient_id: s.recipient_id,
                share,
            });
        }

        let popped = {
            let mut sessions = self.dkg_sessions.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            sessions.retain(|_, s| now.duration_since(s.created_at) <= FROST_DKG_TTL);
            sessions.remove(&sid)
        };
        let Some(sess) = popped else {
            return (410, json!({ "error": "DKG session unknown, expired, or already finalized" }));
        };

        let (final_share, verifying_shares_map) = if sess.secret.is_refresh {
            let existing = {
                let keys = self.keys.read().unwrap_or_else(|e| e.into_inner());
                keys.get(&sess.key_id).cloned()
            };
            let Some(existing) = existing else {
                return (404, json!({ "error": "active FROST key vanished during refresh" }));
            };
            match frost_refresh_finalize(&existing, sess.secret, &r1_packages, &received_shares) {
                Ok((ks, _deltas)) => {
                    let mut map = BTreeMap::new();
                    map.insert(ks.node_id, ks.verifying_share_bytes());
                    (ks, map)
                }
                Err(e) => return (400, json!({ "error": e.to_string() })),
            }
        } else {
            match frost_dkg_finalize(sess.secret, &r1_packages, &received_shares) {
                Ok(pair) => pair,
                Err(e) => return (400, json!({ "error": e.to_string() })),
            }
        };

        let group_pubkey_hex = HEXLOWER.encode(&final_share.group_public_key_bytes());
        let verifying_share_hex = HEXLOWER.encode(&final_share.verifying_share_bytes());
        let node_id = final_share.node_id;
        let threshold = final_share.threshold;
        let max_signers = final_share.max_signers;
        let vs_json: BTreeMap<String, String> = verifying_shares_map
            .iter()
            .map(|(nid, bytes)| (nid.to_string(), HEXLOWER.encode(bytes)))
            .collect();

        {
            let mut keys = self.keys.write().unwrap_or_else(|e| e.into_inner());
            if !keys.contains_key(&sess.key_id) && keys.len() >= MAX_FROST_KEYS {
                return (400, json!({ "error": "maximum number of loaded FROST keys reached" }));
            }
            keys.insert(sess.key_id.clone(), Arc::new(final_share));
        }
        {
            let mut nonces = self.nonces.lock().unwrap_or_else(|e| e.into_inner());
            nonces.retain(|_, entry| entry.key_id != sess.key_id);
        }

        (
            200,
            json!({
                "ok": true,
                "key_id": sess.key_id,
                "node_id": node_id,
                "threshold": threshold,
                "max_signers": max_signers,
                "group_pubkey_hex": group_pubkey_hex,
                "verifying_share_hex": verifying_share_hex,
                "verifying_shares": vs_json,
            }),
        )
    }

    /// Round 1 (`POST /api/v1/frost/commit`): mints fresh RAM-only ephemeral nonces
    /// and returns public `(D_i, E_i)` + a single-use `nonce_id`.
    pub fn handle_commit(&self, body: &mut Vec<u8>) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct CommitReq {
            key_id: String,
        }
        let parsed: Result<CommitReq, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let req = match parsed {
            Ok(r) => r,
            Err(_) => return (400, json!({ "error": "invalid JSON body for frost commit" })),
        };
        if !self.rate_limiter.try_acquire(1) {
            return (429, json!({ "error": "rate limit exceeded" }));
        }

        let key_share = {
            let keys = self.keys.read().unwrap_or_else(|e| e.into_inner());
            keys.get(req.key_id.trim()).cloned()
        };
        let Some(key_share) = key_share else {
            return (404, json!({ "error": "FROST key_id not unsealed on this node" }));
        };

        let (nonces, commitment) = match frost_commit(&key_share) {
            Ok(pair) => pair,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };

        let mut nonce_id = [0u8; 16];
        if getrandom::fill(&mut nonce_id).is_err() {
            return (500, json!({ "error": "OS entropy unavailable" }));
        }

        let now = Instant::now();
        {
            let mut store = self.nonces.lock().unwrap_or_else(|e| e.into_inner());
            store.retain(|_, entry| now.duration_since(entry.created_at) <= FROST_NONCE_TTL);
            if store.len() >= MAX_PENDING_FROST_NONCES {
                return (503, json!({ "error": "FROST ephemeral nonce table full" }));
            }
            store.insert(
                nonce_id,
                EphemeralFrostNonce {
                    key_id: req.key_id.trim().to_string(),
                    created_at: now,
                    nonces,
                },
            );
        }

        (
            200,
            json!({
                "ok": true,
                "key_id": req.key_id.trim(),
                "node_id": commitment.node_id,
                "threshold": key_share.threshold,
                "max_signers": key_share.max_signers,
                "nonce_id": HEXLOWER.encode(&nonce_id),
                "hiding_hex": HEXLOWER.encode(&commitment.hiding),
                "binding_hex": HEXLOWER.encode(&commitment.binding),
                "group_pubkey_hex": HEXLOWER.encode(&key_share.group_public_key_bytes()),
                "verifying_share_hex": HEXLOWER.encode(&key_share.verifying_share_bytes()),
            }),
        )
    }

    /// Round 2 (`POST /api/v1/frost/sign`): atomically pops and destroys `nonce_id`,
    /// then produces this node's constant-time partial FROST signature `z_i`.
    pub fn handle_sign(&self, body: &mut Vec<u8>) -> (u16, JsonValue) {
        #[derive(Deserialize)]
        struct CommitmentWire {
            node_id: u16,
            hiding_hex: String,
            binding_hex: String,
        }
        #[derive(Deserialize)]
        struct SignReq {
            key_id: String,
            nonce_id: String,
            message_b64: String,
            commitments: Vec<CommitmentWire>,
        }
        let parsed: Result<SignReq, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let req = match parsed {
            Ok(r) => r,
            Err(_) => return (400, json!({ "error": "invalid JSON body for frost sign" })),
        };
        if !self.rate_limiter.try_acquire(1) {
            return (429, json!({ "error": "rate limit exceeded" }));
        }

        let nonce_id_vec = match HEXLOWER_PERMISSIVE.decode(req.nonce_id.trim().as_bytes()) {
            Ok(v) if v.len() == 16 => v,
            _ => return (400, json!({ "error": "invalid nonce_id (expected 32 hex chars)" })),
        };
        let mut nonce_id = [0u8; 16];
        nonce_id.copy_from_slice(&nonce_id_vec);

        let message = match BASE64.decode(req.message_b64.trim().as_bytes()) {
            Ok(m) if m.len() <= MAX_FROST_MESSAGE_BYTES => m,
            Ok(_) => return (413, json!({ "error": "message exceeds 64 KiB FROST limit" })),
            Err(_) => return (400, json!({ "error": "invalid base64 message_b64" })),
        };

        let mut commitments = Vec::with_capacity(req.commitments.len());
        for c in &req.commitments {
            let h = match decode_32_hex(&c.hiding_hex) {
                Ok(b) => b,
                Err(e) => return (400, json!({ "error": e })),
            };
            let b = match decode_32_hex(&c.binding_hex) {
                Ok(b) => b,
                Err(e) => return (400, json!({ "error": e })),
            };
            commitments.push(FrostSigningCommitment {
                node_id: c.node_id,
                hiding: h,
                binding: b,
            });
        }

        let key_share = {
            let keys = self.keys.read().unwrap_or_else(|e| e.into_inner());
            keys.get(req.key_id.trim()).cloned()
        };
        let Some(key_share) = key_share else {
            return (404, json!({ "error": "FROST key_id not unsealed on this node" }));
        };

        // Atomically pop nonce_id from RAM before signing so it can NEVER be reused.
        let popped = {
            let mut store = self.nonces.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            store.retain(|_, entry| now.duration_since(entry.created_at) <= FROST_NONCE_TTL);
            store.remove(&nonce_id)
        };
        let Some(entry) = popped else {
            return (410, json!({ "error": "ephemeral FROST nonce unknown, expired, or already spent" }));
        };
        if entry.key_id != req.key_id.trim() {
            return (400, json!({ "error": "nonce_id does not belong to requested key_id" }));
        }

        // Enforce kt_log anti-rollback and anti-equivocation policy atomically across
        // concurrent signing requests (covers KT heads, C2SP checkpoints, and DSSE PAE).
        if req.key_id.trim() == "kt_log" {
            if let Some((tree_size, root_hash)) = extract_kt_tree_state(&message) {
                let mut guard = self.kt_state.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(prev) = *guard {
                    if tree_size < prev.last_tree_size {
                        return (
                            409,
                            json!({
                                "error": "kt_log anti-rollback policy rejected tree_size below high-water mark",
                                "observed_tree_size": tree_size,
                                "high_water_tree_size": prev.last_tree_size,
                            }),
                        );
                    }
                    if tree_size == prev.last_tree_size && root_hash != prev.last_root_hash {
                        return (
                            409,
                            json!({
                                "error": "kt_log anti-equivocation policy rejected conflicting root_hash for tree_size",
                                "tree_size": tree_size,
                            }),
                        );
                    }
                }
                return match frost_sign_share(&key_share, entry.nonces, &commitments, &message) {
                    Ok(sig_share) => {
                        *guard = Some(KtMonotonicState {
                            last_tree_size: tree_size,
                            last_root_hash: root_hash,
                        });
                        (
                            200,
                            json!({
                                "ok": true,
                                "key_id": req.key_id.trim(),
                                "node_id": sig_share.node_id,
                                "sig_share_hex": HEXLOWER.encode(&sig_share.share),
                                "group_pubkey_hex": HEXLOWER.encode(&key_share.group_public_key_bytes()),
                            }),
                        )
                    }
                    Err(e) => (400, json!({ "error": e.to_string() })),
                };
            }
        }

        match frost_sign_share(&key_share, entry.nonces, &commitments, &message) {
            Ok(sig_share) => (
                200,
                json!({
                    "ok": true,
                    "key_id": req.key_id.trim(),
                    "node_id": sig_share.node_id,
                    "sig_share_hex": HEXLOWER.encode(&sig_share.share),
                    "group_pubkey_hex": HEXLOWER.encode(&key_share.group_public_key_bytes()),
                }),
            ),
            Err(e) => (400, json!({ "error": e.to_string() })),
        }
    }
}

/// Parses `(tree_size, root_hash)` from any `kt_log` tree-head/checkpoint payload:
/// 1. KT head: `"elektrine-kt-head-v1" || size::u64_be || root_hash::32 || ts::u64_be` (68 bytes)
/// 2. C2SP checkpoint body: `"<origin>\n<tree_size>\n<base64(32-byte-root)>\n"`
/// 3. DSSE PAE wrapping a C2SP checkpoint: `"DSSEv1 <type_len> <type> <payload_len> <checkpoint_body>"`
///
/// Returns `None` for non-tree KT messages (VRF endorsements, key rotation endorsements,
/// 32-byte BLAKE3 leaf transcripts), which pass through unaffected.
pub fn extract_kt_tree_state(message: &[u8]) -> Option<(u64, [u8; 32])> {
    const HEAD_PREFIX: &[u8] = b"elektrine-kt-head-v1";
    if message.len() == HEAD_PREFIX.len() + 8 + 32 + 8 && message.starts_with(HEAD_PREFIX) {
        let mut sz_bytes = [0u8; 8];
        sz_bytes.copy_from_slice(&message[20..28]);
        let mut root = [0u8; 32];
        root.copy_from_slice(&message[28..60]);
        return Some((u64::from_be_bytes(sz_bytes), root));
    }

    if let Some(payload) = unwrap_dsse_pae_payload(message) {
        return parse_c2sp_checkpoint_body(payload);
    }

    parse_c2sp_checkpoint_body(message)
}

fn unwrap_dsse_pae_payload(message: &[u8]) -> Option<&[u8]> {
    let rest = message.strip_prefix(b"DSSEv1 ")?;
    let sp1 = rest.iter().position(|&b| b == b' ')?;
    let type_len: usize = std::str::from_utf8(&rest[..sp1]).ok()?.parse().ok()?;
    let after_tlen = &rest[sp1 + 1..];
    if after_tlen.len() < type_len + 1 || after_tlen[type_len] != b' ' {
        return None;
    }
    let after_type = &after_tlen[type_len + 1..];
    let sp2 = after_type.iter().position(|&b| b == b' ')?;
    let payload_len: usize = std::str::from_utf8(&after_type[..sp2]).ok()?.parse().ok()?;
    let payload = &after_type[sp2 + 1..];
    if payload.len() != payload_len {
        return None;
    }
    Some(payload)
}

fn parse_c2sp_checkpoint_body(bytes: &[u8]) -> Option<(u64, [u8; 32])> {
    let text = std::str::from_utf8(bytes).ok()?;
    let trimmed = text.strip_suffix('\n')?;
    let mut lines = trimmed.split('\n');
    let origin = lines.next()?;
    let size_line = lines.next()?;
    let root_b64 = lines.next()?;
    if lines.next().is_some() {
        return None;
    }
    if origin.is_empty() || origin.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    let tree_size: u64 = size_line.parse().ok()?;
    let decoded = BASE64.decode(root_b64.as_bytes()).ok()?;
    if decoded.len() != 32 {
        return None;
    }
    let mut root = [0u8; 32];
    root.copy_from_slice(&decoded);
    Some((tree_size, root))
}

fn decode_16_hex(s: &str) -> Result<[u8; 16], &'static str> {
    let bytes = HEXLOWER_PERMISSIVE
        .decode(s.trim().as_bytes())
        .map_err(|_| "malformed 16-byte hex field")?;
    if bytes.len() != 16 {
        return Err("expected 16-byte (32-char) hex field");
    }
    let mut arr = [0u8; 16];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

fn decode_32_hex(s: &str) -> Result<[u8; 32], &'static str> {
    let bytes = HEXLOWER_PERMISSIVE
        .decode(s.trim().as_bytes())
        .map_err(|_| "malformed 32-byte hex field")?;
    if bytes.len() != 32 {
        return Err("expected 32-byte (64-char) hex field");
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use elektrine_core::{FrostSignatureShare, frost_aggregate};

    #[test]
    fn frost_state_two_round_sign_burns_nonce_and_produces_valid_signature() {
        let ceremony = generate_frost_ceremony("edge_cp", 2, 3).expect("ceremony");
        let n1 = MonarchFrostState::default();
        let n2 = MonarchFrostState::default();
        let n3 = MonarchFrostState::default();

        n1.unseal_token(&ceremony.node_tokens[0].1, false).unwrap();
        n2.unseal_token(&ceremony.node_tokens[1].1, false).unwrap();
        n3.unseal_token(&ceremony.node_tokens[2].1, false).unwrap();

        // Round 1 on nodes 1 and 3 (simulating Servury + Onidel while VPSBG reboots).
        let mut r1_body_a = serde_json::to_vec(&json!({"key_id": "edge_cp"})).unwrap();
        let (st1, c1_json) = n1.handle_commit(&mut r1_body_a);
        assert_eq!(st1, 200);

        let mut r1_body_b = serde_json::to_vec(&json!({"key_id": "edge_cp"})).unwrap();
        let (st3, c3_json) = n3.handle_commit(&mut r1_body_b);
        assert_eq!(st3, 200);

        let commitments_wire = json!([
            {
                "node_id": c1_json["node_id"],
                "hiding_hex": c1_json["hiding_hex"],
                "binding_hex": c1_json["binding_hex"]
            },
            {
                "node_id": c3_json["node_id"],
                "hiding_hex": c3_json["hiding_hex"],
                "binding_hex": c3_json["binding_hex"]
            }
        ]);

        let msg = b"elektrine-edge-bundle-v1:sigkill.is";
        let msg_b64 = BASE64.encode(msg);

        let mut s1_body = serde_json::to_vec(&json!({
            "key_id": "edge_cp",
            "nonce_id": c1_json["nonce_id"],
            "message_b64": msg_b64,
            "commitments": commitments_wire
        }))
        .unwrap();
        let (sst1, s1_json) = n1.handle_sign(&mut s1_body);
        assert_eq!(sst1, 200);

        // Replaying the same nonce_id MUST fail closed (410 Gone) to prevent nonce reuse!
        let mut replay_body = serde_json::to_vec(&json!({
            "key_id": "edge_cp",
            "nonce_id": c1_json["nonce_id"],
            "message_b64": msg_b64,
            "commitments": commitments_wire
        }))
        .unwrap();
        let (replay_st, _) = n1.handle_sign(&mut replay_body);
        assert_eq!(replay_st, 410);

        let mut s3_body = serde_json::to_vec(&json!({
            "key_id": "edge_cp",
            "nonce_id": c3_json["nonce_id"],
            "message_b64": msg_b64,
            "commitments": commitments_wire
        }))
        .unwrap();
        let (sst3, s3_json) = n3.handle_sign(&mut s3_body);
        assert_eq!(sst3, 200);

        // Aggregate and strictly verify Ed25519 signature.
        let group_pk = decode_32_hex(&ceremony.group_pubkey_hex).unwrap();
        let mut vs = BTreeMap::new();
        for (nid, hex_pk) in &ceremony.verifying_shares {
            vs.insert(*nid, decode_32_hex(hex_pk).unwrap());
        }
        let coms = vec![
            FrostSigningCommitment {
                node_id: 1,
                hiding: decode_32_hex(c1_json["hiding_hex"].as_str().unwrap()).unwrap(),
                binding: decode_32_hex(c1_json["binding_hex"].as_str().unwrap()).unwrap(),
            },
            FrostSigningCommitment {
                node_id: 3,
                hiding: decode_32_hex(c3_json["hiding_hex"].as_str().unwrap()).unwrap(),
                binding: decode_32_hex(c3_json["binding_hex"].as_str().unwrap()).unwrap(),
            },
        ];
        let shares = vec![
            FrostSignatureShare {
                node_id: 1,
                share: decode_32_hex(s1_json["sig_share_hex"].as_str().unwrap()).unwrap(),
            },
            FrostSignatureShare {
                node_id: 3,
                share: decode_32_hex(s3_json["sig_share_hex"].as_str().unwrap()).unwrap(),
            },
        ];

        let sig = frost_aggregate(&group_pk, &vs, &coms, msg, &shares).expect("valid Ed25519 sig");
        assert_eq!(sig.len(), 64);

        // Proactive refresh preserves group pubkey and replaces shares cleanly.
        let raw_tokens: Vec<String> = ceremony
            .node_tokens
            .iter()
            .map(|(_, t)| t.to_string())
            .collect();
        let refreshed = refresh_frost_tokens(&raw_tokens).expect("refresh");
        assert_eq!(refreshed.group_pubkey_hex, ceremony.group_pubkey_hex);
        assert_ne!(*refreshed.node_tokens[0].1, *ceremony.node_tokens[0].1);
        n1.unseal_token(&refreshed.node_tokens[0].1, true)
            .expect("refresh unseal matches group pubkey");
    }

    #[test]
    fn zero_dealer_dkg_and_live_refresh_over_daemon_handlers() {
        let nodes = [
            MonarchFrostState::default(),
            MonarchFrostState::default(),
            MonarchFrostState::default(),
        ];

        // Phase 1: Zero-dealer 2-of-3 DKG across 3 independent nodes (no full key ever exists).
        let mut sids = Vec::new();
        let mut r1_pkgs = Vec::new();
        for (idx, node) in nodes.iter().enumerate() {
            let mut body = serde_json::to_vec(&json!({
                "key_id": "kt_log",
                "node_id": (idx + 1) as u16,
                "threshold": 2,
                "max_signers": 3,
                "refresh": false
            }))
            .unwrap();
            let (st, resp) = node.handle_dkg_round1(&mut body, true);
            assert_eq!(st, 200);
            sids.push(resp["session_id"].as_str().unwrap().to_string());
            r1_pkgs.push(resp["round1_package"].clone());
        }

        let mut all_shares = Vec::new();
        for (idx, node) in nodes.iter().enumerate() {
            let mut body = serde_json::to_vec(&json!({ "session_id": sids[idx] })).unwrap();
            let (st, resp) = node.handle_dkg_round2(&mut body, true);
            assert_eq!(st, 200);
            all_shares.extend(resp["shares"].as_array().unwrap().iter().cloned());
        }

        let mut group_pks = Vec::new();
        for (idx, node) in nodes.iter().enumerate() {
            let nid = (idx + 1) as u64;
            let mine: Vec<JsonValue> = all_shares
                .iter()
                .filter(|s| s["recipient_id"].as_u64() == Some(nid))
                .cloned()
                .collect();
            let mut body = serde_json::to_vec(&json!({
                "session_id": sids[idx],
                "round1_packages": r1_pkgs,
                "received_shares": mine,
            }))
            .unwrap();
            let (st, resp) = node.handle_dkg_finalize(&mut body, true);
            assert_eq!(st, 200);
            group_pks.push(resp["group_pubkey_hex"].as_str().unwrap().to_string());
        }
        assert_eq!(group_pks[0], group_pks[1]);
        assert_eq!(group_pks[1], group_pks[2]);

        // Phase 2: Live proactive share refresh over daemon handlers keeps SAME group pubkey.
        let mut rsids = Vec::new();
        let mut rr1_pkgs = Vec::new();
        for (idx, node) in nodes.iter().enumerate() {
            let mut body = serde_json::to_vec(&json!({
                "key_id": "kt_log",
                "node_id": (idx + 1) as u16,
                "threshold": 2,
                "max_signers": 3,
                "refresh": true
            }))
            .unwrap();
            let (st, resp) = node.handle_dkg_round1(&mut body, true);
            assert_eq!(st, 200);
            rsids.push(resp["session_id"].as_str().unwrap().to_string());
            rr1_pkgs.push(resp["round1_package"].clone());
        }

        let mut rall_shares = Vec::new();
        for (idx, node) in nodes.iter().enumerate() {
            let mut body = serde_json::to_vec(&json!({ "session_id": rsids[idx] })).unwrap();
            let (st, resp) = node.handle_dkg_round2(&mut body, true);
            assert_eq!(st, 200);
            rall_shares.extend(resp["shares"].as_array().unwrap().iter().cloned());
        }

        let mut refreshed_vs = BTreeMap::new();
        for (idx, node) in nodes.iter().enumerate() {
            let nid = (idx + 1) as u64;
            let mine: Vec<JsonValue> = rall_shares
                .iter()
                .filter(|s| s["recipient_id"].as_u64() == Some(nid))
                .cloned()
                .collect();
            let mut body = serde_json::to_vec(&json!({
                "session_id": rsids[idx],
                "round1_packages": rr1_pkgs,
                "received_shares": mine,
            }))
            .unwrap();
            let (st, resp) = node.handle_dkg_finalize(&mut body, true);
            assert_eq!(st, 200);
            assert_eq!(resp["group_pubkey_hex"].as_str().unwrap(), group_pks[0]);
            refreshed_vs.insert(
                nid as u16,
                decode_32_hex(resp["verifying_share_hex"].as_str().unwrap()).unwrap(),
            );
        }

        // Phase 3: Sign with nodes 2 & 3 after refresh and verify against original group pubkey.
        let mut c2_body = serde_json::to_vec(&json!({"key_id": "kt_log"})).unwrap();
        let (st2, c2) = nodes[1].handle_commit(&mut c2_body);
        assert_eq!(st2, 200);
        let mut c3_body = serde_json::to_vec(&json!({"key_id": "kt_log"})).unwrap();
        let (st3, c3) = nodes[2].handle_commit(&mut c3_body);
        assert_eq!(st3, 200);

        let wire = json!([
            {"node_id": c2["node_id"], "hiding_hex": c2["hiding_hex"], "binding_hex": c2["binding_hex"]},
            {"node_id": c3["node_id"], "hiding_hex": c3["hiding_hex"], "binding_hex": c3["binding_hex"]}
        ]);
        let msg = b"elektrine-kt-checkpoint-zero-dealer";
        let msg_b64 = BASE64.encode(msg);

        let mut s2_body = serde_json::to_vec(&json!({
            "key_id": "kt_log",
            "nonce_id": c2["nonce_id"],
            "message_b64": msg_b64,
            "commitments": wire
        }))
        .unwrap();
        let (sst2, s2) = nodes[1].handle_sign(&mut s2_body);
        assert_eq!(sst2, 200);

        let mut s3_body = serde_json::to_vec(&json!({
            "key_id": "kt_log",
            "nonce_id": c3["nonce_id"],
            "message_b64": msg_b64,
            "commitments": wire
        }))
        .unwrap();
        let (sst3, s3) = nodes[2].handle_sign(&mut s3_body);
        assert_eq!(sst3, 200);

        let group_pk = decode_32_hex(&group_pks[0]).unwrap();
        let coms = vec![
            FrostSigningCommitment {
                node_id: 2,
                hiding: decode_32_hex(c2["hiding_hex"].as_str().unwrap()).unwrap(),
                binding: decode_32_hex(c2["binding_hex"].as_str().unwrap()).unwrap(),
            },
            FrostSigningCommitment {
                node_id: 3,
                hiding: decode_32_hex(c3["hiding_hex"].as_str().unwrap()).unwrap(),
                binding: decode_32_hex(c3["binding_hex"].as_str().unwrap()).unwrap(),
            },
        ];
        let shares = vec![
            FrostSignatureShare {
                node_id: 2,
                share: decode_32_hex(s2["sig_share_hex"].as_str().unwrap()).unwrap(),
            },
            FrostSignatureShare {
                node_id: 3,
                share: decode_32_hex(s3["sig_share_hex"].as_str().unwrap()).unwrap(),
            },
        ];
        let sig = frost_aggregate(&group_pk, &refreshed_vs, &coms, msg, &shares)
            .expect("zero-dealer DKG + live refresh signature verifies");
        assert_eq!(sig.len(), 64);
    }

    #[test]
    fn kt_log_policy_rejects_rollback_and_split_view_equivocation() {
        let ceremony = generate_frost_ceremony("kt_log", 2, 3).unwrap();
        let n1 = MonarchFrostState::default();
        let n2 = MonarchFrostState::default();
        n1.unseal_token(&ceremony.node_tokens[0].1, false).unwrap();
        n2.unseal_token(&ceremony.node_tokens[1].1, false).unwrap();

        let sign_on_n1 = |msg: &[u8]| -> (u16, JsonValue) {
            let mut c1_b = serde_json::to_vec(&json!({"key_id": "kt_log"})).unwrap();
            let (_, c1) = n1.handle_commit(&mut c1_b);
            let mut c2_b = serde_json::to_vec(&json!({"key_id": "kt_log"})).unwrap();
            let (_, c2) = n2.handle_commit(&mut c2_b);
            let wire = json!([
                {"node_id": c1["node_id"], "hiding_hex": c1["hiding_hex"], "binding_hex": c1["binding_hex"]},
                {"node_id": c2["node_id"], "hiding_hex": c2["hiding_hex"], "binding_hex": c2["binding_hex"]}
            ]);
            let mut s1_b = serde_json::to_vec(&json!({
                "key_id": "kt_log",
                "nonce_id": c1["nonce_id"],
                "message_b64": BASE64.encode(msg),
                "commitments": wire
            }))
            .unwrap();
            n1.handle_sign(&mut s1_b)
        };

        let root_a = [0xAAu8; 32];
        let root_b = [0xBBu8; 32];
        let root_c = [0xCCu8; 32];

        // 1. KT head at tree_size=10, root_a -> ALLOWED
        let mut head_10_a = Vec::new();
        head_10_a.extend_from_slice(b"elektrine-kt-head-v1");
        head_10_a.extend_from_slice(&10u64.to_be_bytes());
        head_10_a.extend_from_slice(&root_a);
        head_10_a.extend_from_slice(&1_700_000_000_000u64.to_be_bytes());
        assert_eq!(sign_on_n1(&head_10_a).0, 200);

        // 2. Matching C2SP checkpoint body at tree_size=10, root_a -> ALLOWED
        let cp_10_a = format!("elektrine.com/kt/v1\n10\n{}\n", BASE64.encode(&root_a));
        assert_eq!(sign_on_n1(cp_10_a.as_bytes()).0, 200);

        // 3. Matching DSSE PAE wrapping checkpoint at tree_size=10, root_a -> ALLOWED
        let ptype = "application/vnd.elektrine.kt.checkpoint+text";
        let dsse_10_a = format!("DSSEv1 {} {} {} {}", ptype.len(), ptype, cp_10_a.len(), cp_10_a);
        assert_eq!(sign_on_n1(dsse_10_a.as_bytes()).0, 200);

        // 4. Split-view equivocation: tree_size=10 with DIFFERENT root_b -> 409 REJECTED!
        let cp_10_b = format!("elektrine.com/kt/v1\n10\n{}\n", BASE64.encode(&root_b));
        let (eq_st, eq_resp) = sign_on_n1(cp_10_b.as_bytes());
        assert_eq!(eq_st, 409);
        assert!(eq_resp["error"].as_str().unwrap().contains("anti-equivocation"));

        // 5. Rollback to tree_size=9 -> 409 REJECTED!
        let cp_9 = format!("elektrine.com/kt/v1\n9\n{}\n", BASE64.encode(&root_a));
        let (rb_st, rb_resp) = sign_on_n1(cp_9.as_bytes());
        assert_eq!(rb_st, 409);
        assert!(rb_resp["error"].as_str().unwrap().contains("anti-rollback"));

        // 6. Legitimate advance to tree_size=11, root_c -> ALLOWED, and 10 is now rejected as rollback!
        let cp_11_c = format!("elektrine.com/kt/v1\n11\n{}\n", BASE64.encode(&root_c));
        assert_eq!(sign_on_n1(cp_11_c.as_bytes()).0, 200);
        assert_eq!(sign_on_n1(cp_10_a.as_bytes()).0, 409);

        // 7. Non-tree KT messages (VRF key endorsement, 32-byte leaf digest) -> ALLOWED
        assert_eq!(sign_on_n1(&[0x42u8; 32]).0, 200);
        let mut status = json!({});
        n1.populate_status_fields(&mut status);
        assert_eq!(status["kt_log_high_water_tree_size"], 11);
    }
}
