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

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use data_encoding::{BASE64, HEXLOWER, HEXLOWER_PERMISSIVE};
use elektrine_core::{
    FROST_DKG_ENCRYPTED_SHARE_LEN, FROST_DKG_SHARE_NONCE_LEN, FROST_DKG_TRANSPORT_PK_LEN,
    FROST_ELEMENT_LEN, FROST_MAX_SIGNERS, FROST_SCALAR_LEN, FrostDkgRound1Package,
    FrostDkgRound1Secret, FrostDkgRound2Share, FrostDkgTransportKeypair, FrostKeyShare,
    FrostSigningCommitment, FrostSigningNonces, frost_commit, frost_dkg_finalize,
    frost_dkg_open_share, frost_dkg_round1, frost_dkg_round2_shares, frost_dkg_seal_share,
    frost_keygen_dealer, frost_refresh_finalize, frost_refresh_round1, frost_sign_share,
    is_valid_tls13_server_cert_verify_preimage, zeroize_with_fence,
};
use serde::{Deserialize, Serialize};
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
    transport_kp: FrostDkgTransportKeypair,
    secret: FrostDkgRound1Secret,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct KtMonotonicState {
    last_tree_size: u64,
    last_root_hash: [u8; 32],
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
struct PersistedKtStates {
    kt_state: Option<KtMonotonicState>,
    smt_state: Option<KtMonotonicState>,
}

pub struct MonarchFrostState {
    keys: RwLock<BTreeMap<String, Arc<FrostKeyShare>>>,
    nonces: Mutex<HashMap<[u8; 16], EphemeralFrostNonce>>,
    dkg_sessions: Mutex<HashMap<[u8; 16], EphemeralDkgSession>>,
    kt_state: Mutex<Option<KtMonotonicState>>,
    smt_state: Mutex<Option<KtMonotonicState>>,
    kt_state_file: Option<PathBuf>,
    allowed_oracle_keys: Option<BTreeSet<String>>,
    locked_dnssec_domains: BTreeSet<String>,
    rate_limiter: BlindTokenBucket,
}

impl Default for MonarchFrostState {
    fn default() -> Self {
        Self::new(DEFAULT_BLIND_ORACLE_RPS, DEFAULT_BLIND_ORACLE_BURST)
    }
}

fn parse_allowed_oracle_keys_env() -> Option<BTreeSet<String>> {
    let raw = std::env::var("MONARCH_FROST_ORACLE_ALLOWED_KEYS").ok()?;
    let set: BTreeSet<String> = raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if set.is_empty() { None } else { Some(set) }
}

fn parse_locked_dnssec_domains_env() -> BTreeSet<String> {
    std::env::var("MONARCH_FROST_DNSSEC_LOCKED_DOMAINS")
        .ok()
        .map(|raw| {
            raw.split(',')
                .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn load_persisted_kt_states(path: &PathBuf) -> PersistedKtStates {
    fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<PersistedKtStates>(&bytes).ok())
        .unwrap_or_default()
}

fn is_control_only_frost_key(key_id: &str) -> bool {
    matches!(key_id, "release" | "continuity")
}

impl MonarchFrostState {
    pub fn new(rps: f64, burst: f64) -> Self {
        let kt_state_file = std::env::var("MONARCH_FROST_KT_STATE_FILE")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let persisted = kt_state_file
            .as_ref()
            .map(load_persisted_kt_states)
            .unwrap_or_default();
        Self {
            keys: RwLock::new(BTreeMap::new()),
            nonces: Mutex::new(HashMap::new()),
            dkg_sessions: Mutex::new(HashMap::new()),
            kt_state: Mutex::new(persisted.kt_state),
            smt_state: Mutex::new(persisted.smt_state),
            kt_state_file,
            allowed_oracle_keys: parse_allowed_oracle_keys_env(),
            locked_dnssec_domains: parse_locked_dnssec_domains_env(),
            rate_limiter: BlindTokenBucket::new(rps, burst),
        }
    }

    #[cfg(test)]
    pub(crate) fn set_locked_dnssec_domains(&mut self, domains: &[&str]) {
        self.locked_dnssec_domains = domains
            .iter()
            .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
    }

    fn persist_kt_states(&self, kt: Option<KtMonotonicState>, smt: Option<KtMonotonicState>) {
        if let Some(ref path) = self.kt_state_file {
            let payload = PersistedKtStates {
                kt_state: kt,
                smt_state: smt,
            };
            if let Ok(bytes) = serde_json::to_vec(&payload) {
                let tmp = path.with_extension("tmp");
                if fs::write(&tmp, &bytes).is_ok() {
                    let _ = fs::rename(&tmp, path);
                }
            }
        }
    }

    fn authorize_key_signing(&self, key_id: &str, peer_is_control: bool) -> Result<(), (u16, JsonValue)> {
        if is_control_only_frost_key(key_id) && !peer_is_control {
            return Err((
                403,
                json!({
                    "error": "FROST key_id requires admin control peer",
                    "key_id": key_id,
                }),
            ));
        }
        if !peer_is_control
            && let Some(ref allowed) = self.allowed_oracle_keys
            && !allowed.contains(key_id)
        {
            return Err((
                403,
                json!({
                    "error": "FROST key_id not permitted by MONARCH_FROST_ORACLE_ALLOWED_KEYS",
                    "key_id": key_id,
                }),
            ));
        }
        Ok(())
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
                // Intentionally preserve kt_state and smt_state across seal/unseal so
                // sealing a key can never reset monotonic anti-rollback high-water marks.
                (200, json!({ "ok": true, "sealed": kid, "removed": removed }))
            }
            None => {
                let count = keys.len();
                keys.clear();
                nonces.clear();
                let mut dkg = self.dkg_sessions.lock().unwrap_or_else(|e| e.into_inner());
                dkg.clear();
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
        let transport_kp = match FrostDkgTransportKeypair::generate() {
            Ok(kp) => kp,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let transport_pubkey_hex = HEXLOWER.encode(&transport_kp.public_key_bytes());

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
                    transport_kp,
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
                "transport_pubkey_hex": transport_pubkey_hex,
                "round1_package": {
                    "node_id": pkg.node_id,
                    "commitments_hex": commitments_hex,
                    "pok_r_hex": HEXLOWER.encode(&pkg.pok_r),
                    "pok_mu_hex": HEXLOWER.encode(&pkg.pok_mu),
                }
            }),
        )
    }

    /// Zero-Dealer Pedersen DKG / Live Refresh Round 2 (admin-only): encrypts every
    /// peer share `f_i(j)` end-to-end to recipient `j`'s Round-1 X25519 transport
    /// pubkey so the coordinator never sees plaintext polynomial shares.
    pub fn handle_dkg_round2(&self, body: &mut Vec<u8>, peer_is_control: bool) -> (u16, JsonValue) {
        if !peer_is_control {
            zeroize_with_fence(body);
            return (403, json!({ "error": "control endpoint requires admin peer" }));
        }
        #[derive(Deserialize)]
        struct PeerTransportKeyWire {
            node_id: u16,
            transport_pubkey_hex: String,
        }
        #[derive(Deserialize)]
        struct DkgR2Req {
            session_id: String,
            peer_transport_pubkeys: Vec<PeerTransportKeyWire>,
        }
        let parsed: Result<DkgR2Req, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let req = match parsed {
            Ok(r) => r,
            Err(_) => {
                return (
                    400,
                    json!({ "error": "invalid JSON body for frost dkg round2 (requires peer_transport_pubkeys)" }),
                );
            }
        };
        let Ok(sid) = decode_16_hex(&req.session_id) else {
            return (400, json!({ "error": "invalid session_id" }));
        };

        let mut peer_pks: BTreeMap<u16, [u8; FROST_DKG_TRANSPORT_PK_LEN]> = BTreeMap::new();
        for p in &req.peer_transport_pubkeys {
            let Ok(pk) = decode_32_hex(&p.transport_pubkey_hex) else {
                return (400, json!({ "error": "invalid peer transport_pubkey_hex" }));
            };
            if peer_pks.insert(p.node_id, pk).is_some() {
                return (400, json!({ "error": "duplicate node_id in peer_transport_pubkeys" }));
            }
        }

        let mut sessions = self.dkg_sessions.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        sessions.retain(|_, s| now.duration_since(s.created_at) <= FROST_DKG_TTL);
        let Some(sess) = sessions.get_mut(&sid) else {
            return (410, json!({ "error": "DKG session unknown or expired" }));
        };
        if peer_pks.len() != sess.secret.max_signers as usize {
            return (
                400,
                json!({ "error": "peer_transport_pubkeys must contain all max_signers participants" }),
            );
        }
        let own_pk = sess.transport_kp.public_key_bytes();
        if peer_pks.get(&sess.secret.node_id) != Some(&own_pk) {
            return (
                400,
                json!({ "error": "local node transport_pubkey_hex mismatch in peer_transport_pubkeys" }),
            );
        }
        if sess.round2_emitted {
            return (409, json!({ "error": "DKG round2 shares already emitted for this session" }));
        }
        sess.round2_emitted = true;

        let shares = match frost_dkg_round2_shares(&sess.secret) {
            Ok(s) => s,
            Err(e) => return (500, json!({ "error": e.to_string() })),
        };
        let sender_pk_hex = HEXLOWER.encode(&own_pk);
        let mut shares_json: Vec<JsonValue> = Vec::with_capacity(shares.len());
        for s in &shares {
            let Some(recipient_pk) = peer_pks.get(&s.recipient_id) else {
                return (400, json!({ "error": "missing recipient transport_pubkey_hex" }));
            };
            let (nonce, ct) = match frost_dkg_seal_share(
                &sess.transport_kp,
                recipient_pk,
                &sess.key_id,
                s.sender_id,
                s.recipient_id,
                &s.share,
            ) {
                Ok(pair) => pair,
                Err(e) => return (400, json!({ "error": e.to_string() })),
            };
            shares_json.push(json!({
                "sender_id": s.sender_id,
                "recipient_id": s.recipient_id,
                "sender_transport_pubkey_hex": sender_pk_hex,
                "nonce_hex": HEXLOWER.encode(&nonce),
                "encrypted_share_hex": HEXLOWER.encode(&ct),
            }));
        }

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

    /// Zero-Dealer Pedersen DKG / Live Refresh Finalize (admin-only): decrypts
    /// X25519-sealed peer shares, verifies all peers' Schnorr PoKs + Feldman VSS
    /// shares + local polynomial commitment integrity, installs the resulting
    /// `FrostKeyShare` directly into locked RAM, and destroys the ephemeral DKG polynomial.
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
        struct R2EncryptedShareWire {
            sender_id: u16,
            recipient_id: u16,
            sender_transport_pubkey_hex: String,
            nonce_hex: String,
            encrypted_share_hex: String,
        }
        #[derive(Deserialize)]
        struct DkgFinReq {
            session_id: String,
            round1_packages: Vec<R1PkgWire>,
            received_shares: Vec<R2EncryptedShareWire>,
        }
        let parsed: Result<DkgFinReq, _> = serde_json::from_slice(body);
        zeroize_with_fence(body);
        let req = match parsed {
            Ok(r) => r,
            Err(_) => {
                return (
                    400,
                    json!({ "error": "invalid JSON body for frost dkg finalize (requires encrypted shares)" }),
                );
            }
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

        let popped = {
            let mut sessions = self.dkg_sessions.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            sessions.retain(|_, s| now.duration_since(s.created_at) <= FROST_DKG_TTL);
            sessions.remove(&sid)
        };
        let Some(sess) = popped else {
            return (410, json!({ "error": "DKG session unknown, expired, or already finalized" }));
        };

        let mut received_shares = Vec::with_capacity(req.received_shares.len());
        for s in &req.received_shares {
            let Ok(sender_pk) = decode_32_hex(&s.sender_transport_pubkey_hex) else {
                return (400, json!({ "error": "invalid sender_transport_pubkey_hex" }));
            };
            let Ok(nonce) = decode_fixed_hex::<FROST_DKG_SHARE_NONCE_LEN>(&s.nonce_hex) else {
                return (400, json!({ "error": "invalid DKG share nonce_hex" }));
            };
            let Ok(ct) = decode_fixed_hex::<FROST_DKG_ENCRYPTED_SHARE_LEN>(&s.encrypted_share_hex)
            else {
                return (400, json!({ "error": "invalid DKG encrypted_share_hex" }));
            };
            let pt_share = match frost_dkg_open_share(
                &sess.transport_kp,
                &sender_pk,
                &sess.key_id,
                s.sender_id,
                s.recipient_id,
                &nonce,
                &ct,
            ) {
                Ok(pt) => pt,
                Err(e) => return (400, json!({ "error": e.to_string() })),
            };
            received_shares.push(FrostDkgRound2Share {
                sender_id: s.sender_id,
                recipient_id: s.recipient_id,
                share: *pt_share,
            });
        }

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
    pub fn handle_commit(&self, body: &mut Vec<u8>, peer_is_control: bool) -> (u16, JsonValue) {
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
        let key_id = req.key_id.trim();
        if let Err(err_resp) = self.authorize_key_signing(key_id, peer_is_control) {
            return err_resp;
        }

        let key_share = {
            let keys = self.keys.read().unwrap_or_else(|e| e.into_inner());
            keys.get(key_id).cloned()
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
    pub fn handle_sign(&self, body: &mut Vec<u8>, peer_is_control: bool) -> (u16, JsonValue) {
        self.handle_sign_with_boot_gate(body, peer_is_control, None)
    }

    /// Round 2 (`POST /api/v1/frost/sign`) with optional Monarch Boot-Gate coupling
    /// so quarantined nodes are immediately denied Threshold-TLS (`tls_cert`) signing.
    pub fn handle_sign_with_boot_gate(
        &self,
        body: &mut Vec<u8>,
        peer_is_control: bool,
        boot_gate: Option<&crate::boot_gate::MonarchBootGateState>,
    ) -> (u16, JsonValue) {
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
            #[serde(default)]
            requester_node_id: Option<String>,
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
        let key_id = req.key_id.trim();
        if let Err(err_resp) = self.authorize_key_signing(key_id, peer_is_control) {
            return err_resp;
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

        // Enforce per-key_id payload format policy on runtime signing.
        if key_id == "rln_root" && !message.starts_with(b"elektrine-rln-root-v1\n") {
            return (
                400,
                json!({ "error": "rln_root signing policy requires elektrine-rln-root-v1 payload" }),
            );
        }

        // Threshold-TLS (`tls_cert` / `tls_cert_*`): only sign valid RFC 8446 server
        // CertificateVerify preimages and immediately deny any node quarantined by
        // Monarch Boot-Gate (unexpected reboot or CHIP_ID mismatch).
        if key_id == "tls_cert" || key_id.starts_with("tls_cert_") {
            if !is_valid_tls13_server_cert_verify_preimage(&message) {
                return (
                    400,
                    json!({ "error": "tls_cert signing policy requires valid RFC 8446 server CertificateVerify preimage" }),
                );
            }
            if let (Some(bg), Some(req_node)) = (
                boot_gate,
                req.requester_node_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty()),
            ) && bg.is_node_quarantined(req_node)
            {
                return (
                    403,
                    json!({
                        "error": "tls_cert signing denied: requester node is quarantined by Monarch boot-gate",
                        "node_id": req_node,
                        "reason": bg.quarantine_reason(req_node),
                    }),
                );
            }
        }

        // DNSSEC core-record policy gate (`dnssec` / `dnssec_*`): enforce valid RFC 4034
        // RRSIG signing preimage and protect locked apex/infrastructure RRsets (NS, MX,
        // DS, DNSKEY) from non-control modification.
        if key_id == "dnssec" || key_id.starts_with("dnssec_") {
            let Some((rr_type, signer_name)) = parse_rfc4034_rrsig_header(&message) else {
                return (
                    400,
                    json!({ "error": "dnssec signing policy requires valid RFC 4034 RRSIG preimage" }),
                );
            };
            let is_core_rrset = matches!(rr_type, 2 | 15 | 43 | 48);
            if is_core_rrset
                && !peer_is_control
                && self.locked_dnssec_domains.contains(&signer_name)
            {
                return (
                    403,
                    json!({
                        "error": "dnssec policy gate blocked non-control signing of locked core RRset",
                        "signer_name": signer_name,
                        "rr_type": rr_type,
                    }),
                );
            }
        }

        // Enforce kt_log anti-rollback and anti-equivocation policy atomically across
        // concurrent signing requests (covers KT heads, C2SP checkpoints, DSSE PAE,
        // and SMT directory roots). Unrecognized kt_log payloads fail closed, and
        // key-rotation endorsements (`elektrine-kt-endorse-v1`) require admin control peer.
        if key_id == "kt_log" {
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
                        let new_state = Some(KtMonotonicState {
                            last_tree_size: tree_size,
                            last_root_hash: root_hash,
                        });
                        *guard = new_state;
                        let smt_copy = *self.smt_state.lock().unwrap_or_else(|e| e.into_inner());
                        self.persist_kt_states(new_state, smt_copy);
                        (
                            200,
                            json!({
                                "ok": true,
                                "key_id": key_id,
                                "node_id": sig_share.node_id,
                                "sig_share_hex": HEXLOWER.encode(&sig_share.share),
                                "group_pubkey_hex": HEXLOWER.encode(&key_share.group_public_key_bytes()),
                            }),
                        )
                    }
                    Err(e) => (400, json!({ "error": e.to_string() })),
                };
            } else if let Some((smt_size, smt_root)) = extract_kt_smt_state(&message) {
                let mut guard = self.smt_state.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(prev) = *guard {
                    if smt_size < prev.last_tree_size {
                        return (
                            409,
                            json!({
                                "error": "kt_log SMT anti-rollback policy rejected tree_size below high-water mark",
                                "observed_tree_size": smt_size,
                                "high_water_tree_size": prev.last_tree_size,
                            }),
                        );
                    }
                    if smt_size == prev.last_tree_size && smt_root != prev.last_root_hash {
                        return (
                            409,
                            json!({
                                "error": "kt_log SMT anti-equivocation policy rejected conflicting smt_root for tree_size",
                                "tree_size": smt_size,
                            }),
                        );
                    }
                }
                return match frost_sign_share(&key_share, entry.nonces, &commitments, &message) {
                    Ok(sig_share) => {
                        let new_smt = Some(KtMonotonicState {
                            last_tree_size: smt_size,
                            last_root_hash: smt_root,
                        });
                        *guard = new_smt;
                        let kt_copy = *self.kt_state.lock().unwrap_or_else(|e| e.into_inner());
                        self.persist_kt_states(kt_copy, new_smt);
                        (
                            200,
                            json!({
                                "ok": true,
                                "key_id": key_id,
                                "node_id": sig_share.node_id,
                                "sig_share_hex": HEXLOWER.encode(&sig_share.share),
                                "group_pubkey_hex": HEXLOWER.encode(&key_share.group_public_key_bytes()),
                            }),
                        )
                    }
                    Err(e) => (400, json!({ "error": e.to_string() })),
                };
            } else if !is_allowed_non_tree_kt_message(&message, peer_is_control) {
                return (
                    400,
                    json!({
                        "error": "kt_log signing policy rejected unrecognized or unauthorized message format",
                    }),
                );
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

/// Parses `(tree_size, smt_root)` from `elektrine-kt-smt-root-v1:` payloads.
pub fn extract_kt_smt_state(message: &[u8]) -> Option<(u64, [u8; 32])> {
    const SMT_ROOT: &[u8] = b"elektrine-kt-smt-root-v1:";
    if message.len() == SMT_ROOT.len() + 8 + 32 && message.starts_with(SMT_ROOT) {
        let mut sz_bytes = [0u8; 8];
        sz_bytes.copy_from_slice(&message[SMT_ROOT.len()..SMT_ROOT.len() + 8]);
        let mut root = [0u8; 32];
        root.copy_from_slice(&message[SMT_ROOT.len() + 8..]);
        return Some((u64::from_be_bytes(sz_bytes), root));
    }
    None
}

/// Explicit allowlist of non-tree Key Transparency messages permitted under
/// `kt_log`: VRF key endorsements, 32-byte BLAKE3 leaf digests, and (ONLY for
/// admin control peers) key rotation endorsements.
pub fn is_allowed_non_tree_kt_message(message: &[u8], peer_is_control: bool) -> bool {
    const VRF_ENDORSE: &[u8] = b"elektrine-kt-vrf-key-v1";
    const KEY_ENDORSE: &[u8] = b"elektrine-kt-endorse-v1";

    (message.len() == VRF_ENDORSE.len() + 32 && message.starts_with(VRF_ENDORSE))
        || (peer_is_control
            && message.len() == KEY_ENDORSE.len() + 32
            && message.starts_with(KEY_ENDORSE))
        || message.len() == 32
}

fn parse_c2sp_checkpoint_body(bytes: &[u8]) -> Option<(u64, [u8; 32])> {
    let text = std::str::from_utf8(bytes).ok()?;
    let trimmed = text.strip_suffix('\n')?;
    let mut lines = trimmed.split('\n');
    let origin = lines.next()?;
    let size_line = lines.next()?;
    let root_b64 = lines.next()?;
    if origin.is_empty() || origin.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    if size_line.is_empty()
        || !size_line.bytes().all(|b| b.is_ascii_digit())
        || (size_line.len() > 1 && size_line.starts_with('0'))
    {
        return None;
    }
    let tree_size: u64 = size_line.parse().ok()?;
    let decoded = BASE64.decode(root_b64.as_bytes()).ok()?;
    if decoded.len() != 32 {
        return None;
    }
    // Any optional C2SP extension lines (line 4+) must be non-empty without control chars.
    for ext in lines {
        if ext.is_empty() || ext.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return None;
        }
    }
    let mut root = [0u8; 32];
    root.copy_from_slice(&decoded);
    Some((tree_size, root))
}

fn parse_rfc4034_rrsig_header(message: &[u8]) -> Option<(u16, String)> {
    // RFC 4034 Section 3.1 RRSIG RDATA wire format:
    //   type_covered(2) | algorithm(1) | labels(1) | orig_ttl(4) |
    //   sig_exp(4) | sig_inc(4) | key_tag(2) | signer_name(wire labels ending in 0x00) | RR(1)...
    if message.len() < 19 {
        return None;
    }
    let type_covered = u16::from_be_bytes([message[0], message[1]]);
    let mut idx = 18usize;
    let mut labels = Vec::new();
    while idx < message.len() {
        let len = message[idx] as usize;
        idx += 1;
        if len == 0 {
            if idx >= message.len() {
                // Must have at least one RRset byte following the RRSIG RDATA header.
                return None;
            }
            return Some((type_covered, labels.join(".")));
        }
        if len > 63 || idx + len > message.len() {
            return None;
        }
        let label = std::str::from_utf8(&message[idx..idx + len]).ok()?;
        labels.push(label.to_ascii_lowercase());
        idx += len;
    }
    None
}

fn decode_fixed_hex<const N: usize>(s: &str) -> Result<[u8; N], &'static str> {
    let bytes = HEXLOWER_PERMISSIVE
        .decode(s.trim().as_bytes())
        .map_err(|_| "malformed hex field")?;
    if bytes.len() != N {
        return Err("unexpected hex field length");
    }
    let mut arr = [0u8; N];
    arr.copy_from_slice(&bytes);
    Ok(arr)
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
        let (st1, c1_json) = n1.handle_commit(&mut r1_body_a, false);
        assert_eq!(st1, 200);

        let mut r1_body_b = serde_json::to_vec(&json!({"key_id": "edge_cp"})).unwrap();
        let (st3, c3_json) = n3.handle_commit(&mut r1_body_b, false);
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
        let (sst1, s1_json) = n1.handle_sign(&mut s1_body, false);
        assert_eq!(sst1, 200);

        // Replaying the same nonce_id MUST fail closed (410 Gone) to prevent nonce reuse!
        let mut replay_body = serde_json::to_vec(&json!({
            "key_id": "edge_cp",
            "nonce_id": c1_json["nonce_id"],
            "message_b64": msg_b64,
            "commitments": commitments_wire
        }))
        .unwrap();
        let (replay_st, _) = n1.handle_sign(&mut replay_body, false);
        assert_eq!(replay_st, 410);

        let mut s3_body = serde_json::to_vec(&json!({
            "key_id": "edge_cp",
            "nonce_id": c3_json["nonce_id"],
            "message_b64": msg_b64,
            "commitments": commitments_wire
        }))
        .unwrap();
        let (sst3, s3_json) = n3.handle_sign(&mut s3_body, false);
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

        // Phase 1: Zero-dealer 2-of-3 DKG across 3 independent nodes with X25519-sealed Round-2 shares.
        let mut sids = Vec::new();
        let mut r1_pkgs = Vec::new();
        let mut peer_tpks = Vec::new();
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
            peer_tpks.push(json!({
                "node_id": (idx + 1) as u16,
                "transport_pubkey_hex": resp["transport_pubkey_hex"].as_str().unwrap(),
            }));
            r1_pkgs.push(resp["round1_package"].clone());
        }

        let mut all_shares = Vec::new();
        for (idx, node) in nodes.iter().enumerate() {
            let mut body = serde_json::to_vec(&json!({
                "session_id": sids[idx],
                "peer_transport_pubkeys": peer_tpks,
            }))
            .unwrap();
            let (st, resp) = node.handle_dkg_round2(&mut body, true);
            assert_eq!(st, 200);
            for sh in resp["shares"].as_array().unwrap() {
                assert!(sh.get("share_hex").is_none(), "must never emit plaintext share_hex");
                assert!(sh.get("encrypted_share_hex").is_some());
            }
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
        let mut rpeer_tpks = Vec::new();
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
            rpeer_tpks.push(json!({
                "node_id": (idx + 1) as u16,
                "transport_pubkey_hex": resp["transport_pubkey_hex"].as_str().unwrap(),
            }));
            rr1_pkgs.push(resp["round1_package"].clone());
        }

        let mut rall_shares = Vec::new();
        for (idx, node) in nodes.iter().enumerate() {
            let mut body = serde_json::to_vec(&json!({
                "session_id": rsids[idx],
                "peer_transport_pubkeys": rpeer_tpks,
            }))
            .unwrap();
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
        let (st2, c2) = nodes[1].handle_commit(&mut c2_body, false);
        assert_eq!(st2, 200);
        let mut c3_body = serde_json::to_vec(&json!({"key_id": "kt_log"})).unwrap();
        let (st3, c3) = nodes[2].handle_commit(&mut c3_body, false);
        assert_eq!(st3, 200);

        let wire = json!([
            {"node_id": c2["node_id"], "hiding_hex": c2["hiding_hex"], "binding_hex": c2["binding_hex"]},
            {"node_id": c3["node_id"], "hiding_hex": c3["hiding_hex"], "binding_hex": c3["binding_hex"]}
        ]);
        let cp_msg = format!("elektrine.com/kt/v1\n1\n{}\n", BASE64.encode(&[0x11u8; 32]));
        let msg = cp_msg.as_bytes();
        let msg_b64 = BASE64.encode(msg);

        let mut s2_body = serde_json::to_vec(&json!({
            "key_id": "kt_log",
            "nonce_id": c2["nonce_id"],
            "message_b64": msg_b64,
            "commitments": wire
        }))
        .unwrap();
        let (sst2, s2) = nodes[1].handle_sign(&mut s2_body, false);
        assert_eq!(sst2, 200);

        let mut s3_body = serde_json::to_vec(&json!({
            "key_id": "kt_log",
            "nonce_id": c3["nonce_id"],
            "message_b64": msg_b64,
            "commitments": wire
        }))
        .unwrap();
        let (sst3, s3) = nodes[2].handle_sign(&mut s3_body, false);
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
            let (_, c1) = n1.handle_commit(&mut c1_b, false);
            let mut c2_b = serde_json::to_vec(&json!({"key_id": "kt_log"})).unwrap();
            let (_, c2) = n2.handle_commit(&mut c2_b, false);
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
            n1.handle_sign(&mut s1_b, false)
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

        // 7. C2SP checkpoint with extension lines (4+ lines) MUST still be subject
        //    to anti-rollback and anti-equivocation checks (cannot bypass via extra lines).
        let cp_11_ext_evil = format!(
            "elektrine.com/kt/v1\n11\n{}\nextension-line=1\n",
            BASE64.encode(&root_b)
        );
        assert_eq!(sign_on_n1(cp_11_ext_evil.as_bytes()).0, 409);

        let cp_9_ext = format!(
            "elektrine.com/kt/v1\n9\n{}\nextension-line=1\n",
            BASE64.encode(&root_a)
        );
        assert_eq!(sign_on_n1(cp_9_ext.as_bytes()).0, 409);

        // 8. Unrecognized kt_log payloads fail closed with 400.
        assert_eq!(sign_on_n1(b"arbitrary-unrecognized-kt-message").0, 400);

        // 9. Key rotation endorsement MUST be rejected on non-control oracle signing!
        let mut key_endorse = b"elektrine-kt-endorse-v1".to_vec();
        key_endorse.extend_from_slice(&[0x99u8; 32]);
        assert_eq!(sign_on_n1(&key_endorse).0, 400);

        // 10. SMT roots MUST enforce monotonic tree_size + anti-equivocation.
        let make_smt = |sz: u64, root: [u8; 32]| -> Vec<u8> {
            let mut v = b"elektrine-kt-smt-root-v1:".to_vec();
            v.extend_from_slice(&sz.to_be_bytes());
            v.extend_from_slice(&root);
            v
        };
        assert_eq!(sign_on_n1(&make_smt(5, root_a)).0, 200);
        assert_eq!(sign_on_n1(&make_smt(5, root_b)).0, 409);
        assert_eq!(sign_on_n1(&make_smt(4, root_a)).0, 409);
        assert_eq!(sign_on_n1(&make_smt(6, root_b)).0, 200);

        // 11. Control-only keys ("release", "continuity") reject non-control oracle signing.
        let rel_ceremony = generate_frost_ceremony("release", 2, 3).unwrap();
        n1.unseal_token(&rel_ceremony.node_tokens[0].1, false).unwrap();
        let mut rel_c = serde_json::to_vec(&json!({"key_id": "release"})).unwrap();
        assert_eq!(n1.handle_commit(&mut rel_c, false).0, 403);
        let mut rel_c_admin = serde_json::to_vec(&json!({"key_id": "release"})).unwrap();
        assert_eq!(n1.handle_commit(&mut rel_c_admin, true).0, 200);

        // 12. Allowlisted non-tree KT messages (VRF key endorsement, 32-byte leaf digest) -> ALLOWED
        assert_eq!(sign_on_n1(&[0x42u8; 32]).0, 200);
        let mut vrf_endorse = b"elektrine-kt-vrf-key-v1".to_vec();
        vrf_endorse.extend_from_slice(&[0x77u8; 32]);
        assert_eq!(sign_on_n1(&vrf_endorse).0, 200);
        let mut status = json!({});
        n1.populate_status_fields(&mut status);
        assert_eq!(status["kt_log_high_water_tree_size"], 11);
    }

    #[test]
    fn frost_tls_cert_policy_and_boot_gate_quarantine_enforcement() {
        let ceremony = generate_frost_ceremony("tls_cert", 2, 3).unwrap();
        let n1 = MonarchFrostState::default();
        let n2 = MonarchFrostState::default();
        n1.unseal_token(&ceremony.node_tokens[0].1, false).unwrap();
        n2.unseal_token(&ceremony.node_tokens[1].1, false).unwrap();

        let op = frost_keygen_dealer(1, 1).unwrap();
        let boot_gate = crate::boot_gate::MonarchBootGateState::new(Some(op.group_public_key), None);
        let mut reg = serde_json::to_vec(&json!({
            "node_id": "nl-edge-01",
            "unseal_half_hex": HEXLOWER.encode(&[0x33u8; 32]),
            "pinned_chip_id_hex": HEXLOWER.encode(&[0x11u8; 64]),
        }))
        .unwrap();
        assert_eq!(boot_gate.handle_register(&mut reg, true).0, 200);

        let sign_tls = |msg: &[u8], requester: Option<&str>| -> (u16, JsonValue) {
            let mut r1_a = serde_json::to_vec(&json!({"key_id": "tls_cert"})).unwrap();
            let (_, c1) = n1.handle_commit(&mut r1_a, false);
            let mut r1_b = serde_json::to_vec(&json!({"key_id": "tls_cert"})).unwrap();
            let (_, c2) = n2.handle_commit(&mut r1_b, false);
            let coms = json!([
                {"node_id": c1["node_id"], "hiding_hex": c1["hiding_hex"], "binding_hex": c1["binding_hex"]},
                {"node_id": c2["node_id"], "hiding_hex": c2["hiding_hex"], "binding_hex": c2["binding_hex"]}
            ]);
            let mut body = serde_json::to_vec(&json!({
                "key_id": "tls_cert",
                "nonce_id": c1["nonce_id"],
                "message_b64": BASE64.encode(msg),
                "commitments": coms,
                "requester_node_id": requester,
            }))
            .unwrap();
            n1.handle_sign_with_boot_gate(&mut body, false, Some(&boot_gate))
        };

        // 1. Arbitrary non-TLS message is rejected with 400.
        assert_eq!(sign_tls(b"not a tls certificate verify", Some("nl-edge-01")).0, 400);

        // 2. Valid RFC 8446 server CertificateVerify preimage succeeds for a healthy node.
        let transcript_hash = [0x5Au8; 32];
        let preimage =
            elektrine_core::build_tls13_server_cert_verify_preimage(&transcript_hash).unwrap();
        assert_eq!(sign_tls(&preimage, Some("nl-edge-01")).0, 200);

        // 3. Trigger an unexpected reboot (missing boot ticket) -> quarantines nl-edge-01.
        let mut bare_boot = serde_json::to_vec(&json!({
            "node_id": "nl-edge-01",
            "measurement_hex": HEXLOWER.encode(&[0xAAu8; 48]),
            "chip_id_hex": HEXLOWER.encode(&[0x11u8; 64]),
            "boot_pubkey_hex": HEXLOWER.encode(&[0x22u8; 32]),
            "x25519_pubkey_hex": HEXLOWER.encode(&[0x44u8; 32]),
        }))
        .unwrap();
        assert_eq!(boot_gate.handle_unseal(&mut bare_boot).0, 403);
        assert!(boot_gate.is_node_quarantined("nl-edge-01"));

        // 4. Quarantined node is IMMEDIATELY denied Threshold-TLS signing (403)!
        let (st, resp) = sign_tls(&preimage, Some("nl-edge-01"));
        assert_eq!(st, 403);
        assert_eq!(resp["reason"], "unexpected_reboot_without_boot_ticket");
    }

    #[test]
    fn frost_dnssec_policy_gate_blocks_non_control_core_rrsets() {
        let ceremony = generate_frost_ceremony("dnssec", 2, 3).unwrap();
        let mut n1 = MonarchFrostState::default();
        let n2 = MonarchFrostState::default();
        n1.set_locked_dnssec_domains(&["elektrine.com"]);
        n1.unseal_token(&ceremony.node_tokens[0].1, false).unwrap();
        n2.unseal_token(&ceremony.node_tokens[1].1, false).unwrap();

        let make_rrsig_preimage = |rr_type: u16| -> Vec<u8> {
            let mut buf = Vec::new();
            buf.extend_from_slice(&rr_type.to_be_bytes()); // type_covered
            buf.push(15); // Ed25519
            buf.push(2); // labels
            buf.extend_from_slice(&300u32.to_be_bytes()); // orig_ttl
            buf.extend_from_slice(&1_800_000_000u32.to_be_bytes()); // sig_exp
            buf.extend_from_slice(&1_700_000_000u32.to_be_bytes()); // sig_inc
            buf.extend_from_slice(&12345u16.to_be_bytes()); // key_tag
            // signer_name = elektrine.com.
            buf.push(9);
            buf.extend_from_slice(b"elektrine");
            buf.push(3);
            buf.extend_from_slice(b"com");
            buf.push(0);
            // dummy RRset wire bytes
            buf.extend_from_slice(b"\x01\x02\x03\x04");
            buf
        };

        let sign_dns = |msg: &[u8], control: bool| -> u16 {
            let mut r1_a = serde_json::to_vec(&json!({"key_id": "dnssec"})).unwrap();
            let (_, c1) = n1.handle_commit(&mut r1_a, control);
            let mut r1_b = serde_json::to_vec(&json!({"key_id": "dnssec"})).unwrap();
            let (_, c2) = n2.handle_commit(&mut r1_b, control);
            let coms = json!([
                {"node_id": c1["node_id"], "hiding_hex": c1["hiding_hex"], "binding_hex": c1["binding_hex"]},
                {"node_id": c2["node_id"], "hiding_hex": c2["hiding_hex"], "binding_hex": c2["binding_hex"]}
            ]);
            let mut body = serde_json::to_vec(&json!({
                "key_id": "dnssec",
                "nonce_id": c1["nonce_id"],
                "message_b64": BASE64.encode(msg),
                "commitments": coms,
            }))
            .unwrap();
            n1.handle_sign(&mut body, control).0
        };

        // Invalid non-RFC4034 payload fails closed (400).
        assert_eq!(sign_dns(b"short", false), 400);
        // Non-control signing of TXT (type 16) on elektrine.com is allowed (ACME/DKIM).
        assert_eq!(sign_dns(&make_rrsig_preimage(16), false), 200);
        // Non-control signing of MX (type 15) on locked elektrine.com is BLOCKED (403).
        assert_eq!(sign_dns(&make_rrsig_preimage(15), false), 403);
        // Admin control peer signing of MX (type 15) is allowed (200).
        assert_eq!(sign_dns(&make_rrsig_preimage(15), true), 200);
    }
}
